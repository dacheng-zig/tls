//! Established TLS connection with lock-free full-duplex I/O and in-place AEAD.
//!
//! Ownership & concurrency contract:
//! - Transport `*std.Io.Reader` (`buffer.len >= input_buffer_len`) and `*std.Io.Writer`
//!   (`buffer.len >= min_output_buffer_len`) are borrowed from the caller.
//! - Read-half (`read_cipher`, `read_seq`, `cleartext`, `post_hs`) and write-half
//!   (`write_cipher`, `write_seq`) are disjoint: one task may read while another writes
//!   without a mutex. Concurrent reads or concurrent writes are not permitted.
//! - Data-path methods perform zero heap allocations.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const wire = @import("wire.zig");
const crypto = @import("crypto.zig");

pub const input_buffer_len: usize = wire.max_ciphertext_record_len; // 16645
pub const output_buffer_len: usize = wire.max_encrypted_record_len; // 16413
pub const min_output_buffer_len: usize = wire.min_output_buffer_len; // 2048

/// Negotiated parameters captured during the TLS handshake. Safe to copy by value.
pub const HandshakeInfo = struct {
    version: wire.Version,
    cipher_suite: wire.CipherSuite,
    named_group: wire.NamedGroup,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8 = 0,
    /// True if peer presented a verified certificate.
    peer_authenticated: bool = false,
    /// True if TLS 1.3 HelloRetryRequest occurred.
    hello_retry_request: bool = false,
    /// True if TLS 1.2 Extended Master Secret (RFC 7627) was negotiated.
    extended_master_secret: bool = false,

    pub fn alpnProtocol(self: *const HandshakeInfo) ?[]const u8 {
        if (self.alpn_len == 0) return null;
        return self.alpn_buf[0..self.alpn_len];
    }

    pub fn setAlpn(self: *HandshakeInfo, proto: ?[]const u8) void {
        if (proto) |p| {
            const n = @min(p.len, self.alpn_buf.len);
            @memcpy(self.alpn_buf[0..n], p[0..n]);
            self.alpn_len = @intCast(n);
        } else {
            self.alpn_len = 0;
        }
    }
};

const PostHandshakeParser = union(enum) {
    idle,
    header: struct {
        buf: [4]u8 = undefined,
        len: u8 = 0,
    },
    skip_ticket: usize,
    key_update_body,

    fn isIdle(self: PostHandshakeParser) bool {
        return self == .idle;
    }
};

pub const Connection = struct {
    // Borrowed transport I/O.
    input: *Io.Reader,
    output: *Io.Writer,

    // Read-half state (reading task only).
    read_cipher: crypto.TrafficCipher,
    read_seq: u64 = 0,
    /// Unread plaintext slice inside `input.buffer` from the last decrypted record.
    cleartext: []const u8 = &.{},
    post_hs: PostHandshakeParser = .idle,
    peer_alert: ?wire.Alert = null,

    // Write-half state (writing task only).
    write_cipher: crypto.TrafficCipher,
    write_seq: u64 = 0,

    // Immutable metadata and atomic cross-half coordination.
    info: HandshakeInfo,
    side: crypto.Side,
    strict_close_notify: bool = false,
    state: std.atomic.Value(State) = std.atomic.Value(State).init(.open),
    key_update_requested: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    pending_alert: std.atomic.Value(u8) = std.atomic.Value(u8).init(0),

    pub const State = enum(u8) {
        open = 0,
        close_sent = 1,
        peer_closed = 2,
        closed = 3,
        failed = 4,
    };

    pub const ReadError = error{
        ReadFailed,
        TlsConnectionTruncated,
        TlsRecordOverflow,
        TlsBadRecordMac,
        TlsDecodeError,
        TlsUnexpectedMessage,
        TlsIllegalParameter,
        TlsSequenceOverflow,
        TlsTooManyEmptyRecords,
    } || wire.Alert.Description.Error;

    pub const WriteError = error{
        WriteFailed,
        TlsConnectionClosed,
        TlsSequenceOverflow,
    };

    pub fn init(
        input: *Io.Reader,
        output: *Io.Writer,
        read_cipher: crypto.TrafficCipher,
        write_cipher: crypto.TrafficCipher,
        info: HandshakeInfo,
        side: crypto.Side,
        strict_close_notify: bool,
    ) Connection {
        std.debug.assert(input.buffer.len >= input_buffer_len);
        std.debug.assert(output.buffer.len >= min_output_buffer_len);

        return .{
            .input = input,
            .output = output,
            .read_cipher = read_cipher,
            .write_cipher = write_cipher,
            .info = info,
            .side = side,
            .strict_close_notify = strict_close_notify,
        };
    }

    /// Zeroizes secret key material. Call after `close()` (or on error teardown).
    pub fn deinit(self: *Connection) void {
        self.read_cipher.deinit();
        self.write_cipher.deinit();
    }

    /// Returns the negotiated ALPN protocol name, if any.
    pub fn alpnProtocol(self: *const Connection) ?[]const u8 {
        return self.info.alpnProtocol();
    }

    /// Returns the last alert received from the peer, if any.
    pub fn lastPeerAlert(self: *const Connection) ?wire.Alert {
        return self.peer_alert;
    }

    /// Returns true when the read half is not failed and holds no unread plaintext,
    /// buffered ciphertext, or incomplete post-handshake messages.
    /// Call only from the reading task (or when no read is in flight).
    pub fn isAtRecordBoundary(self: *const Connection) bool {
        return self.state.load(.acquire) != .failed and
            self.cleartext.len == 0 and
            self.input.bufferedLen() == 0 and
            self.post_hs.isIdle();
    }

    /// Returns the next decrypted application-data slice directly from `input.buffer`
    /// (zero-copy) or `null` on clean EOF (`close_notify`, or record-boundary EOF when
    /// `strict_close_notify` is false). The returned slice is valid until the next
    /// `next()` / `read()` call.
    ///
    /// Transport `error.ReadFailed` leaves connection state and any partial record intact
    /// so transient timeouts or cancellations can be retried without disrupting writes.
    pub fn next(self: *Connection) ReadError!?[]const u8 {
        if (self.cleartext.len > 0) {
            const out = self.cleartext;
            self.cleartext = &.{};
            return out;
        }

        const st = self.state.load(.acquire);
        if (st == .peer_closed or st == .closed) return null;
        if (st == .failed) return error.TlsUnexpectedMessage;

        var non_app_records: usize = 0;
        while (true) {
            const rec = (try self.readOneRecord()) orelse return null;
            switch (rec.content_type) {
                .application_data => {
                    // RFC 8446 §5.1: handshake messages cannot interleave with application data.
                    if (!self.post_hs.isIdle()) return self.failRead(error.TlsUnexpectedMessage);
                    if (rec.plaintext.len == 0) {
                        non_app_records += 1;
                        if (non_app_records > 32) return self.failRead(error.TlsTooManyEmptyRecords);
                        continue;
                    }
                    return rec.plaintext;
                },
                .alert => {
                    if (rec.plaintext.len != 2) return self.failRead(error.TlsDecodeError);
                    const alert = wire.Alert.fromBytes(rec.plaintext[0..2].*);
                    self.peer_alert = alert;
                    if (alert.description == .close_notify) {
                        if (!self.post_hs.isIdle()) return self.failRead(error.TlsUnexpectedMessage);
                        self.markPeerClosed();
                        return null;
                    }
                    // RFC 8446 §6.1: user_canceled warning may precede close_notify in TLS 1.3.
                    if (alert.description == .user_canceled and alert.level == .warning) {
                        non_app_records += 1;
                        if (non_app_records > 32) return self.failRead(error.TlsTooManyEmptyRecords);
                        continue;
                    }
                    self.state.store(.failed, .release);
                    return alert.description.toError();
                },
                .handshake => {
                    if (!self.read_cipher.isTls13()) {
                        // TLS 1.2 renegotiation (HelloRequest etc.) is explicitly rejected.
                        return self.failRead(error.TlsUnexpectedMessage);
                    }
                    try self.handleTls13PostHandshake(rec.plaintext);
                    non_app_records += 1;
                    if (non_app_records > 32) return self.failRead(error.TlsTooManyEmptyRecords);
                },
                else => return self.failRead(error.TlsUnexpectedMessage),
            }
        }
    }

    /// Reads decrypted plaintext into `dest`. Returns `0` on clean EOF.
    pub fn read(self: *Connection, dest: []u8) ReadError!usize {
        if (dest.len == 0) return 0;
        if (self.cleartext.len == 0) {
            self.cleartext = (try self.next()) orelse return 0;
        }
        const n = @min(dest.len, self.cleartext.len);
        @memcpy(dest[0..n], self.cleartext[0..n]);
        self.cleartext = self.cleartext[n..];
        return n;
    }

    /// Encrypts and writes a chunk of `bytes` as a single TLS record and flushes the transport.
    /// Returns the number of plaintext bytes written (`<= bytes.len`).
    pub fn write(self: *Connection, bytes: []const u8) WriteError!usize {
        if (bytes.len == 0) return 0;
        try self.prepareWrite();

        const overhead = self.write_cipher.recordOverhead();
        const max_chunk = @min(bytes.len, wire.max_cleartext_len, self.output.buffer.len - overhead);
        std.debug.assert(max_chunk > 0);
        try self.writeEncryptedRecord(.application_data, bytes[0..max_chunk]);
        self.output.flush() catch return self.failWrite();
        return max_chunk;
    }

    /// Encrypts and writes all of `bytes` (splitting across records as needed) and flushes.
    pub fn writeAll(self: *Connection, bytes: []const u8) WriteError!void {
        if (bytes.len == 0) return;
        try self.prepareWrite();

        const overhead = self.write_cipher.recordOverhead();
        const max_chunk = @min(wire.max_cleartext_len, self.output.buffer.len - overhead);
        std.debug.assert(max_chunk > 0);

        var off: usize = 0;
        while (off < bytes.len) {
            const n = @min(bytes.len - off, max_chunk);
            try self.writeEncryptedRecord(.application_data, bytes[off .. off + n]);
            off += n;
        }
        self.output.flush() catch return self.failWrite();
    }

    /// Initiates a TLS 1.3 KeyUpdate on the write half (optionally asking the peer to update too).
    pub fn sendKeyUpdate(self: *Connection, request_peer_update: bool) WriteError!void {
        if (!self.write_cipher.isTls13()) return;
        try self.ensureWritable();
        self.key_update_requested.store(false, .release);
        const msg: [5]u8 = .{
            @backingInt(wire.HandshakeType.key_update),
            0,
            0,
            1,
            if (request_peer_update) 1 else 0,
        };
        try self.writeEncryptedRecord(.handshake, &msg);
        self.output.flush() catch return self.failWrite();
        self.write_cipher.updateTls13Key();
        self.write_seq = 0;
    }

    /// Sends a `close_notify` alert (or pending fatal alert) and flushes the transport.
    /// Safe to call multiple times; does NOT close the underlying socket.
    pub fn close(self: *Connection) WriteError!void {
        // Send pending fatal alert queued by the reader if present.
        const fatal_desc = self.pending_alert.swap(0, .acq_rel);
        if (fatal_desc != 0) {
            const alert = wire.Alert.fatal(@fromBackingInt(fatal_desc));
            self.writeEncryptedRecord(.alert, &alert.toBytes()) catch {};
            self.output.flush() catch {};
            self.state.store(.failed, .release);
            return;
        }

        while (true) {
            const cur = self.state.load(.acquire);
            const next_state: State = switch (cur) {
                .open => .close_sent,
                .peer_closed => .closed,
                .close_sent, .closed, .failed => return,
            };
            if (self.state.cmpxchgWeak(cur, next_state, .acq_rel, .acquire) == null) {
                break;
            }
        }

        try self.writeEncryptedRecord(.alert, &wire.Alert.close_notify.toBytes());
        self.output.flush() catch return self.failWrite();
    }

    /// Wraps this connection as a `std.Io.Reader`.
    pub fn reader(self: *Connection, buffer: []u8) Reader {
        return Reader.init(self, buffer);
    }

    /// Wraps this connection as a `std.Io.Writer`.
    pub fn writer(self: *Connection, buffer: []u8) Writer {
        return Writer.init(self, buffer);
    }

    fn readOneRecord(self: *Connection) ReadError!?crypto.DecryptResult {
        if (self.read_seq >= std.math.maxInt(u64) - 1) {
            return self.failRead(error.TlsSequenceOverflow);
        }

        // Distinguish clean record-boundary EOF (0 bytes pending) from mid-header truncation.
        while (self.input.bufferedLen() == 0) {
            self.input.fillMore() catch |err| switch (err) {
                error.EndOfStream => {
                    if (self.strict_close_notify or !self.post_hs.isIdle()) {
                        self.state.store(.failed, .release);
                        return error.TlsConnectionTruncated;
                    }
                    self.markPeerClosed();
                    return null;
                },
                error.ReadFailed => return error.ReadFailed,
            };
        }

        // Peek header + ciphertext before advancing `input.seek`. Because
        // `input.buffer.len >= record_header_len + max_ciphertext_len`, a transient
        // `error.ReadFailed` leaves partial ciphertext intact and `state`/`read_seq`
        // unchanged so callers can retry reads and keep writing concurrently.
        const hdr_bytes = (self.input.peekArray(wire.record_header_len) catch |err| switch (err) {
            error.EndOfStream => {
                self.state.store(.failed, .release);
                return error.TlsConnectionTruncated;
            },
            error.ReadFailed => return error.ReadFailed,
        }).*;

        const hdr = wire.RecordHeader.parse(hdr_bytes);
        if (hdr.length > wire.max_ciphertext_len) {
            return self.failRead(error.TlsRecordOverflow);
        }

        const record_len = wire.record_header_len + hdr.length;
        const record = self.input.peek(record_len) catch |err| switch (err) {
            error.EndOfStream => {
                self.state.store(.failed, .release);
                return error.TlsConnectionTruncated;
            },
            error.ReadFailed => return error.ReadFailed,
        };
        self.input.toss(record_len);

        const payload = record[wire.record_header_len..];
        const res = self.read_cipher.decryptRecordInPlace(self.read_seq, hdr, hdr_bytes, payload) catch |err| {
            return self.failRead(err);
        };
        self.read_seq += 1;
        return res;
    }

    fn handleTls13PostHandshake(self: *Connection, data: []const u8) ReadError!void {
        if (data.len == 0) return self.failRead(error.TlsUnexpectedMessage);
        var pos: usize = 0;
        while (pos < data.len) {
            switch (self.post_hs) {
                .skip_ticket => |*rem| {
                    const take = @min(rem.*, data.len - pos);
                    pos += take;
                    rem.* -= take;
                    if (rem.* == 0) self.post_hs = .idle;
                },
                .key_update_body => {
                    const request_update = data[pos];
                    pos += 1;
                    self.post_hs = .idle;
                    // RFC 8446 §4.6.3: KeyUpdate must end the record before switching keys.
                    if (pos != data.len) return self.failRead(error.TlsUnexpectedMessage);
                    try self.applyPeerKeyUpdate(request_update);
                },
                .idle => {
                    self.post_hs = .{ .header = .{} };
                },
                .header => |*hdr| {
                    while (hdr.len < 4 and pos < data.len) {
                        hdr.buf[hdr.len] = data[pos];
                        hdr.len += 1;
                        pos += 1;
                    }
                    if (hdr.len < 4) return;

                    const hs_type: wire.HandshakeType = @fromBackingInt(hdr.buf[0]);
                    const hs_len: usize = mem.readInt(u24, hdr.buf[1..4], .big);
                    switch (hs_type) {
                        .new_session_ticket => {
                            // RFC 8446 §4.6.1: server-only; minimum body is 14 bytes.
                            if (self.side != .client or hs_len < 14) return self.failRead(error.TlsUnexpectedMessage);
                            self.post_hs = .{ .skip_ticket = hs_len };
                        },
                        .key_update => {
                            if (hs_len != 1) return self.failRead(error.TlsDecodeError);
                            self.post_hs = .key_update_body;
                        },
                        else => return self.failRead(error.TlsUnexpectedMessage),
                    }
                },
            }
        }
    }

    fn applyPeerKeyUpdate(self: *Connection, request_update: u8) ReadError!void {
        if (request_update > 1) return self.failRead(error.TlsIllegalParameter);
        self.read_cipher.updateTls13Key();
        self.read_seq = 0;
        if (request_update == 1) {
            self.key_update_requested.store(true, .release);
        }
    }

    fn ensureWritable(self: *Connection) WriteError!void {
        switch (self.state.load(.acquire)) {
            .open, .peer_closed => return,
            .close_sent, .closed, .failed => return error.TlsConnectionClosed,
        }
    }

    fn prepareWrite(self: *Connection) WriteError!void {
        try self.ensureWritable();
        if (self.key_update_requested.swap(false, .acq_rel)) {
            const msg: [5]u8 = .{
                @backingInt(wire.HandshakeType.key_update),
                0,
                0,
                1,
                0, // update_not_requested
            };
            try self.writeEncryptedRecord(.handshake, &msg);
            self.write_cipher.updateTls13Key();
            self.write_seq = 0;
        }
    }

    fn writeEncryptedRecord(
        self: *Connection,
        content_type: wire.ContentType,
        plaintext: []const u8,
    ) WriteError!void {
        if (self.write_seq >= std.math.maxInt(u64) - 1) {
            self.state.store(.failed, .release);
            return error.TlsSequenceOverflow;
        }
        const total = plaintext.len + self.write_cipher.recordOverhead();
        const dest = self.output.writableSliceGreedy(total) catch return self.failWrite();
        const written = self.write_cipher.encryptRecord(self.write_seq, content_type, plaintext, dest);
        self.output.advance(written);
        self.write_seq += 1;
    }

    fn markPeerClosed(self: *Connection) void {
        while (true) {
            const cur = self.state.load(.acquire);
            const next_state: State = switch (cur) {
                .open => .peer_closed,
                .close_sent => .closed,
                .peer_closed, .closed, .failed => return,
            };
            if (self.state.cmpxchgWeak(cur, next_state, .acq_rel, .acquire) == null) return;
        }
    }

    fn failRead(self: *Connection, err: ReadError) ReadError {
        if (wire.alertForError(err)) |desc| {
            _ = self.pending_alert.cmpxchgStrong(0, @backingInt(desc), .acq_rel, .acquire);
        }
        self.state.store(.failed, .release);
        return err;
    }

    fn failWrite(self: *Connection) WriteError {
        self.state.store(.failed, .release);
        return error.WriteFailed;
    }

    pub const Reader = struct {
        conn: *Connection,
        err: ?ReadError = null,
        interface: Io.Reader,

        pub fn init(conn: *Connection, buffer: []u8) Reader {
            return .{
                .conn = conn,
                .interface = .{
                    .vtable = &.{
                        .stream = stream,
                    },
                    .buffer = buffer,
                    .seek = 0,
                    .end = 0,
                },
            };
        }

        fn stream(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const self: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
            const max_bytes = limit.toInt() orelse std.math.maxInt(usize);
            if (max_bytes == 0) return 0;

            const dest = io_w.writableSliceGreedy(1) catch return error.WriteFailed;
            const target = dest[0..@min(dest.len, max_bytes)];
            self.err = null;
            const n = self.conn.read(target) catch |err| {
                self.err = err;
                return error.ReadFailed;
            };
            if (n == 0) return error.EndOfStream;
            io_w.advance(n);
            return n;
        }
    };

    pub const Writer = struct {
        conn: *Connection,
        err: ?WriteError = null,
        interface: Io.Writer,

        pub fn init(conn: *Connection, buffer: []u8) Writer {
            return .{
                .conn = conn,
                .interface = .{
                    .vtable = &.{
                        .drain = drain,
                        .flush = flush,
                    },
                    .buffer = buffer,
                    .end = 0,
                },
            };
        }

        fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *Writer = @alignCast(@fieldParentPtr("interface", io_w));
            if (io_w.end > 0) {
                self.conn.writeAll(io_w.buffer[0..io_w.end]) catch |err| {
                    self.err = err;
                    return error.WriteFailed;
                };
                io_w.end = 0;
            }

            var consumed: usize = 0;
            if (data.len > 1) {
                for (data[0 .. data.len - 1]) |slice| {
                    if (slice.len == 0) continue;
                    self.conn.writeAll(slice) catch |err| {
                        self.err = err;
                        return error.WriteFailed;
                    };
                    consumed += slice.len;
                }
            }
            const last = data[data.len - 1];
            if (last.len > 0 and splat > 0) {
                for (0..splat) |_| {
                    self.conn.writeAll(last) catch |err| {
                        self.err = err;
                        return error.WriteFailed;
                    };
                    consumed += last.len;
                }
            }
            return consumed;
        }

        fn flush(io_w: *Io.Writer) Io.Writer.Error!void {
            const self: *Writer = @alignCast(@fieldParentPtr("interface", io_w));
            if (io_w.end > 0) {
                self.conn.writeAll(io_w.buffer[0..io_w.end]) catch |err| {
                    self.err = err;
                    return error.WriteFailed;
                };
                io_w.end = 0;
            }
            self.conn.output.flush() catch {
                self.err = error.WriteFailed;
                return error.WriteFailed;
            };
        }
    };
};

test "Connection full-duplex round-trip, KeyUpdate, close_notify, and std.Io adapters" {
    const suite = wire.CipherSuite.TLS_AES_128_GCM_SHA256;
    const c_secret = crypto.Transcript.emptyHash(.sha256);
    var s_secret = c_secret;
    s_secret.buf[0] ^= 0x55;

    var c2s_buf: [output_buffer_len * 2]u8 = undefined;
    var s2c_buf: [output_buffer_len * 2]u8 = undefined;

    var c_out = Io.Writer.fixed(&c2s_buf);
    var s_out = Io.Writer.fixed(&s2c_buf);
    var c_in_dummy: [input_buffer_len]u8 = undefined;
    var s_in_dummy: [input_buffer_len]u8 = undefined;

    var c_in = Io.Reader.fixed(&c_in_dummy);
    c_in.end = 0;
    var s_in = Io.Reader.fixed(&s_in_dummy);
    s_in.end = 0;

    var info: HandshakeInfo = .{
        .version = .tls_1_3,
        .cipher_suite = suite,
        .named_group = .x25519,
    };
    info.setAlpn("h2");

    var client = Connection.init(
        &c_in,
        &c_out,
        crypto.TrafficCipher.fromTls13Secret(suite, s_secret),
        crypto.TrafficCipher.fromTls13Secret(suite, c_secret),
        info,
        .client,
        true,
    );
    defer client.deinit();

    var server = Connection.init(
        &s_in,
        &s_out,
        crypto.TrafficCipher.fromTls13Secret(suite, c_secret),
        crypto.TrafficCipher.fromTls13Secret(suite, s_secret),
        info,
        .server,
        true,
    );
    defer server.deinit();

    try std.testing.expectEqualStrings("h2", client.alpnProtocol().?);
    // Copying HandshakeInfo by value preserves ALPN safely.
    const copied_info = client.info;
    try std.testing.expectEqualStrings("h2", copied_info.alpnProtocol().?);

    // Client writes via std.Io.Writer + KeyUpdate + close_notify.
    var w_buf: [256]u8 = undefined;
    var cw = client.writer(&w_buf);
    try cw.interface.writeAll("ping over tls");
    try cw.interface.flush();
    try client.sendKeyUpdate(true);
    try client.writeAll("after key update");
    try client.close();
    try client.close(); // idempotent
    try std.testing.expectError(error.TlsConnectionClosed, client.writeAll("after close"));

    // Feed client ciphertext into server reader.
    const wire_bytes = c_out.buffered();
    @memcpy(s_in_dummy[0..wire_bytes.len], wire_bytes);
    s_in = Io.Reader.fixed(&s_in_dummy);
    s_in.end = wire_bytes.len;
    server.input = &s_in;

    var r_buf: [256]u8 = undefined;
    var sr = server.reader(&r_buf);
    var got: [64]u8 = undefined;
    const n = try sr.interface.readSliceShort(&got);
    try std.testing.expectEqualStrings("ping over tlsafter key update", got[0..n]);
    try std.testing.expect(server.key_update_requested.load(.acquire));

    // Server responds (triggers automatic reply KeyUpdate before app data) and closes.
    try server.writeAll("pong after update");
    try server.close();

    const srv_wire = s_out.buffered();
    @memcpy(c_in_dummy[0..srv_wire.len], srv_wire);
    c_in = Io.Reader.fixed(&c_in_dummy);
    c_in.end = srv_wire.len;
    client.input = &c_in;

    const n2 = try client.read(&got);
    try std.testing.expectEqualStrings("pong after update", got[0..n2]);
    try std.testing.expectEqual(@as(usize, 0), try client.read(&got));
}

test "Connection.Reader preserves buffered bytes across multi-record takeDelimiter" {
    const suite = wire.CipherSuite.TLS_AES_128_GCM_SHA256;
    const secret = crypto.Transcript.emptyHash(.sha256);

    var wire_buf: [output_buffer_len]u8 = undefined;
    var c_out = Io.Writer.fixed(&wire_buf);
    var dummy_in: [input_buffer_len]u8 = undefined;
    var dummy_r = Io.Reader.fixed(&dummy_in);
    dummy_r.end = 0;

    const info: HandshakeInfo = .{ .version = .tls_1_3, .cipher_suite = suite, .named_group = .x25519 };
    var sender = Connection.init(
        &dummy_r,
        &c_out,
        crypto.TrafficCipher.fromTls13Secret(suite, secret),
        crypto.TrafficCipher.fromTls13Secret(suite, secret),
        info,
        .client,
        false,
    );
    defer sender.deinit();

    // Emit two separate TLS records splitting a single newline-delimited line.
    try sender.writeAll("hello ");
    try sender.writeAll("world\nsecond\n");
    try sender.close();

    var recv_in_buf: [input_buffer_len]u8 = undefined;
    const sent = c_out.buffered();
    @memcpy(recv_in_buf[0..sent.len], sent);
    var recv_in = Io.Reader.fixed(&recv_in_buf);
    recv_in.end = sent.len;
    var recv_out_buf: [output_buffer_len]u8 = undefined;
    var recv_out = Io.Writer.fixed(&recv_out_buf);

    var receiver = Connection.init(
        &recv_in,
        &recv_out,
        crypto.TrafficCipher.fromTls13Secret(suite, secret),
        crypto.TrafficCipher.fromTls13Secret(suite, secret),
        info,
        .server,
        true,
    );
    defer receiver.deinit();

    var r_buf: [64]u8 = undefined;
    var tr = receiver.reader(&r_buf);
    const line1 = (try tr.interface.takeDelimiter('\n')).?;
    try std.testing.expectEqualStrings("hello world", line1);
    const line2 = (try tr.interface.takeDelimiter('\n')).?;
    try std.testing.expectEqualStrings("second", line2);
    try std.testing.expectEqual(@as(?[]u8, null), try tr.interface.takeDelimiter('\n'));
}

test "Connection rejects plaintext close_notify injection, interleaved post-HS, and TLS 1.2 HelloRequest" {
    const suite = wire.CipherSuite.TLS_AES_128_GCM_SHA256;
    const secret = crypto.Transcript.emptyHash(.sha256);
    const info: HandshakeInfo = .{ .version = .tls_1_3, .cipher_suite = suite, .named_group = .x25519 };

    var out_buf: [output_buffer_len]u8 = undefined;
    var out_w = Io.Writer.fixed(&out_buf);

    // 1. Plaintext close_notify alert injected on established TLS 1.3 connection must fail.
    {
        var in_buf: [input_buffer_len]u8 = undefined;
        const fake_alert = [_]u8{
            @backingInt(wire.ContentType.alert),
            0x03,
            0x03,
            0x00,
            0x02,
            @backingInt(wire.Alert.Level.warning),
            @backingInt(wire.Alert.Description.close_notify),
        };
        @memcpy(in_buf[0..fake_alert.len], &fake_alert);
        var in_r = Io.Reader.fixed(&in_buf);
        in_r.end = fake_alert.len;

        var conn = Connection.init(
            &in_r,
            &out_w,
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            info,
            .client,
            true,
        );
        defer conn.deinit();
        try std.testing.expectError(error.TlsUnexpectedMessage, conn.next());
    }

    // 2. Fragmented NewSessionTicket followed by interleaved application_data must fail (RFC 8446 §5.1).
    {
        var enc_cipher = crypto.TrafficCipher.fromTls13Secret(suite, secret);
        defer enc_cipher.deinit();

        var in_buf: [input_buffer_len]u8 = undefined;
        var pos: usize = 0;
        // Start of a 20-byte NewSessionTicket, only sending 6 bytes of it.
        const nst_frag = [_]u8{ @backingInt(wire.HandshakeType.new_session_ticket), 0, 0, 20, 0, 1 };
        pos += enc_cipher.encryptRecord(0, .handshake, &nst_frag, in_buf[pos..]);
        pos += enc_cipher.encryptRecord(1, .application_data, "interleaved", in_buf[pos..]);

        var in_r = Io.Reader.fixed(&in_buf);
        in_r.end = pos;

        var conn = Connection.init(
            &in_r,
            &out_w,
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            info,
            .client,
            false,
        );
        defer conn.deinit();
        try std.testing.expectError(error.TlsUnexpectedMessage, conn.next());
    }

    // 3. Complete fragmented NewSessionTicket followed by app data succeeds on client, rejected on server.
    {
        var enc_cipher = crypto.TrafficCipher.fromTls13Secret(suite, secret);
        defer enc_cipher.deinit();

        var in_buf: [input_buffer_len]u8 = undefined;
        var pos: usize = 0;
        const nst_part1 = [_]u8{ @backingInt(wire.HandshakeType.new_session_ticket), 0, 0, 14, 1, 2, 3, 4 };
        const nst_part2 = [_]u8{ 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };
        pos += enc_cipher.encryptRecord(0, .handshake, &nst_part1, in_buf[pos..]);
        pos += enc_cipher.encryptRecord(1, .handshake, &nst_part2, in_buf[pos..]);
        pos += enc_cipher.encryptRecord(2, .application_data, "ok", in_buf[pos..]);

        var in_r = Io.Reader.fixed(&in_buf);
        in_r.end = pos;
        var cli = Connection.init(
            &in_r,
            &out_w,
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            info,
            .client,
            false,
        );
        defer cli.deinit();
        try std.testing.expectEqualStrings("ok", (try cli.next()).?);

        // Same NST sent to a server must fail.
        var pos2: usize = 0;
        pos2 += enc_cipher.encryptRecord(0, .handshake, &nst_part1, in_buf[pos2..]);
        var in_r2 = Io.Reader.fixed(&in_buf);
        in_r2.end = pos2;
        var srv = Connection.init(
            &in_r2,
            &out_w,
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            info,
            .server,
            false,
        );
        defer srv.deinit();
        try std.testing.expectError(error.TlsUnexpectedMessage, srv.next());
    }

    // 4. TLS 1.2 post-handshake HelloRequest rejected.
    {
        const master: [48]u8 = @splat(0x33);
        const cr: [32]u8 = @splat(0x11);
        const sr: [32]u8 = @splat(0x22);
        var pair = crypto.TrafficCipher.fromTls12Master(.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, &master, &cr, &sr);
        defer pair.client_write.deinit();
        defer pair.server_write.deinit();

        var in_buf: [input_buffer_len]u8 = undefined;
        const hello_req = [_]u8{ @backingInt(wire.HandshakeType.hello_request), 0, 0, 0 };
        const n = pair.server_write.encryptRecord(0, .handshake, &hello_req, &in_buf);
        var in_r = Io.Reader.fixed(&in_buf);
        in_r.end = n;

        const info12: HandshakeInfo = .{
            .version = .tls_1_2,
            .cipher_suite = .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            .named_group = .x25519,
        };
        var conn = Connection.init(&in_r, &out_w, pair.server_write, pair.client_write, info12, .client, false);
        defer conn.deinit();
        try std.testing.expectError(error.TlsUnexpectedMessage, conn.next());
    }

    // 5. strict_close_notify distinguishes clean EOF from truncated EOF.
    {
        var in_buf: [input_buffer_len]u8 = undefined;
        var in_r = Io.Reader.fixed(&in_buf);
        in_r.end = 0;

        var strict_conn = Connection.init(
            &in_r,
            &out_w,
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            info,
            .client,
            true,
        );
        defer strict_conn.deinit();
        try std.testing.expectError(error.TlsConnectionTruncated, strict_conn.next());

        var lenient_conn = Connection.init(
            &in_r,
            &out_w,
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            crypto.TrafficCipher.fromTls13Secret(suite, secret),
            info,
            .client,
            false,
        );
        defer lenient_conn.deinit();
        try std.testing.expectEqual(@as(?[]const u8, null), try lenient_conn.next());
    }
}

test "Connection transient ReadFailed preserves framing and allows concurrent writes and retries" {
    const Step = union(enum) {
        bytes: []const u8,
        fail,
    };

    const StepReader = struct {
        steps: []const Step,
        idx: usize = 0,
        interface: Io.Reader,

        fn init(steps: []const Step, buf: []u8) @This() {
            return .{
                .steps = steps,
                .interface = .{
                    .vtable = &.{ .stream = streamFn },
                    .buffer = buf,
                    .seek = 0,
                    .end = 0,
                },
            };
        }

        fn streamFn(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("interface", io_r));
            if (self.idx >= self.steps.len) return error.EndOfStream;
            const step = self.steps[self.idx];
            self.idx += 1;
            switch (step) {
                .fail => return error.ReadFailed,
                .bytes => |b| {
                    const n = @min(b.len, limit.toInt() orelse b.len);
                    const dest = io_w.writableSliceGreedy(1) catch return error.WriteFailed;
                    const take = @min(n, dest.len);
                    @memcpy(dest[0..take], b[0..take]);
                    io_w.advance(take);
                    return take;
                },
            }
        }
    };

    const suite = wire.CipherSuite.TLS_AES_128_GCM_SHA256;
    const secret = crypto.Transcript.emptyHash(.sha256);
    const info: HandshakeInfo = .{ .version = .tls_1_3, .cipher_suite = suite, .named_group = .x25519 };

    var enc = crypto.TrafficCipher.fromTls13Secret(suite, secret);
    defer enc.deinit();

    var rec0_buf: [256]u8 = undefined;
    const rec0 = rec0_buf[0..enc.encryptRecord(0, .application_data, "hello", &rec0_buf)];
    var rec1_buf: [256]u8 = undefined;
    const rec1 = rec1_buf[0..enc.encryptRecord(1, .application_data, "split record", &rec1_buf)];
    var nst1_buf: [256]u8 = undefined;
    const nst_part1 = [_]u8{ @backingInt(wire.HandshakeType.new_session_ticket), 0, 0, 14, 1, 2, 3, 4 };
    const rec2 = nst1_buf[0..enc.encryptRecord(2, .handshake, &nst_part1, &nst1_buf)];
    var nst2_buf: [256]u8 = undefined;
    const nst_part2 = [_]u8{ 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };
    const rec3 = nst2_buf[0..enc.encryptRecord(3, .handshake, &nst_part2, &nst2_buf)];
    var rec4_buf: [256]u8 = undefined;
    const rec4 = rec4_buf[0..enc.encryptRecord(4, .application_data, "after nst", &rec4_buf)];
    var rec5_buf: [256]u8 = undefined;
    const rec5 = rec5_buf[0..enc.encryptRecord(5, .application_data, "truncated", &rec5_buf)];

    const steps = [_]Step{
        // 1. Zero-byte record-boundary transient failure, then full record.
        .fail,
        .{ .bytes = rec0 },
        // 2. Mid-header (2 bytes) failure, mid-payload failure, then remainder.
        .{ .bytes = rec1[0..2] },
        .fail,
        .{ .bytes = rec1[2..10] },
        .fail,
        .{ .bytes = rec1[10..] },
        // 3. Fragmented post-handshake ticket split by transient failure, then app data.
        .{ .bytes = rec2 },
        .fail,
        .{ .bytes = rec3 },
        .{ .bytes = rec4 },
        // 4. Mid-record EOF (true truncation).
        .{ .bytes = rec5[0..6] },
    };

    var in_buf: [input_buffer_len]u8 = undefined;
    var step_r = StepReader.init(&steps, &in_buf);
    var out_buf: [output_buffer_len]u8 = undefined;
    var out_w = Io.Writer.fixed(&out_buf);

    var conn = Connection.init(
        &step_r.interface,
        &out_w,
        crypto.TrafficCipher.fromTls13Secret(suite, secret),
        crypto.TrafficCipher.fromTls13Secret(suite, secret),
        info,
        .client,
        false,
    );
    defer conn.deinit();

    // 1. Reader adapter sees ReadFailed at 0-byte boundary; state stays open and writes succeed.
    var r_buf: [64]u8 = undefined;
    var tr = conn.reader(&r_buf);
    var small: [2]u8 = undefined;
    try std.testing.expectError(error.ReadFailed, tr.interface.readSliceAll(&small));
    try std.testing.expectEqual(@as(?Connection.ReadError, error.ReadFailed), tr.err);
    try std.testing.expectEqual(Connection.State.open, conn.state.load(.acquire));
    try std.testing.expect(conn.isAtRecordBoundary());

    try conn.writeAll("outbound while idle");
    try std.testing.expect(out_w.buffered().len > 0);

    // Retry clears stale Reader.err and reads record 0 across partial cleartext slices.
    try tr.interface.readSliceAll(&small);
    try std.testing.expectEqual(@as(?Connection.ReadError, null), tr.err);
    try std.testing.expectEqualStrings("he", &small);
    var rest: [3]u8 = undefined;
    try tr.interface.readSliceAll(&rest);
    try std.testing.expectEqualStrings("llo", &rest);
    try std.testing.expect(conn.isAtRecordBoundary());

    // 2. Mid-header and mid-payload ReadFailed preserve partial ciphertext and decrypt cleanly on retry.
    try std.testing.expectError(error.ReadFailed, conn.next());
    try std.testing.expectEqual(Connection.State.open, conn.state.load(.acquire));
    try std.testing.expect(!conn.isAtRecordBoundary());

    try std.testing.expectError(error.ReadFailed, conn.next());
    try std.testing.expectEqual(Connection.State.open, conn.state.load(.acquire));
    try std.testing.expect(!conn.isAtRecordBoundary());

    // Partial cleartext read marks isAtRecordBoundary false until drained.
    var part: [5]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 5), try conn.read(&part));
    try std.testing.expectEqualStrings("split", &part);
    try std.testing.expect(!conn.isAtRecordBoundary());
    var tail: [16]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 7), try conn.read(&tail));
    try std.testing.expectEqualStrings(" record", tail[0..7]);
    try std.testing.expect(conn.isAtRecordBoundary());

    // 3. Transient ReadFailed mid-post-handshake leaves state open and recovers on retry.
    try std.testing.expectError(error.ReadFailed, conn.next());
    try std.testing.expectEqual(Connection.State.open, conn.state.load(.acquire));
    try std.testing.expect(!conn.isAtRecordBoundary());
    try std.testing.expectEqualStrings("after nst", (try conn.next()).?);
    try std.testing.expect(conn.isAtRecordBoundary());

    // 4. Genuine mid-record EOF still marks the connection failed and closes writes.
    try std.testing.expectError(error.TlsConnectionTruncated, conn.next());
    try std.testing.expectEqual(Connection.State.failed, conn.state.load(.acquire));
    try std.testing.expect(!conn.isAtRecordBoundary());
    try std.testing.expectError(error.TlsConnectionClosed, conn.writeAll("blocked"));
}
