//! Established TLS connection with lock-free full-duplex concurrency and in-place AEAD.
//!
//! Architecture:
//! - Borrowed transport `*std.Io.Reader` (buffer >= `input_buffer_len`) and
//!   `*std.Io.Writer` (buffer >= `output_buffer_len`). Zero heap allocations on the
//!   data path; only 2 record buffers total (~33 KiB vs 4 buffers / ~66 KiB in std).
//! - Read-half (`read_cipher`, `read_seq`, `cleartext`) and write-half (`write_cipher`,
//!   `write_seq`) are physically disjoint so one `zio` fiber can read while another
//!   writes concurrently without locks. Shared shutdown/key-update state is atomic.
//! - Exposes both direct zero-overhead methods (`next`, `read`, `write`, `writeAll`,
//!   `close`) and standard Zig 0.17 `std.Io.Reader` / `std.Io.Writer` adapters.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const wire = @import("wire.zig");
const crypto = @import("crypto.zig");

pub const input_buffer_len: usize = wire.max_ciphertext_record_len; // 16645
pub const output_buffer_len: usize = wire.max_encrypted_record_len; // 16413

/// Diagnostic metadata captured during the TLS handshake.
pub const HandshakeInfo = struct {
    version: wire.Version,
    cipher_suite: wire.CipherSuite,
    named_group: wire.NamedGroup,
    alpn_protocol: ?[]const u8 = null,
    /// True if peer presented a verified certificate (always true for verified client
    /// connections; true on server when mTLS client presented a cert).
    peer_authenticated: bool = false,
    /// True if TLS 1.3 HelloRetryRequest occurred.
    hello_retry_request: bool = false,
    /// True if TLS 1.2 Extended Master Secret (RFC 7627) was negotiated.
    extended_master_secret: bool = false,
};

pub const Connection = struct {
    // Transport I/O (borrowed; owned by caller).
    input: *Io.Reader,
    output: *Io.Writer,

    // Read-half state (owned exclusively by reading task).
    read_cipher: crypto.TrafficCipher,
    read_seq: u64 = 0,
    /// Remaining unread plaintext bytes inside `input.buffer` from the last decrypted record.
    cleartext: []const u8 = &.{},
    /// Reassembly buffer for rare fragmented TLS 1.3 post-handshake messages (e.g., tickets/KeyUpdate).
    post_hs_hdr: [4]u8 = undefined,
    post_hs_hdr_len: u8 = 0,
    post_hs_remaining: usize = 0,
    post_hs_type: wire.HandshakeType = .new_session_ticket,
    post_hs_ku_byte: u8 = 0,
    peer_alert: ?wire.Alert = null,

    // Write-half state (owned exclusively by writing task).
    write_cipher: crypto.TrafficCipher,
    write_seq: u64 = 0,

    // Shared metadata & atomic coordination between reader and writer.
    info: HandshakeInfo,
    side: crypto.Side,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8 = 0,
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
        std.debug.assert(output.buffer.len >= 2048);

        var conn: Connection = .{
            .input = input,
            .output = output,
            .read_cipher = read_cipher,
            .write_cipher = write_cipher,
            .info = info,
            .side = side,
            .strict_close_notify = strict_close_notify,
        };
        if (info.alpn_protocol) |proto| {
            const n = @min(proto.len, conn.alpn_buf.len);
            @memcpy(conn.alpn_buf[0..n], proto[0..n]);
            conn.alpn_len = @intCast(n);
            // Note: caller should read via `conn.alpnProtocol()` since `conn` may be moved by value.
            conn.info.alpn_protocol = null;
        }
        return conn;
    }

    /// Zeroizes secret key material. Call after `close()` (or on error teardown).
    pub fn deinit(self: *Connection) void {
        self.read_cipher.deinit();
        self.write_cipher.deinit();
    }

    /// Returns the negotiated ALPN protocol name, if any.
    pub fn alpnProtocol(self: *const Connection) ?[]const u8 {
        if (self.alpn_len == 0) return null;
        return self.alpn_buf[0..self.alpn_len];
    }

    /// Returns the last alert received from the peer, if any.
    pub fn lastPeerAlert(self: *const Connection) ?wire.Alert {
        return self.peer_alert;
    }

    /// Returns the next decrypted application-data slice directly from `input.buffer`
    /// (zero-copy) or `null` on clean EOF (`close_notify`, or record-boundary EOF when
    /// `strict_close_notify` is false). The returned slice is valid until the next
    /// `next()` / `read()` call.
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

    /// Wraps this connection as a standard Zig 0.17 `std.Io.Reader`.
    pub fn reader(self: *Connection, buffer: []u8) Reader {
        return Reader.init(self, buffer);
    }

    /// Wraps this connection as a standard Zig 0.17 `std.Io.Writer`.
    pub fn writer(self: *Connection, buffer: []u8) Writer {
        return Writer.init(self, buffer);
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    fn readOneRecord(self: *Connection) ReadError!?crypto.DecryptResult {
        if (self.read_seq >= std.math.maxInt(u64) - 1) {
            return self.failRead(error.TlsSequenceOverflow);
        }

        // Distinguish clean record-boundary EOF (0 bytes pending) from mid-header truncation.
        if (self.input.bufferedLen() == 0) {
            self.input.fillMore() catch |err| switch (err) {
                error.EndOfStream => {
                    if (self.strict_close_notify) {
                        self.state.store(.failed, .release);
                        return error.TlsConnectionTruncated;
                    }
                    self.markPeerClosed();
                    return null;
                },
                error.ReadFailed => {
                    self.state.store(.failed, .release);
                    return error.ReadFailed;
                },
            };
        }

        const hdr_bytes = (self.input.takeArray(wire.record_header_len) catch |err| switch (err) {
            error.EndOfStream => {
                self.state.store(.failed, .release);
                return error.TlsConnectionTruncated;
            },
            error.ReadFailed => {
                self.state.store(.failed, .release);
                return error.ReadFailed;
            },
        }).*;

        const hdr = wire.RecordHeader.parse(hdr_bytes);
        if (hdr.length > wire.max_ciphertext_len) {
            return self.failRead(error.TlsRecordOverflow);
        }
        if (self.read_cipher.isTls13() and hdr.content_type == .alert and hdr.length == 2) {
            // Unencrypted fatal alert from peer (e.g., if peer failed to decrypt our record).
            const raw = self.input.take(2) catch |err| switch (err) {
                error.EndOfStream => {
                    self.state.store(.failed, .release);
                    return error.TlsConnectionTruncated;
                },
                error.ReadFailed => {
                    self.state.store(.failed, .release);
                    return error.ReadFailed;
                },
            };
            const alert = wire.Alert.fromBytes(raw[0..2].*);
            self.peer_alert = alert;
            if (alert.description == .close_notify) {
                self.markPeerClosed();
                return null;
            }
            self.state.store(.failed, .release);
            return alert.description.toError();
        }

        const payload = self.input.take(hdr.length) catch |err| switch (err) {
            error.EndOfStream => {
                self.state.store(.failed, .release);
                return error.TlsConnectionTruncated;
            },
            error.ReadFailed => {
                self.state.store(.failed, .release);
                return error.ReadFailed;
            },
        };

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
            // Finish any partially-read post-handshake message body.
            if (self.post_hs_remaining > 0) {
                const take = @min(self.post_hs_remaining, data.len - pos);
                if (self.post_hs_type == .key_update) {
                    self.post_hs_ku_byte = data[pos];
                }
                pos += take;
                self.post_hs_remaining -= take;
                if (self.post_hs_remaining == 0 and self.post_hs_type == .key_update) {
                    // RFC 8446 §4.6.3: KeyUpdate must end the record before switching keys.
                    if (pos != data.len) return self.failRead(error.TlsUnexpectedMessage);
                    try self.applyPeerKeyUpdate(self.post_hs_ku_byte);
                }
                continue;
            }

            // Fill 4-byte handshake header.
            while (self.post_hs_hdr_len < 4 and pos < data.len) {
                self.post_hs_hdr[self.post_hs_hdr_len] = data[pos];
                self.post_hs_hdr_len += 1;
                pos += 1;
            }
            if (self.post_hs_hdr_len < 4) return;

            const hs_type: wire.HandshakeType = @fromBackingInt(self.post_hs_hdr[0]);
            const hs_len: usize = mem.readInt(u24, self.post_hs_hdr[1..4], .big);
            self.post_hs_hdr_len = 0;
            self.post_hs_type = hs_type;
            self.post_hs_remaining = hs_len;

            switch (hs_type) {
                .new_session_ticket => {
                    // RFC 8446 §4.6.1: only servers send NewSessionTicket.
                    if (self.side != .client or hs_len == 0) return self.failRead(error.TlsUnexpectedMessage);
                },
                .key_update => {
                    if (hs_len != 1) return self.failRead(error.TlsDecodeError);
                },
                else => return self.failRead(error.TlsUnexpectedMessage),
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

    // -------------------------------------------------------------------------
    // Standard Zig 0.17 `std.Io.Reader` and `std.Io.Writer` adapters
    // -------------------------------------------------------------------------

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
                        .readVec = readVec,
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
            const n = self.conn.read(target) catch |err| {
                self.err = err;
                return error.ReadFailed;
            };
            if (n == 0) return error.EndOfStream;
            io_w.advance(n);
            return n;
        }

        fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            const self: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
            var total: usize = 0;
            for (data) |buf| {
                if (buf.len == 0) continue;
                const n = self.conn.read(buf) catch |err| {
                    self.err = err;
                    return error.ReadFailed;
                };
                if (n == 0) {
                    if (total == 0) return error.EndOfStream;
                    return total;
                }
                total += n;
                if (n < buf.len) return total;
            }
            if (total == 0 and io_r.buffer.len > 0) {
                const n = self.conn.read(io_r.buffer) catch |err| {
                    self.err = err;
                    return error.ReadFailed;
                };
                if (n == 0) return error.EndOfStream;
                io_r.seek = 0;
                io_r.end = n;
                return 0;
            }
            return total;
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

    const info: HandshakeInfo = .{
        .version = .tls_1_3,
        .cipher_suite = suite,
        .named_group = .x25519,
        .alpn_protocol = "h2",
    };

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

    // Client writes via std.Io.Writer + KeyUpdate + close_notify.
    var w_buf: [256]u8 = undefined;
    var cw = client.writer(&w_buf);
    try cw.interface.writeAll("ping over tls");
    try cw.interface.flush();
    try client.sendKeyUpdate(true);
    try client.writeAll("after key update");
    try client.close();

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
