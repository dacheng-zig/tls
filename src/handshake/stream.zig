//! Shared handshake record framing, message reassembly, alert reporting, and NSS KeyLog.
//!
//! Used internally by both `handshake/client.zig` and `handshake/server.zig`.
//! Enforces strict cross-epoch alignment (`expectAligned`) so unconsumed handshake
//! bytes from an earlier encryption epoch can never leak across a key change.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const wire = @import("../wire.zig");
const crypto = @import("../crypto.zig");

/// NSS Key Log callback (Wireshark `SSLKEYLOGFILE` format).
pub const KeyLog = struct {
    writer: *Io.Writer,

    pub fn writeSecret(self: KeyLog, label: []const u8, client_random: *const [32]u8, secret: []const u8) void {
        var line: [256]u8 = undefined;
        var pos: usize = 0;

        @memcpy(line[pos..][0..label.len], label);
        pos += label.len;
        line[pos] = ' ';
        pos += 1;

        pos += writeHex(line[pos..], client_random);
        line[pos] = ' ';
        pos += 1;

        pos += writeHex(line[pos..], secret);
        line[pos] = '\n';
        pos += 1;

        self.writer.writeAll(line[0..pos]) catch {};
        self.writer.flush() catch {};
    }

    fn writeHex(dest: []u8, bytes: []const u8) usize {
        const hex = "0123456789abcdef";
        for (bytes, 0..) |b, i| {
            dest[i * 2] = hex[b >> 4];
            dest[i * 2 + 1] = hex[b & 0x0f];
        }
        return bytes.len * 2;
    }
};

pub const HandshakeMessage = struct {
    hs_type: wire.HandshakeType,
    /// Full message including 4-byte handshake header (feed directly to `Transcript`).
    raw: []const u8,
    /// Payload following the 4-byte handshake header.
    body: []const u8,
};

/// Maximum assembled handshake message size (supports multi-cert chains cleanly on stack).
pub const max_handshake_msg_len: usize = 48 * 1024;

pub const HandshakeStream = struct {
    input: *Io.Reader,
    output: *Io.Writer,

    read_cipher: ?crypto.TrafficCipher = null,
    read_seq: u64 = 0,

    write_cipher: ?crypto.TrafficCipher = null,
    write_seq: u64 = 0,

    /// Pending decrypted/cleartext handshake bytes not yet parsed into full messages.
    pending_buf: [max_handshake_msg_len]u8 = undefined,
    pending_start: usize = 0,
    pending_end: usize = 0,

    /// Allow TLS 1.3 middlebox dummy ChangeCipherSpec records between hellos and Finished.
    allow_tls13_ccs: bool = false,
    ccs_seen_count: u8 = 0,
    peer_alert: ?wire.Alert = null,

    pub fn init(input: *Io.Reader, output: *Io.Writer) HandshakeStream {
        std.debug.assert(input.buffer.len >= wire.max_ciphertext_record_len);
        std.debug.assert(output.buffer.len >= 2048);
        return .{ .input = input, .output = output };
    }

    pub fn deinit(self: *HandshakeStream) void {
        if (self.read_cipher) |*c| c.deinit();
        if (self.write_cipher) |*c| c.deinit();
        std.crypto.secureZero(u8, &self.pending_buf);
    }

    /// Rejects any leftover handshake bytes from the previous encryption epoch.
    pub fn expectAligned(self: *const HandshakeStream) !void {
        if (self.pending_start != self.pending_end) return error.TlsUnexpectedMessage;
    }

    pub fn setReadCipher(self: *HandshakeStream, cipher: crypto.TrafficCipher) !void {
        try self.expectAligned();
        if (self.read_cipher) |*old| old.deinit();
        self.read_cipher = cipher;
        self.read_seq = 0;
    }

    pub fn setWriteCipher(self: *HandshakeStream, cipher: crypto.TrafficCipher) void {
        if (self.write_cipher) |*old| old.deinit();
        self.write_cipher = cipher;
        self.write_seq = 0;
    }

    /// Reads the next complete handshake message, transparently reassembling fragments
    /// across records and yielding coalesced messages one at a time.
    pub fn nextMessage(self: *HandshakeStream) !HandshakeMessage {
        while (true) {
            const avail = self.pending_end - self.pending_start;
            if (avail >= wire.handshake_header_len) {
                const start = self.pending_start;
                const hs_type: wire.HandshakeType = @fromBackingInt(self.pending_buf[start]);
                const body_len: usize = mem.readInt(u24, self.pending_buf[start + 1 ..][0..3], .big);
                const total_len = wire.handshake_header_len + body_len;
                if (total_len > max_handshake_msg_len) return error.TlsRecordOverflow;
                if (avail >= total_len) {
                    self.pending_start += total_len;
                    const raw = self.pending_buf[start .. start + total_len];
                    return .{
                        .hs_type = hs_type,
                        .raw = raw,
                        .body = raw[wire.handshake_header_len..],
                    };
                }
            }

            // Compact pending buffer before appending the next record's bytes.
            if (self.pending_start > 0) {
                const unread = self.pending_end - self.pending_start;
                if (unread > 0) {
                    mem.copyForwards(u8, self.pending_buf[0..unread], self.pending_buf[self.pending_start..self.pending_end]);
                }
                self.pending_start = 0;
                self.pending_end = unread;
            }

            try self.pumpHandshakeRecord();
        }
    }

    /// Reads an unencrypted TLS 1.2 `ChangeCipherSpec` record (must be aligned).
    pub fn expectTls12ChangeCipherSpec(self: *HandshakeStream) !void {
        try self.expectAligned();
        const hdr_bytes = (self.input.takeArray(wire.record_header_len) catch |err| return mapReadErr(err)).*;
        const hdr = wire.RecordHeader.parse(hdr_bytes);
        if (hdr.content_type == .alert and hdr.length == 2) {
            const raw = self.input.take(2) catch |err| return mapReadErr(err);
            return self.handleAlert(raw[0..2].*);
        }
        if (hdr.content_type != .change_cipher_spec or hdr.length != 1) {
            return error.TlsUnexpectedMessage;
        }
        const b = self.input.takeByte() catch |err| return mapReadErr(err);
        if (b != 1) return error.TlsIllegalParameter;
    }

    /// Sends one or more handshake records (plaintext or encrypted depending on `write_cipher`),
    /// fragmenting automatically if `hs_bytes.len` exceeds the single-record capacity.
    pub fn writeHandshake(self: *HandshakeStream, hs_bytes: []const u8) !void {
        if (self.write_cipher) |cipher| {
            const overhead = cipher.recordOverhead();
            const max_chunk = @min(wire.max_cleartext_len, self.output.buffer.len - overhead);
            var off: usize = 0;
            while (off < hs_bytes.len) {
                const n = @min(hs_bytes.len - off, max_chunk);
                const total = n + overhead;
                const dest = self.output.writableSliceGreedy(total) catch return error.WriteFailed;
                const written = cipher.encryptRecord(self.write_seq, .handshake, hs_bytes[off .. off + n], dest);
                self.output.advance(written);
                self.write_seq += 1;
                off += n;
            }
        } else {
            const max_chunk = @min(wire.max_cleartext_len, self.output.buffer.len - wire.record_header_len);
            var off: usize = 0;
            while (off < hs_bytes.len) {
                const n = @min(hs_bytes.len - off, max_chunk);
                const hdr: wire.RecordHeader = .{
                    .content_type = .handshake,
                    .legacy_version = .tls_1_2,
                    .length = @intCast(n),
                };
                self.output.writeAll(&hdr.encode()) catch return error.WriteFailed;
                self.output.writeAll(hs_bytes[off .. off + n]) catch return error.WriteFailed;
                off += n;
            }
        }
    }

    /// Sends an unencrypted legacy ChangeCipherSpec record (TLS 1.2 or TLS 1.3 middlebox compat).
    pub fn writeChangeCipherSpec(self: *HandshakeStream) !void {
        self.output.writeAll(&wire.change_cipher_spec_record) catch return error.WriteFailed;
    }

    pub fn flush(self: *HandshakeStream) !void {
        self.output.flush() catch return error.WriteFailed;
    }

    /// Best-effort fatal alert transmission on handshake failure.
    pub fn sendFatalAlert(self: *HandshakeStream, desc: wire.Alert.Description) void {
        const alert_bytes = wire.Alert.fatal(desc).toBytes();
        if (self.write_cipher) |cipher| {
            const total = alert_bytes.len + cipher.recordOverhead();
            const dest = self.output.writableSliceGreedy(total) catch return;
            const written = cipher.encryptRecord(self.write_seq, .alert, &alert_bytes, dest);
            self.output.advance(written);
            self.write_seq += 1;
        } else {
            const hdr: wire.RecordHeader = .{
                .content_type = .alert,
                .legacy_version = .tls_1_2,
                .length = 2,
            };
            self.output.writeAll(&hdr.encode()) catch return;
            self.output.writeAll(&alert_bytes) catch return;
        }
        self.output.flush() catch {};
    }

    fn pumpHandshakeRecord(self: *HandshakeStream) !void {
        while (true) {
            const hdr_bytes = (self.input.takeArray(wire.record_header_len) catch |err| return mapReadErr(err)).*;
            const hdr = wire.RecordHeader.parse(hdr_bytes);
            if (hdr.length > wire.max_ciphertext_len) return error.TlsRecordOverflow;

            // Validate legacy_record_version on plaintext records (0x0300..0x0303 tolerated per RFC 8446 §5.1).
            if (self.read_cipher == null) {
                const lv = @backingInt(hdr.legacy_version);
                if ((lv >> 8) != 0x03 or (lv & 0xff) > 0x04) return error.TlsIllegalParameter;
            }

            const payload = self.input.take(hdr.length) catch |err| return mapReadErr(err);

            // Handle unencrypted TLS 1.3 middlebox ChangeCipherSpec & unencrypted alerts.
            if (hdr.content_type == .change_cipher_spec) {
                if (!self.allow_tls13_ccs) return error.TlsUnexpectedMessage;
                if (payload.len != 1 or payload[0] != 1) return error.TlsIllegalParameter;
                self.ccs_seen_count += 1;
                if (self.ccs_seen_count > 2) return error.TlsUnexpectedMessage;
                continue;
            }
            if (hdr.content_type == .alert and payload.len == 2 and (self.read_cipher == null or self.read_cipher.?.isTls13())) {
                return self.handleAlert(payload[0..2].*);
            }

            const rec: crypto.DecryptResult = if (self.read_cipher) |cipher| blk: {
                const dec = try cipher.decryptRecordInPlace(self.read_seq, hdr, hdr_bytes, payload);
                self.read_seq += 1;
                break :blk dec;
            } else blk: {
                if (payload.len > wire.max_cleartext_len) return error.TlsRecordOverflow;
                break :blk .{ .content_type = hdr.content_type, .plaintext = payload };
            };

            switch (rec.content_type) {
                .handshake => {
                    if (rec.plaintext.len == 0) return error.TlsUnexpectedMessage;
                    if (self.pending_end + rec.plaintext.len > self.pending_buf.len) {
                        return error.TlsRecordOverflow;
                    }
                    @memcpy(self.pending_buf[self.pending_end..][0..rec.plaintext.len], rec.plaintext);
                    self.pending_end += rec.plaintext.len;
                    return;
                },
                .alert => {
                    if (rec.plaintext.len != 2) return error.TlsDecodeError;
                    return self.handleAlert(rec.plaintext[0..2].*);
                },
                else => return error.TlsUnexpectedMessage,
            }
        }
    }

    fn handleAlert(self: *HandshakeStream, bytes: [2]u8) anyerror {
        const alert = wire.Alert.fromBytes(bytes);
        self.peer_alert = alert;
        return alert.description.toError();
    }

    fn mapReadErr(err: Io.Reader.Error) error{ TlsConnectionTruncated, ReadFailed } {
        return switch (err) {
            error.EndOfStream => error.TlsConnectionTruncated,
            error.ReadFailed => error.ReadFailed,
        };
    }
};

/// Returns true if `host` is a raw IPv4 or IPv6 literal (RFC 6066 §3 forbids IP literals in SNI).
pub fn isIpLiteral(host: []const u8) bool {
    if (host.len == 0) return false;
    if (mem.findScalar(u8, host, ':') != null) return true; // IPv6
    var dots: usize = 0;
    for (host) |c| {
        if (c == '.') {
            dots += 1;
        } else if (c < '0' or c > '9') {
            return false;
        }
    }
    return dots == 3;
}
