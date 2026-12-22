//! Shared handshake record framing, message reassembly, TLS 1.3 message helpers,
//! alert reporting, and NSS KeyLog.
//!
//! Enforces strict cross-epoch alignment (`expectAligned`) so unconsumed handshake
//! bytes from an earlier encryption epoch can never leak across a key change.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const wire = @import("../wire.zig");
const crypto = @import("../crypto.zig");
const cert = @import("../cert.zig");

/// NSS Key Log callback (Wireshark `SSLKEYLOGFILE` format).
pub const KeyLog = struct {
    writer: *Io.Writer,

    pub fn writeSecret(self: KeyLog, label: []const u8, client_random: *const [32]u8, secret: []const u8) void {
        var line: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &line);
        std.debug.assert(label.len + 1 + 64 + 1 + secret.len * 2 + 1 <= line.len);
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

/// Resolved CSPRNG and wall-clock timestamp for a handshake.
/// Must be initialized in-place via `init()` so `rng` remains valid if backed by `rng_source`.
pub const Runtime = struct {
    rng_source: std.Random.IoSource = undefined,
    rng: std.Random = undefined,
    now_sec: i64 = 0,

    pub fn init(
        self: *Runtime,
        rng_opt: ?std.Random,
        now_opt: ?Io.Timestamp,
        io_opt: ?Io,
    ) error{TlsMissingIo}!void {
        self.rng = if (rng_opt) |r| r else blk: {
            const io = io_opt orelse return error.TlsMissingIo;
            self.rng_source = .{ .io = io };
            break :blk self.rng_source.interface();
        };
        const ts: Io.Timestamp = if (now_opt) |t| t else blk: {
            const io = io_opt orelse return error.TlsMissingIo;
            break :blk Io.Timestamp.now(io, .real);
        };
        self.now_sec = ts.toSeconds();
    }
};

/// Sends a best-effort fatal alert on local protocol failure and populates `alert_out`.
pub fn finishError(stream: *HandshakeStream, alert_out: ?*wire.Alert, err: anyerror) void {
    const local_desc = if (stream.peer_alert == null) wire.alertForError(err) else null;
    if (local_desc) |desc| stream.sendFatalAlert(desc);
    if (alert_out) |out| {
        out.* = stream.peer_alert orelse
            if (local_desc) |desc| wire.Alert.fatal(desc) else wire.Alert.fatal(.internal_error);
    }
}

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

    pub fn init(input: *Io.Reader, output: *Io.Writer) error{TlsBufferTooSmall}!HandshakeStream {
        if (input.buffer.len < wire.max_ciphertext_record_len or output.buffer.len < wire.min_output_buffer_len) {
            return error.TlsBufferTooSmall;
        }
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
        try self.writeHandshakeSlices(&.{hs_bytes});
    }

    /// Streams vectored handshake slices into full-size TLS records without an intermediate
    /// stack copy (encrypts directly in place inside `output.buffer`).
    pub fn writeHandshakeSlices(self: *HandshakeStream, slices: []const []const u8) !void {
        var total_rem: usize = 0;
        for (slices) |s| total_rem += s.len;
        if (total_rem == 0) return;

        var slice_idx: usize = 0;
        var slice_off: usize = 0;

        if (self.write_cipher) |cipher| {
            const overhead = cipher.recordOverhead();
            const pt_off = cipher.plaintextOffset();
            const max_chunk = @min(wire.max_cleartext_len, self.output.buffer.len - overhead);
            while (total_rem > 0) {
                const n = @min(total_rem, max_chunk);
                const dest = self.output.writableSliceGreedy(n + overhead) catch return error.WriteFailed;
                copyFromSlices(dest[pt_off..][0..n], slices, &slice_idx, &slice_off);
                const written = cipher.encryptRecord(self.write_seq, .handshake, dest[pt_off..][0..n], dest);
                self.output.advance(written);
                self.write_seq += 1;
                total_rem -= n;
            }
        } else {
            const max_chunk = @min(wire.max_cleartext_len, self.output.buffer.len - wire.record_header_len);
            while (total_rem > 0) {
                const n = @min(total_rem, max_chunk);
                const hdr: wire.RecordHeader = .{
                    .content_type = .handshake,
                    .legacy_version = .tls_1_2,
                    .length = @intCast(n),
                };
                self.output.writeAll(&hdr.encode()) catch return error.WriteFailed;
                var left = n;
                while (left > 0) {
                    const cur = slices[slice_idx][slice_off..];
                    const take = @min(left, cur.len);
                    self.output.writeAll(cur[0..take]) catch return error.WriteFailed;
                    slice_off += take;
                    if (slice_off == slices[slice_idx].len) {
                        slice_idx += 1;
                        slice_off = 0;
                    }
                    left -= take;
                }
                total_rem -= n;
            }
        }
    }

    fn copyFromSlices(dest: []u8, slices: []const []const u8, idx: *usize, off: *usize) void {
        var out_pos: usize = 0;
        while (out_pos < dest.len) {
            const cur = slices[idx.*][off.*..];
            const take = @min(dest.len - out_pos, cur.len);
            @memcpy(dest[out_pos..][0..take], cur[0..take]);
            out_pos += take;
            off.* += take;
            if (off.* == slices[idx.*].len) {
                idx.* += 1;
                off.* = 0;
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
                // RFC 8446 §5.1: CCS must not interleave mid-fragmented handshake message.
                if (self.pending_start != self.pending_end) return error.TlsUnexpectedMessage;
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

/// Sends a TLS 1.3 or TLS 1.2 `Certificate` message without large stack buffers.
pub fn sendCertificate(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    version: wire.Version,
    pair: *const cert.CertKeyPair,
) !void {
    const max_certs = 16;
    const count = pair.certCount();
    if (count == 0 or count > max_certs) return error.TlsIllegalParameter;

    var list_len: usize = 0;
    for (0..count) |i| {
        const der_len = pair.certAt(i).len;
        if (der_len > std.math.maxInt(u24)) return error.TlsBufferTooSmall;
        list_len += 3 + der_len + if (version == .tls_1_3) @as(usize, 2) else @as(usize, 0);
    }
    const list_len_u24 = std.math.cast(u24, list_len) orelse return error.TlsBufferTooSmall;
    const body_len: usize = (if (version == .tls_1_3) @as(usize, 1) else @as(usize, 0)) + 3 + list_len;
    const body_len_u24 = std.math.cast(u24, body_len) orelse return error.TlsBufferTooSmall;

    var prefix_buf: [8]u8 = undefined;
    var enc = wire.Encoder.init(&prefix_buf);
    enc.writeEnum(wire.HandshakeType.certificate) catch unreachable;
    enc.writeInt(u24, body_len_u24) catch unreachable;
    if (version == .tls_1_3) enc.writeByte(0) catch unreachable; // empty certificate_request_context
    enc.writeInt(u24, list_len_u24) catch unreachable;

    var len_headers: [max_certs][3]u8 = undefined;
    const empty_ext: [2]u8 = .{ 0, 0 };
    var slices: [1 + max_certs * 3][]const u8 = undefined;
    var slice_count: usize = 0;
    slices[slice_count] = enc.written();
    slice_count += 1;

    for (0..count) |i| {
        const der = pair.certAt(i);
        mem.writeInt(u24, &len_headers[i], @intCast(der.len), .big);
        slices[slice_count] = &len_headers[i];
        slice_count += 1;
        slices[slice_count] = der;
        slice_count += 1;
        if (version == .tls_1_3) {
            slices[slice_count] = &empty_ext;
            slice_count += 1;
        }
    }

    for (slices[0..slice_count]) |s| transcript.update(s);
    try stream.writeHandshakeSlices(slices[0..slice_count]);
}

/// Sends a TLS 1.3 `CertificateVerify` message and appends it to `transcript`.
pub fn sendTls13CertificateVerify(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    key: cert.PrivateKey,
    algo: wire.HashAlgo,
    side: crypto.Side,
    rng: std.Random,
) !void {
    const content = crypto.CertVerifyContent.build(side, transcript.peek(algo));
    const sig = try key.sign(content.slice(), rng);

    var buf: [128]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.certificate_verify);
    try enc.writeEnum(key.signatureScheme());
    try enc.writeVec(u16, sig.slice());
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
}

/// Parses and verifies a TLS 1.3 `CertificateVerify` message, then appends it to `transcript`.
pub fn verifyTls13CertificateVerify(
    msg: HandshakeMessage,
    peer_key: *const cert.PeerPublicKey,
    transcript: *crypto.Transcript,
    algo: wire.HashAlgo,
    peer_side: crypto.Side,
) !void {
    if (msg.hs_type != .certificate_verify) return error.TlsUnexpectedMessage;
    var dec = wire.Decoder.init(msg.body);
    const sig_scheme = try dec.readEnum(wire.SignatureScheme);
    const sig = try dec.readVec(u16);
    try dec.expectEmpty();

    const cv_content = crypto.CertVerifyContent.build(peer_side, transcript.peek(algo));
    try peer_key.verifySignature(.tls_1_3, sig_scheme, sig, cv_content.slice());
    transcript.update(msg.raw);
}

/// Sends a `Finished` handshake message; updates `transcript` when non-null.
pub fn sendFinished(
    stream: *HandshakeStream,
    transcript: ?*crypto.Transcript,
    verify_data: []const u8,
) !void {
    var fin_buf: [4 + wire.HashAlgo.max_digest_len]u8 = undefined;
    var enc = wire.Encoder.init(&fin_buf);
    const m = try enc.beginHandshake(.finished);
    try enc.writeSlice(verify_data);
    try enc.endHandshake(m);
    if (transcript) |t| t.update(enc.written());
    try stream.writeHandshake(enc.written());
}

/// Verifies a `Finished` handshake message in constant time; updates `transcript` when non-null.
pub fn verifyFinished(
    msg: HandshakeMessage,
    expected_verify_data: []const u8,
    transcript: ?*crypto.Transcript,
) !void {
    if (msg.hs_type != .finished) return error.TlsUnexpectedMessage;
    if (msg.body.len != expected_verify_data.len) return error.TlsDecodeError;
    if (!crypto.timingSafeEql(expected_verify_data, msg.body)) return error.TlsDecryptError;
    if (transcript) |t| t.update(msg.raw);
}

/// Decodes a single-entry ALPN extension payload (`ServerHello` / `EncryptedExtensions`).
pub fn parseAlpnSingle(ext_dec: *wire.Decoder) ![]const u8 {
    var list = try ext_dec.subDecoder(u16);
    try ext_dec.expectEmpty();
    const proto = try list.readVec(u8);
    if (proto.len == 0) return error.TlsDecodeError;
    try list.expectEmpty();
    return proto;
}

/// Returns true if `host` is a raw IPv4 or IPv6 literal (RFC 6066 §3 forbids IP literals in SNI).
pub fn isIpLiteral(host: []const u8) bool {
    if (host.len == 0) return false;
    if (mem.findScalar(u8, host, ':') != null) return true; // IPv6

    var parts: usize = 0;
    var it = mem.splitScalar(u8, host, '.');
    while (it.next()) |part| {
        if (part.len == 0 or part.len > 3) return false;
        var val: u16 = 0;
        for (part) |c| {
            if (c < '0' or c > '9') return false;
            val = val * 10 + (c - '0');
        }
        if (val > 255) return false;
        parts += 1;
    }
    return parts == 4;
}

test "HandshakeStream reassembles fragmented and coalesced messages and enforces epoch alignment" {
    var in_buf: [wire.max_ciphertext_record_len]u8 = undefined;
    var out_buf: [wire.max_encrypted_record_len]u8 = undefined;

    // Small buffer rejected at init.
    var small_in: [64]u8 = undefined;
    var small_r = Io.Reader.fixed(&small_in);
    var ok_w = Io.Writer.fixed(&out_buf);
    try std.testing.expectError(error.TlsBufferTooSmall, HandshakeStream.init(&small_r, &ok_w));

    // Craft two handshake messages: msg1 split across two records, msg2 coalesced in record 2.
    const msg1 = [_]u8{ @backingInt(wire.HandshakeType.server_hello_done), 0, 0, 2, 0xaa, 0xbb };
    const msg2 = [_]u8{ @backingInt(wire.HandshakeType.finished), 0, 0, 1, 0xcc };
    var pos: usize = 0;
    const rec1_hdr: wire.RecordHeader = .{ .content_type = .handshake, .legacy_version = .tls_1_2, .length = 3 };
    in_buf[pos..][0..5].* = rec1_hdr.encode();
    pos += 5;
    @memcpy(in_buf[pos..][0..3], msg1[0..3]);
    pos += 3;

    const rec2_hdr: wire.RecordHeader = .{ .content_type = .handshake, .legacy_version = .tls_1_2, .length = 3 + msg2.len };
    in_buf[pos..][0..5].* = rec2_hdr.encode();
    pos += 5;
    @memcpy(in_buf[pos..][0..3], msg1[3..6]);
    pos += 3;
    @memcpy(in_buf[pos..][0..msg2.len], &msg2);
    pos += msg2.len;

    var r = Io.Reader.fixed(&in_buf);
    r.end = pos;
    var stream = try HandshakeStream.init(&r, &ok_w);
    defer stream.deinit();

    const m1 = try stream.nextMessage();
    try std.testing.expectEqual(wire.HandshakeType.server_hello_done, m1.hs_type);
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, m1.body);
    // Unconsumed msg2 remains buffered -> epoch switch must be rejected!
    try std.testing.expectError(error.TlsUnexpectedMessage, stream.expectAligned());

    const m2 = try stream.nextMessage();
    try std.testing.expectEqual(wire.HandshakeType.finished, m2.hs_type);
    try std.testing.expectEqualSlices(u8, &.{0xcc}, m2.body);
    try stream.expectAligned();
}

test "HandshakeStream rejects mid-fragment CCS and validates isIpLiteral and KeyLog" {
    var in_buf: [wire.max_ciphertext_record_len]u8 = undefined;
    var out_buf: [wire.max_encrypted_record_len]u8 = undefined;
    var pos: usize = 0;

    // Record 1: partial 2 bytes of a handshake message.
    const rec1: wire.RecordHeader = .{ .content_type = .handshake, .legacy_version = .tls_1_2, .length = 2 };
    in_buf[pos..][0..5].* = rec1.encode();
    pos += 5;
    in_buf[pos..][0..2].* = .{ @backingInt(wire.HandshakeType.finished), 0 };
    pos += 2;
    // Record 2: ChangeCipherSpec interleaved mid-fragment -> must fail.
    @memcpy(in_buf[pos..][0..wire.change_cipher_spec_record.len], &wire.change_cipher_spec_record);
    pos += wire.change_cipher_spec_record.len;

    var r = Io.Reader.fixed(&in_buf);
    r.end = pos;
    var w = Io.Writer.fixed(&out_buf);
    var stream = try HandshakeStream.init(&r, &w);
    defer stream.deinit();
    stream.allow_tls13_ccs = true;
    try std.testing.expectError(error.TlsUnexpectedMessage, stream.nextMessage());

    try std.testing.expect(isIpLiteral("127.0.0.1"));
    try std.testing.expect(isIpLiteral("0.0.0.0"));
    try std.testing.expect(isIpLiteral("::1"));
    try std.testing.expect(!isIpLiteral(""));
    try std.testing.expect(!isIpLiteral("example.com"));
    try std.testing.expect(!isIpLiteral("256.0.0.1"));
    try std.testing.expect(!isIpLiteral("1.2.3."));

    var kl_buf: [256]u8 = undefined;
    var kl_w = Io.Writer.fixed(&kl_buf);
    const kl: KeyLog = .{ .writer = &kl_w };
    const rand: [32]u8 = @splat(0xab);
    kl.writeSecret("CLIENT_RANDOM", &rand, &.{ 0x01, 0xef });
    try std.testing.expect(mem.startsWith(u8, kl_w.buffered(), "CLIENT_RANDOM abab"));
    try std.testing.expect(mem.endsWith(u8, kl_w.buffered(), " 01ef\n"));
}
