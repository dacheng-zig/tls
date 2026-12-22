//! TLS cryptographic primitives built on Zig `std.crypto`:
//! transcript hashing, TLS 1.3 key schedule, TLS 1.2 PRF, in-place AEAD
//! traffic ciphers, and ephemeral key exchange (X25519MLKEM768/X25519/P-256/P-384).

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const wire = @import("wire.zig");

const Sha256 = crypto.hash.sha2.Sha256;
const Sha384 = crypto.hash.sha2.Sha384;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = crypto.auth.hmac.sha2.HmacSha384;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HkdfSha384 = crypto.kdf.hkdf.Hkdf(HmacSha384);

const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;

const X25519 = crypto.dh.X25519;
const P256 = crypto.ecc.P256;
const P384 = crypto.ecc.P384;
const MLKem768 = crypto.kem.ml_kem.MLKem768;

pub const HashBuf = struct {
    buf: [wire.HashAlgo.max_digest_len]u8 = @splat(0),
    len: usize = 0,

    pub fn slice(self: *const HashBuf) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn sliceMut(self: *HashBuf) []u8 {
        return self.buf[0..self.len];
    }

    pub fn fromSlice(data: []const u8) HashBuf {
        var out: HashBuf = .{ .len = data.len };
        @memcpy(out.buf[0..data.len], data);
        return out;
    }

    pub fn zero(self: *HashBuf) void {
        crypto.secureZero(u8, &self.buf);
        self.len = 0;
    }
};

/// Dual-hash handshake transcript: feeds both SHA-256 and SHA-384 until the
/// negotiated cipher suite fixes the hash algorithm, then maintains the active one.
pub const Transcript = struct {
    sha256: Sha256 = Sha256.init(.{}),
    sha384: Sha384 = Sha384.init(.{}),
    selected: ?wire.HashAlgo = null,

    pub fn init() Transcript {
        return .{};
    }

    pub fn select(self: *Transcript, algo: wire.HashAlgo) void {
        self.selected = algo;
    }

    pub fn update(self: *Transcript, data: []const u8) void {
        if (self.selected) |algo| {
            switch (algo) {
                .sha256 => self.sha256.update(data),
                .sha384 => self.sha384.update(data),
            }
        } else {
            self.sha256.update(data);
            self.sha384.update(data);
        }
    }

    pub fn peek(self: *const Transcript, algo: wire.HashAlgo) HashBuf {
        var out: HashBuf = .{ .len = algo.digestLen() };
        switch (algo) {
            .sha256 => {
                var copy = self.sha256;
                copy.final(out.buf[0..32]);
            },
            .sha384 => {
                var copy = self.sha384;
                copy.final(out.buf[0..48]);
            },
        }
        return out;
    }

    /// RFC 8446 §4.4.1: Replace ClientHello1 in the transcript with a synthetic
    /// `message_hash` handshake message before feeding HelloRetryRequest.
    pub fn replaceWithMessageHash(self: *Transcript, algo: wire.HashAlgo) void {
        const ch1_hash = self.peek(algo);
        const header: [4]u8 = .{
            @backingInt(wire.HandshakeType.message_hash),
            0,
            0,
            @intCast(ch1_hash.len),
        };
        switch (algo) {
            .sha256 => self.sha256 = Sha256.init(.{}),
            .sha384 => self.sha384 = Sha384.init(.{}),
        }
        self.selected = algo;
        self.update(&header);
        self.update(ch1_hash.slice());
    }

    pub fn emptyHash(algo: wire.HashAlgo) HashBuf {
        var out: HashBuf = .{ .len = algo.digestLen() };
        switch (algo) {
            .sha256 => Sha256.hash("", out.buf[0..32], .{}),
            .sha384 => Sha384.hash("", out.buf[0..48], .{}),
        }
        return out;
    }
};

pub const Side = enum { client, server };

/// Builds RFC 8446 §4.4.3 CertificateVerify signed content:
/// 64 spaces || context_string || 0x00 || Transcript-Hash.
pub const CertVerifyContent = struct {
    buf: [64 + 34 + wire.HashAlgo.max_digest_len]u8 = undefined,
    len: usize = 0,

    pub fn build(side: Side, transcript_hash: HashBuf) CertVerifyContent {
        const context: []const u8 = switch (side) {
            .server => "TLS 1.3, server CertificateVerify\x00",
            .client => "TLS 1.3, client CertificateVerify\x00",
        };
        var out: CertVerifyContent = .{ .len = 64 + context.len + transcript_hash.len };
        @memset(out.buf[0..64], 0x20);
        @memcpy(out.buf[64..][0..context.len], context);
        @memcpy(out.buf[64 + context.len ..][0..transcript_hash.len], transcript_hash.slice());
        return out;
    }

    pub fn slice(self: *const CertVerifyContent) []const u8 {
        return self.buf[0..self.len];
    }
};

pub fn hmac(algo: wire.HashAlgo, key: []const u8, msg: []const u8) HashBuf {
    var out: HashBuf = .{ .len = algo.digestLen() };
    switch (algo) {
        .sha256 => HmacSha256.create(out.buf[0..32], msg, key),
        .sha384 => HmacSha384.create(out.buf[0..48], msg, key),
    }
    return out;
}

/// Constant-time equality for TLS verify_data / MAC slices (12, 32, or 48 bytes).
pub fn timingSafeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    return switch (a.len) {
        12 => crypto.timing_safe.eql([12]u8, a[0..12].*, b[0..12].*),
        32 => crypto.timing_safe.eql([32]u8, a[0..32].*, b[0..32].*),
        48 => crypto.timing_safe.eql([48]u8, a[0..48].*, b[0..48].*),
        else => blk: {
            var diff: u8 = 0;
            for (a, b) |x, y| diff |= x ^ y;
            break :blk diff == 0;
        },
    };
}

pub fn hkdfExtract(algo: wire.HashAlgo, salt: []const u8, ikm: []const u8) HashBuf {
    var out: HashBuf = .{ .len = algo.digestLen() };
    switch (algo) {
        .sha256 => out.buf[0..32].* = HkdfSha256.extract(salt, ikm),
        .sha384 => out.buf[0..48].* = HkdfSha384.extract(salt, ikm),
    }
    return out;
}

/// RFC 8446 §7.1: `HKDF-Expand-Label(Secret, Label, Context, Length)`.
pub fn hkdfExpandLabel(
    algo: wire.HashAlgo,
    secret: []const u8,
    label: []const u8,
    context: []const u8,
    out: []u8,
) void {
    std.debug.assert(label.len <= 249);
    std.debug.assert(context.len <= 255);

    var hkdf_label: [2 + 1 + 6 + 249 + 1 + 255]u8 = undefined;
    var enc = wire.Encoder.init(&hkdf_label);
    enc.writeInt(u16, @intCast(out.len)) catch unreachable;
    enc.writeByte(@intCast(6 + label.len)) catch unreachable;
    enc.writeSlice("tls13 ") catch unreachable;
    enc.writeSlice(label) catch unreachable;
    enc.writeByte(@intCast(context.len)) catch unreachable;
    enc.writeSlice(context) catch unreachable;

    switch (algo) {
        .sha256 => HkdfSha256.expand(out, enc.written(), secret[0..32].*),
        .sha384 => HkdfSha384.expand(out, enc.written(), secret[0..48].*),
    }
}

/// RFC 8446 §7.1: `Derive-Secret(Secret, Label, Messages)`.
pub fn deriveSecret(
    algo: wire.HashAlgo,
    secret: []const u8,
    label: []const u8,
    transcript_hash: []const u8,
) HashBuf {
    var out: HashBuf = .{ .len = algo.digestLen() };
    hkdfExpandLabel(algo, secret, label, transcript_hash, out.sliceMut());
    return out;
}

/// RFC 8446 §7.1 TLS 1.3 Key Schedule.
pub const KeySchedule = struct {
    algo: wire.HashAlgo,
    secret: HashBuf,
    stage: Stage = .early,

    pub const Stage = enum { early, handshake, master };

    pub fn init(algo: wire.HashAlgo) KeySchedule {
        const zeros: [wire.HashAlgo.max_digest_len]u8 = @splat(0);
        const z = zeros[0..algo.digestLen()];
        return .{
            .algo = algo,
            .secret = hkdfExtract(algo, z, z),
        };
    }

    pub fn deinit(self: *KeySchedule) void {
        self.secret.zero();
    }

    pub const TrafficSecrets = struct {
        client: HashBuf,
        server: HashBuf,

        pub fn deinit(self: *TrafficSecrets) void {
            self.client.zero();
            self.server.zero();
        }
    };

    /// Advances Early Secret -> Handshake Secret and derives `c/s hs traffic`.
    pub fn deriveHandshakeTraffic(
        self: *KeySchedule,
        shared_secret: []const u8,
        hello_hash: HashBuf,
    ) TrafficSecrets {
        std.debug.assert(self.stage == .early);
        const empty = Transcript.emptyHash(self.algo);
        var derived = deriveSecret(self.algo, self.secret.slice(), "derived", empty.slice());
        defer derived.zero();
        self.secret = hkdfExtract(self.algo, derived.slice(), shared_secret);
        self.stage = .handshake;
        return .{
            .client = deriveSecret(self.algo, self.secret.slice(), "c hs traffic", hello_hash.slice()),
            .server = deriveSecret(self.algo, self.secret.slice(), "s hs traffic", hello_hash.slice()),
        };
    }

    /// Advances Handshake Secret -> Master Secret and derives `c/s ap traffic`.
    pub fn deriveAppTraffic(
        self: *KeySchedule,
        server_finished_hash: HashBuf,
    ) TrafficSecrets {
        std.debug.assert(self.stage == .handshake);
        const empty = Transcript.emptyHash(self.algo);
        const zeros: [wire.HashAlgo.max_digest_len]u8 = @splat(0);
        var derived = deriveSecret(self.algo, self.secret.slice(), "derived", empty.slice());
        defer derived.zero();
        self.secret = hkdfExtract(self.algo, derived.slice(), zeros[0..self.algo.digestLen()]);
        self.stage = .master;
        return .{
            .client = deriveSecret(self.algo, self.secret.slice(), "c ap traffic", server_finished_hash.slice()),
            .server = deriveSecret(self.algo, self.secret.slice(), "s ap traffic", server_finished_hash.slice()),
        };
    }

    pub fn finishedKey(algo: wire.HashAlgo, base_key: []const u8) HashBuf {
        var out: HashBuf = .{ .len = algo.digestLen() };
        hkdfExpandLabel(algo, base_key, "finished", "", out.sliceMut());
        return out;
    }

    pub fn finishedVerifyData(algo: wire.HashAlgo, base_key: []const u8, transcript_hash: HashBuf) HashBuf {
        var fk = finishedKey(algo, base_key);
        defer fk.zero();
        return hmac(algo, fk.slice(), transcript_hash.slice());
    }

    pub fn nextTrafficSecret(algo: wire.HashAlgo, current_secret: []const u8) HashBuf {
        var out: HashBuf = .{ .len = algo.digestLen() };
        hkdfExpandLabel(algo, current_secret, "traffic upd", "", out.sliceMut());
        return out;
    }
};

/// RFC 5246 §5 TLS 1.2 PRF (P_SHA256 / P_SHA384).
pub fn tls12Prf(
    algo: wire.HashAlgo,
    secret: []const u8,
    label: []const u8,
    seeds: []const []const u8,
    out: []u8,
) void {
    switch (algo) {
        .sha256 => tls12PrfImpl(HmacSha256, secret, label, seeds, out),
        .sha384 => tls12PrfImpl(HmacSha384, secret, label, seeds, out),
    }
}

fn tls12PrfImpl(
    comptime Hmac: type,
    secret: []const u8,
    label: []const u8,
    seeds: []const []const u8,
    out: []u8,
) void {
    // A(1) = HMAC(secret, label || seed)
    var a: [Hmac.mac_length]u8 = undefined;
    {
        var mac = Hmac.init(secret);
        mac.update(label);
        for (seeds) |s| mac.update(s);
        mac.final(&a);
    }

    var block: [Hmac.mac_length]u8 = undefined;
    defer crypto.secureZero(u8, &block);

    var written: usize = 0;
    while (written < out.len) {
        var mac = Hmac.init(secret);
        mac.update(&a);
        mac.update(label);
        for (seeds) |s| mac.update(s);
        mac.final(&block);

        const n = @min(block.len, out.len - written);
        @memcpy(out[written..][0..n], block[0..n]);
        written += n;

        if (written < out.len) {
            // A(i+1) = HMAC(secret, A(i))
            var next_a: [Hmac.mac_length]u8 = undefined;
            Hmac.create(&next_a, &a, secret);
            a = next_a;
        }
    }
    crypto.secureZero(u8, &a);
}

pub fn tls12MasterSecret(
    algo: wire.HashAlgo,
    pre_master_secret: []const u8,
    client_random: *const [32]u8,
    server_random: *const [32]u8,
) [48]u8 {
    var master: [48]u8 = undefined;
    tls12Prf(algo, pre_master_secret, "master secret", &.{ client_random, server_random }, &master);
    return master;
}

/// RFC 7627 Extended Master Secret derivation.
pub fn tls12ExtendedMasterSecret(
    algo: wire.HashAlgo,
    pre_master_secret: []const u8,
    session_hash: HashBuf,
) [48]u8 {
    var master: [48]u8 = undefined;
    tls12Prf(algo, pre_master_secret, "extended master secret", &.{session_hash.slice()}, &master);
    return master;
}

pub fn tls12VerifyData(
    algo: wire.HashAlgo,
    master_secret: *const [48]u8,
    side: Side,
    transcript_hash: HashBuf,
) [12]u8 {
    const label = switch (side) {
        .client => "client finished",
        .server => "server finished",
    };
    var out: [12]u8 = undefined;
    tls12Prf(algo, master_secret, label, &.{transcript_hash.slice()}, &out);
    return out;
}

pub const DecryptResult = struct {
    content_type: wire.ContentType,
    plaintext: []u8,
};

/// Single-direction AEAD cipher state. Owning separate `TrafficCipher` instances
/// for reading and writing allows lock-free concurrent full-duplex I/O.
pub const TrafficCipher = union(enum) {
    tls13_aes128_gcm: struct { key: [16]u8, iv: [12]u8, secret: [32]u8 },
    tls13_aes256_gcm: struct { key: [32]u8, iv: [12]u8, secret: [48]u8 },
    tls13_chacha20: struct { key: [32]u8, iv: [12]u8, secret: [32]u8 },
    tls12_aes128_gcm: struct { key: [16]u8, implicit_iv: [4]u8 },
    tls12_aes256_gcm: struct { key: [32]u8, implicit_iv: [4]u8 },
    tls12_chacha20: struct { key: [32]u8, iv: [12]u8 },

    pub fn deinit(self: *TrafficCipher) void {
        crypto.secureZero(u8, mem.asBytes(self));
    }

    pub fn fromTls13Secret(suite: wire.CipherSuite, secret: HashBuf) TrafficCipher {
        return switch (suite) {
            .TLS_AES_128_GCM_SHA256 => blk: {
                var key: [16]u8 = undefined;
                var iv: [12]u8 = undefined;
                hkdfExpandLabel(.sha256, secret.slice(), "key", "", &key);
                hkdfExpandLabel(.sha256, secret.slice(), "iv", "", &iv);
                break :blk .{ .tls13_aes128_gcm = .{ .key = key, .iv = iv, .secret = secret.buf[0..32].* } };
            },
            .TLS_AES_256_GCM_SHA384 => blk: {
                var key: [32]u8 = undefined;
                var iv: [12]u8 = undefined;
                hkdfExpandLabel(.sha384, secret.slice(), "key", "", &key);
                hkdfExpandLabel(.sha384, secret.slice(), "iv", "", &iv);
                break :blk .{ .tls13_aes256_gcm = .{ .key = key, .iv = iv, .secret = secret.buf[0..48].* } };
            },
            .TLS_CHACHA20_POLY1305_SHA256 => blk: {
                var key: [32]u8 = undefined;
                var iv: [12]u8 = undefined;
                hkdfExpandLabel(.sha256, secret.slice(), "key", "", &key);
                hkdfExpandLabel(.sha256, secret.slice(), "iv", "", &iv);
                break :blk .{ .tls13_chacha20 = .{ .key = key, .iv = iv, .secret = secret.buf[0..32].* } };
            },
            else => unreachable,
        };
    }

    pub const Pair = struct {
        client_write: TrafficCipher,
        server_write: TrafficCipher,
    };

    /// Derives both directional TLS 1.2 AEAD ciphers from the master secret.
    pub fn fromTls12Master(
        suite: wire.CipherSuite,
        master_secret: *const [48]u8,
        client_random: *const [32]u8,
        server_random: *const [32]u8,
    ) Pair {
        const algo = suite.hashAlgo().?;
        return switch (suite) {
            .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            => blk: {
                var kb: [16 + 16 + 4 + 4]u8 = undefined;
                defer crypto.secureZero(u8, &kb);
                tls12Prf(algo, master_secret, "key expansion", &.{ server_random, client_random }, &kb);
                break :blk .{
                    .client_write = .{ .tls12_aes128_gcm = .{ .key = kb[0..16].*, .implicit_iv = kb[32..36].* } },
                    .server_write = .{ .tls12_aes128_gcm = .{ .key = kb[16..32].*, .implicit_iv = kb[36..40].* } },
                };
            },
            .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            => blk: {
                var kb: [32 + 32 + 4 + 4]u8 = undefined;
                defer crypto.secureZero(u8, &kb);
                tls12Prf(algo, master_secret, "key expansion", &.{ server_random, client_random }, &kb);
                break :blk .{
                    .client_write = .{ .tls12_aes256_gcm = .{ .key = kb[0..32].*, .implicit_iv = kb[64..68].* } },
                    .server_write = .{ .tls12_aes256_gcm = .{ .key = kb[32..64].*, .implicit_iv = kb[68..72].* } },
                };
            },
            .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            => blk: {
                var kb: [32 + 32 + 12 + 12]u8 = undefined;
                defer crypto.secureZero(u8, &kb);
                tls12Prf(algo, master_secret, "key expansion", &.{ server_random, client_random }, &kb);
                break :blk .{
                    .client_write = .{ .tls12_chacha20 = .{ .key = kb[0..32].*, .iv = kb[64..76].* } },
                    .server_write = .{ .tls12_chacha20 = .{ .key = kb[32..64].*, .iv = kb[76..88].* } },
                };
            },
            else => unreachable,
        };
    }

    /// RFC 8446 §7.2: Rotates TLS 1.3 traffic secret, key, and IV in place.
    pub fn updateTls13Key(self: *TrafficCipher) void {
        switch (self.*) {
            .tls13_aes128_gcm => |*s| rotateTls13(.sha256, &s.secret, &s.key, &s.iv),
            .tls13_aes256_gcm => |*s| rotateTls13(.sha384, &s.secret, &s.key, &s.iv),
            .tls13_chacha20 => |*s| rotateTls13(.sha256, &s.secret, &s.key, &s.iv),
            .tls12_aes128_gcm, .tls12_aes256_gcm, .tls12_chacha20 => unreachable,
        }
    }

    fn rotateTls13(algo: wire.HashAlgo, secret: []u8, key: []u8, iv: *[12]u8) void {
        var next = KeySchedule.nextTrafficSecret(algo, secret);
        defer next.zero();
        @memcpy(secret, next.slice());
        hkdfExpandLabel(algo, secret, "key", "", key);
        hkdfExpandLabel(algo, secret, "iv", "", iv);
    }

    pub fn isTls13(self: TrafficCipher) bool {
        return switch (self) {
            .tls13_aes128_gcm, .tls13_aes256_gcm, .tls13_chacha20 => true,
            .tls12_aes128_gcm, .tls12_aes256_gcm, .tls12_chacha20 => false,
        };
    }

    /// Total wire overhead (header + explicit nonce + inner content type + tag) added to plaintext.
    pub fn recordOverhead(self: TrafficCipher) usize {
        return switch (self) {
            .tls13_aes128_gcm, .tls13_aes256_gcm, .tls13_chacha20 => wire.record_header_len + 1 + 16, // 22
            .tls12_aes128_gcm, .tls12_aes256_gcm => wire.record_header_len + 8 + 16, // 29
            .tls12_chacha20 => wire.record_header_len + 16, // 21
        };
    }

    /// Offset inside the output record buffer where caller plaintext starts for in-place encryption.
    pub fn plaintextOffset(self: TrafficCipher) usize {
        return switch (self) {
            .tls12_aes128_gcm, .tls12_aes256_gcm => wire.record_header_len + 8,
            else => wire.record_header_len,
        };
    }

    fn xorNonce(iv: [12]u8, seq: u64) [12]u8 {
        var nonce = iv;
        var seq_be: [8]u8 = undefined;
        mem.writeInt(u64, &seq_be, seq, .big);
        for (0..8) |i| nonce[4 + i] ^= seq_be[i];
        return nonce;
    }

    fn tls12Aad(seq: u64, content_type: wire.ContentType, plaintext_len: usize) [13]u8 {
        var aad: [13]u8 = undefined;
        mem.writeInt(u64, aad[0..8], seq, .big);
        aad[8] = @backingInt(content_type);
        mem.writeInt(u16, aad[9..11], @backingInt(wire.Version.tls_1_2), .big);
        mem.writeInt(u16, aad[11..13], @intCast(plaintext_len), .big);
        return aad;
    }

    /// Encrypts `plaintext` directly into `out_record`, returning total encrypted record bytes.
    /// `out_record` MUST have length >= `plaintext.len + self.recordOverhead()`.
    /// Supports in-place encryption if `plaintext.ptr == out_record.ptr + self.plaintextOffset()`.
    pub fn encryptRecord(
        self: TrafficCipher,
        seq: u64,
        content_type: wire.ContentType,
        plaintext: []const u8,
        out_record: []u8,
    ) usize {
        std.debug.assert(plaintext.len <= wire.max_cleartext_len);
        const total_len = plaintext.len + self.recordOverhead();
        std.debug.assert(out_record.len >= total_len);

        const pt_off = self.plaintextOffset();
        if (plaintext.len > 0 and plaintext.ptr != out_record.ptr + pt_off) {
            @memcpy(out_record[pt_off..][0..plaintext.len], plaintext);
        }

        switch (self) {
            .tls13_aes128_gcm => |s| encryptTls13(Aes128Gcm, s.key, s.iv, seq, content_type, plaintext.len, out_record),
            .tls13_aes256_gcm => |s| encryptTls13(Aes256Gcm, s.key, s.iv, seq, content_type, plaintext.len, out_record),
            .tls13_chacha20 => |s| encryptTls13(ChaCha20Poly1305, s.key, s.iv, seq, content_type, plaintext.len, out_record),
            .tls12_aes128_gcm => |s| encryptTls12Gcm(Aes128Gcm, s.key, s.implicit_iv, seq, content_type, plaintext.len, out_record),
            .tls12_aes256_gcm => |s| encryptTls12Gcm(Aes256Gcm, s.key, s.implicit_iv, seq, content_type, plaintext.len, out_record),
            .tls12_chacha20 => |s| {
                const hdr: wire.RecordHeader = .{
                    .content_type = content_type,
                    .legacy_version = .tls_1_2,
                    .length = @intCast(plaintext.len + 16),
                };
                out_record[0..5].* = hdr.encode();
                const aad = tls12Aad(seq, content_type, plaintext.len);
                const ct = out_record[5..][0..plaintext.len];
                const tag = out_record[5 + plaintext.len ..][0..16];
                ChaCha20Poly1305.encrypt(ct, tag, ct, &aad, xorNonce(s.iv, seq), s.key);
            },
        }
        return total_len;
    }

    fn encryptTls13(
        comptime Aead: type,
        key: [Aead.key_length]u8,
        iv: [12]u8,
        seq: u64,
        content_type: wire.ContentType,
        plaintext_len: usize,
        out_record: []u8,
    ) void {
        const inner_len = plaintext_len + 1;
        out_record[wire.record_header_len + plaintext_len] = @backingInt(content_type);
        const hdr: wire.RecordHeader = .{
            .content_type = .application_data,
            .legacy_version = .tls_1_2,
            .length = @intCast(inner_len + 16),
        };
        out_record[0..5].* = hdr.encode();
        const ct = out_record[5..][0..inner_len];
        const tag = out_record[5 + inner_len ..][0..16];
        Aead.encrypt(ct, tag, ct, out_record[0..5], xorNonce(iv, seq), key);
    }

    fn encryptTls12Gcm(
        comptime Aead: type,
        key: [Aead.key_length]u8,
        implicit_iv: [4]u8,
        seq: u64,
        content_type: wire.ContentType,
        plaintext_len: usize,
        out_record: []u8,
    ) void {
        const hdr: wire.RecordHeader = .{
            .content_type = content_type,
            .legacy_version = .tls_1_2,
            .length = @intCast(8 + plaintext_len + 16),
        };
        out_record[0..5].* = hdr.encode();
        var nonce: [12]u8 = undefined;
        nonce[0..4].* = implicit_iv;
        mem.writeInt(u64, nonce[4..12], seq, .big);
        out_record[5..13].* = nonce[4..12].*;
        const aad = tls12Aad(seq, content_type, plaintext_len);
        const ct = out_record[13..][0..plaintext_len];
        const tag = out_record[13 + plaintext_len ..][0..16];
        Aead.encrypt(ct, tag, ct, &aad, nonce, key);
    }

    pub const DecryptError = error{
        TlsBadRecordMac,
        TlsRecordOverflow,
        TlsUnexpectedMessage,
    };

    /// Decrypts a record payload in place inside `payload` (immediately following `header_bytes`).
    /// For TLS 1.3, strips zero padding and returns the inner `ContentType` and plaintext slice.
    pub fn decryptRecordInPlace(
        self: TrafficCipher,
        seq: u64,
        header: wire.RecordHeader,
        header_bytes: [wire.record_header_len]u8,
        payload: []u8,
    ) DecryptError!DecryptResult {
        switch (self) {
            .tls13_aes128_gcm, .tls13_aes256_gcm, .tls13_chacha20 => {
                if (header.content_type != .application_data) return error.TlsUnexpectedMessage;
                if (payload.len > wire.max_ciphertext_len) return error.TlsRecordOverflow;
                if (payload.len < 1 + 16) return error.TlsBadRecordMac;
                const inner_len = payload.len - 16;
                const ct = payload[0..inner_len];
                const tag = payload[inner_len..][0..16].*;

                switch (self) {
                    .tls13_aes128_gcm => |s| Aes128Gcm.decrypt(ct, ct, tag, &header_bytes, xorNonce(s.iv, seq), s.key) catch return error.TlsBadRecordMac,
                    .tls13_aes256_gcm => |s| Aes256Gcm.decrypt(ct, ct, tag, &header_bytes, xorNonce(s.iv, seq), s.key) catch return error.TlsBadRecordMac,
                    .tls13_chacha20 => |s| ChaCha20Poly1305.decrypt(ct, ct, tag, &header_bytes, xorNonce(s.iv, seq), s.key) catch return error.TlsBadRecordMac,
                    else => unreachable,
                }

                // RFC 8446 §5.4: strip trailing zero padding; last non-zero byte is inner ContentType.
                var end = inner_len;
                while (end > 0 and ct[end - 1] == 0) : (end -= 1) {}
                if (end == 0) return error.TlsUnexpectedMessage;

                const inner_type: wire.ContentType = @fromBackingInt(ct[end - 1]);
                const pt = ct[0 .. end - 1];
                if (pt.len > wire.max_cleartext_len) return error.TlsRecordOverflow;
                return .{ .content_type = inner_type, .plaintext = pt };
            },
            .tls12_aes128_gcm, .tls12_aes256_gcm => {
                if (payload.len < 8 + 16) return error.TlsBadRecordMac;
                const pt_len = payload.len - 8 - 16;
                if (pt_len > wire.max_cleartext_len) return error.TlsRecordOverflow;
                var nonce: [12]u8 = undefined;
                nonce[0..4].* = switch (self) {
                    .tls12_aes128_gcm => |s| s.implicit_iv,
                    .tls12_aes256_gcm => |s| s.implicit_iv,
                    else => unreachable,
                };
                nonce[4..12].* = payload[0..8].*;
                const ct = payload[8..][0..pt_len];
                const tag = payload[8 + pt_len ..][0..16].*;
                const aad = tls12Aad(seq, header.content_type, pt_len);

                switch (self) {
                    .tls12_aes128_gcm => |s| Aes128Gcm.decrypt(ct, ct, tag, &aad, nonce, s.key) catch return error.TlsBadRecordMac,
                    .tls12_aes256_gcm => |s| Aes256Gcm.decrypt(ct, ct, tag, &aad, nonce, s.key) catch return error.TlsBadRecordMac,
                    else => unreachable,
                }
                return .{ .content_type = header.content_type, .plaintext = ct };
            },
            .tls12_chacha20 => |s| {
                if (payload.len < 16) return error.TlsBadRecordMac;
                const pt_len = payload.len - 16;
                if (pt_len > wire.max_cleartext_len) return error.TlsRecordOverflow;
                const ct = payload[0..pt_len];
                const tag = payload[pt_len..][0..16].*;
                const aad = tls12Aad(seq, header.content_type, pt_len);
                ChaCha20Poly1305.decrypt(ct, ct, tag, &aad, xorNonce(s.iv, seq), s.key) catch return error.TlsBadRecordMac;
                return .{ .content_type = header.content_type, .plaintext = ct };
            },
        }
    }
};

pub const SharedSecret = struct {
    buf: [64]u8 = @splat(0),
    len: usize = 0,

    pub fn slice(self: *const SharedSecret) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn zero(self: *SharedSecret) void {
        crypto.secureZero(u8, &self.buf);
        self.len = 0;
    }
};

pub const KeyShareBuf = struct {
    buf: [1216]u8 = undefined, // max: X25519MLKEM768 client share = 1184 + 32 = 1216
    len: usize = 0,

    pub fn slice(self: *const KeyShareBuf) []const u8 {
        return self.buf[0..self.len];
    }
};

/// Ephemeral client key shares for X25519MLKEM768, X25519, P-256, and P-384.
/// Generated on demand so unused groups cost zero CPU.
pub const ClientKeyExchange = struct {
    x25519: ?X25519.KeyPair = null,
    p256: ?P256KeyPair = null,
    p384: ?P384KeyPair = null,
    mlkem768: ?MLKem768.KeyPair = null,

    const P256KeyPair = struct {
        secret: [32]u8,
        public: [65]u8,
    };

    const P384KeyPair = struct {
        secret: [48]u8,
        public: [97]u8,
    };

    pub fn deinit(self: *ClientKeyExchange) void {
        crypto.secureZero(u8, mem.asBytes(self));
    }

    pub fn publicKey(self: *ClientKeyExchange, group: wire.NamedGroup, rng: std.Random) !KeyShareBuf {
        var out: KeyShareBuf = .{};
        switch (group) {
            .x25519 => {
                const kp = try self.ensureX25519(rng);
                out.buf[0..32].* = kp.public_key;
                out.len = 32;
            },
            .secp256r1 => {
                const kp = try self.ensureP256(rng);
                out.buf[0..65].* = kp.public;
                out.len = 65;
            },
            .secp384r1 => {
                const kp = try self.ensureP384(rng);
                out.buf[0..97].* = kp.public;
                out.len = 97;
            },
            .x25519_ml_kem768 => {
                const ml = try self.ensureMlKem(rng);
                const x = try self.ensureX25519(rng);
                const ml_pk = ml.public_key.toBytes();
                @memcpy(out.buf[0..MLKem768.PublicKey.encoded_length], &ml_pk);
                @memcpy(out.buf[MLKem768.PublicKey.encoded_length..][0..32], &x.public_key);
                out.len = MLKem768.PublicKey.encoded_length + 32;
            },
            else => return error.TlsIllegalParameter,
        }
        return out;
    }

    pub fn deriveShared(
        self: *const ClientKeyExchange,
        group: wire.NamedGroup,
        peer_share: []const u8,
    ) !SharedSecret {
        var out: SharedSecret = .{};
        switch (group) {
            .x25519 => {
                if (peer_share.len != 32) return error.TlsIllegalParameter;
                const kp = self.x25519 orelse return error.TlsIllegalParameter;
                out.buf[0..32].* = X25519.scalarmult(kp.secret_key, peer_share[0..32].*) catch return error.TlsIllegalParameter;
                out.len = 32;
            },
            .secp256r1 => {
                if (peer_share.len != 65 or peer_share[0] != 0x04) return error.TlsIllegalParameter;
                const kp = self.p256 orelse return error.TlsIllegalParameter;
                const peer_pt = P256.fromSec1(peer_share) catch return error.TlsIllegalParameter;
                const shared_pt = peer_pt.mul(kp.secret, .big) catch return error.TlsIllegalParameter;
                out.buf[0..32].* = shared_pt.affineCoordinates().x.toBytes(.big);
                out.len = 32;
            },
            .secp384r1 => {
                if (peer_share.len != 97 or peer_share[0] != 0x04) return error.TlsIllegalParameter;
                const kp = self.p384 orelse return error.TlsIllegalParameter;
                const peer_pt = P384.fromSec1(peer_share) catch return error.TlsIllegalParameter;
                const shared_pt = peer_pt.mul(kp.secret, .big) catch return error.TlsIllegalParameter;
                out.buf[0..48].* = shared_pt.affineCoordinates().x.toBytes(.big);
                out.len = 48;
            },
            .x25519_ml_kem768 => {
                const ct_len = MLKem768.ciphertext_length; // 1088
                if (peer_share.len != ct_len + 32) return error.TlsIllegalParameter;
                const ml = self.mlkem768 orelse return error.TlsIllegalParameter;
                const x = self.x25519 orelse return error.TlsIllegalParameter;
                const ml_ss = ml.secret_key.decaps(peer_share[0..ct_len]) catch return error.TlsIllegalParameter;
                const x_ss = X25519.scalarmult(x.secret_key, peer_share[ct_len..][0..32].*) catch return error.TlsIllegalParameter;
                out.buf[0..32].* = ml_ss;
                out.buf[32..64].* = x_ss;
                out.len = 64;
            },
            else => return error.TlsIllegalParameter,
        }
        return out;
    }

    fn ensureX25519(self: *ClientKeyExchange, rng: std.Random) !X25519.KeyPair {
        if (self.x25519) |kp| return kp;
        var seed: [X25519.seed_length]u8 = undefined;
        defer crypto.secureZero(u8, &seed);
        rng.bytes(&seed);
        const kp = X25519.KeyPair.generateDeterministic(seed);
        self.x25519 = kp;
        return kp;
    }

    fn ensureP256(self: *ClientKeyExchange, rng: std.Random) !P256KeyPair {
        if (self.p256) |kp| return kp;
        var secret: [32]u8 = undefined;
        defer crypto.secureZero(u8, &secret);
        while (true) {
            rng.bytes(&secret);
            const pt = P256.basePoint.mul(secret, .big) catch continue;
            const kp: P256KeyPair = .{ .secret = secret, .public = pt.toUncompressedSec1() };
            self.p256 = kp;
            return kp;
        }
    }

    fn ensureP384(self: *ClientKeyExchange, rng: std.Random) !P384KeyPair {
        if (self.p384) |kp| return kp;
        var secret: [48]u8 = undefined;
        defer crypto.secureZero(u8, &secret);
        while (true) {
            rng.bytes(&secret);
            const pt = P384.basePoint.mul(secret, .big) catch continue;
            const kp: P384KeyPair = .{ .secret = secret, .public = pt.toUncompressedSec1() };
            self.p384 = kp;
            return kp;
        }
    }

    fn ensureMlKem(self: *ClientKeyExchange, rng: std.Random) !MLKem768.KeyPair {
        if (self.mlkem768) |kp| return kp;
        var seed: [MLKem768.seed_length]u8 = undefined;
        defer crypto.secureZero(u8, &seed);
        rng.bytes(&seed);
        const kp = try MLKem768.KeyPair.generateDeterministic(seed);
        self.mlkem768 = kp;
        return kp;
    }
};

/// Server-side ephemeral key exchange / encapsulation for a single negotiated group.
pub const ServerKeyExchangeResult = struct {
    server_share: KeyShareBuf,
    shared_secret: SharedSecret,
};

pub fn serverKeyExchange(
    group: wire.NamedGroup,
    client_share: []const u8,
    rng: std.Random,
) !ServerKeyExchangeResult {
    var share: KeyShareBuf = .{};
    var shared: SharedSecret = .{};
    switch (group) {
        .x25519 => {
            if (client_share.len != 32) return error.TlsIllegalParameter;
            var seed: [X25519.seed_length]u8 = undefined;
            defer crypto.secureZero(u8, &seed);
            rng.bytes(&seed);
            var kp = X25519.KeyPair.generateDeterministic(seed);
            defer crypto.secureZero(u8, mem.asBytes(&kp));
            shared.buf[0..32].* = X25519.scalarmult(kp.secret_key, client_share[0..32].*) catch return error.TlsIllegalParameter;
            shared.len = 32;
            share.buf[0..32].* = kp.public_key;
            share.len = 32;
        },
        .secp256r1 => {
            if (client_share.len != 65 or client_share[0] != 0x04) return error.TlsIllegalParameter;
            const peer_pt = P256.fromSec1(client_share) catch return error.TlsIllegalParameter;
            var secret: [32]u8 = undefined;
            defer crypto.secureZero(u8, &secret);
            const pub_pt = while (true) {
                rng.bytes(&secret);
                break P256.basePoint.mul(secret, .big) catch continue;
            };
            const shared_pt = peer_pt.mul(secret, .big) catch return error.TlsIllegalParameter;
            shared.buf[0..32].* = shared_pt.affineCoordinates().x.toBytes(.big);
            shared.len = 32;
            share.buf[0..65].* = pub_pt.toUncompressedSec1();
            share.len = 65;
        },
        .secp384r1 => {
            if (client_share.len != 97 or client_share[0] != 0x04) return error.TlsIllegalParameter;
            const peer_pt = P384.fromSec1(client_share) catch return error.TlsIllegalParameter;
            var secret: [48]u8 = undefined;
            defer crypto.secureZero(u8, &secret);
            const pub_pt = while (true) {
                rng.bytes(&secret);
                break P384.basePoint.mul(secret, .big) catch continue;
            };
            const shared_pt = peer_pt.mul(secret, .big) catch return error.TlsIllegalParameter;
            shared.buf[0..48].* = shared_pt.affineCoordinates().x.toBytes(.big);
            shared.len = 48;
            share.buf[0..97].* = pub_pt.toUncompressedSec1();
            share.len = 97;
        },
        .x25519_ml_kem768 => {
            const pk_len = MLKem768.PublicKey.encoded_length; // 1184
            if (client_share.len != pk_len + 32) return error.TlsIllegalParameter;
            const ml_pk = MLKem768.PublicKey.fromBytes(client_share[0..pk_len]) catch return error.TlsIllegalParameter;
            var encaps_seed: [MLKem768.encaps_seed_length]u8 = undefined;
            defer crypto.secureZero(u8, &encaps_seed);
            rng.bytes(&encaps_seed);
            var encap = ml_pk.encapsDeterministic(&encaps_seed);
            defer crypto.secureZero(u8, &encap.shared_secret);

            var x_seed: [X25519.seed_length]u8 = undefined;
            defer crypto.secureZero(u8, &x_seed);
            rng.bytes(&x_seed);
            var x_kp = X25519.KeyPair.generateDeterministic(x_seed);
            defer crypto.secureZero(u8, mem.asBytes(&x_kp));
            var x_ss = X25519.scalarmult(x_kp.secret_key, client_share[pk_len..][0..32].*) catch return error.TlsIllegalParameter;
            defer crypto.secureZero(u8, &x_ss);

            const ct_len = MLKem768.ciphertext_length; // 1088
            @memcpy(share.buf[0..ct_len], &encap.ciphertext);
            @memcpy(share.buf[ct_len..][0..32], &x_kp.public_key);
            share.len = ct_len + 32;

            shared.buf[0..32].* = encap.shared_secret;
            shared.buf[32..64].* = x_ss;
            shared.len = 64;
        },
        else => return error.TlsIllegalParameter,
    }
    return .{ .server_share = share, .shared_secret = shared };
}

test "KeyExchange round-trips all 4 groups (X25519MLKEM768, X25519, P256, P384)" {
    var prng = std.Random.DefaultPrng.init(0x1234_5678_9abc_def0);
    const rng = prng.random();

    for (wire.NamedGroup.default_client) |group| {
        var client: ClientKeyExchange = .{};
        defer client.deinit();

        const c_pub = try client.publicKey(group, rng);
        var srv = try serverKeyExchange(group, c_pub.slice(), rng);
        defer srv.shared_secret.zero();

        var c_ss = try client.deriveShared(group, srv.server_share.slice());
        defer c_ss.zero();

        try std.testing.expectEqualSlices(u8, srv.shared_secret.slice(), c_ss.slice());
    }
}

test "TrafficCipher in-place encrypt/decrypt round-trip and tamper rejection" {
    const suites = [_]wire.CipherSuite{
        .TLS_AES_128_GCM_SHA256,
        .TLS_AES_256_GCM_SHA384,
        .TLS_CHACHA20_POLY1305_SHA256,
    };
    const msg = "hello zero-copy tls";

    for (suites) |suite| {
        const algo = suite.hashAlgo().?;
        const secret = Transcript.emptyHash(algo);
        var enc_cipher = TrafficCipher.fromTls13Secret(suite, secret);
        var dec_cipher = TrafficCipher.fromTls13Secret(suite, secret);
        defer enc_cipher.deinit();
        defer dec_cipher.deinit();

        var rec: [128]u8 = undefined;
        // True in-place encryption: copy plaintext directly into offset first.
        const off = enc_cipher.plaintextOffset();
        @memcpy(rec[off..][0..msg.len], msg);
        const total = enc_cipher.encryptRecord(0, .application_data, rec[off..][0..msg.len], &rec);

        const hdr_bytes = rec[0..5].*;
        const hdr = wire.RecordHeader.parse(hdr_bytes);
        const res = try dec_cipher.decryptRecordInPlace(0, hdr, hdr_bytes, rec[5..total]);
        try std.testing.expectEqual(wire.ContentType.application_data, res.content_type);
        try std.testing.expectEqualStrings(msg, res.plaintext);

        // KeyUpdate rotation matches on both ends.
        enc_cipher.updateTls13Key();
        dec_cipher.updateTls13Key();
        const total2 = enc_cipher.encryptRecord(0, .application_data, msg, &rec);
        const hdr2 = wire.RecordHeader.parse(rec[0..5].*);
        const res2 = try dec_cipher.decryptRecordInPlace(0, hdr2, rec[0..5].*, rec[5..total2]);
        try std.testing.expectEqualStrings(msg, res2.plaintext);

        // Tampering ciphertext fails authentication.
        const total3 = enc_cipher.encryptRecord(1, .application_data, msg, &rec);
        rec[6] ^= 0xff;
        const hdr3 = wire.RecordHeader.parse(rec[0..5].*);
        try std.testing.expectError(
            error.TlsBadRecordMac,
            dec_cipher.decryptRecordInPlace(1, hdr3, rec[0..5].*, rec[5..total3]),
        );
    }
}

test "TrafficCipher TLS 1.2 AEAD suites round-trip and tamper/sequence rejection" {
    const suites = [_]wire.CipherSuite{
        .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    const master: [48]u8 = @splat(0x42);
    const c_rand: [32]u8 = @splat(0x11);
    const s_rand: [32]u8 = @splat(0x22);
    const msg = "tls 1.2 in-place aead";

    for (suites) |suite| {
        var pair = TrafficCipher.fromTls12Master(suite, &master, &c_rand, &s_rand);
        defer pair.client_write.deinit();
        defer pair.server_write.deinit();

        var rec: [128]u8 = undefined;
        const off = pair.client_write.plaintextOffset();
        @memcpy(rec[off..][0..msg.len], msg);
        const total = pair.client_write.encryptRecord(7, .application_data, rec[off..][0..msg.len], &rec);

        const hdr_bytes = rec[0..5].*;
        const hdr = wire.RecordHeader.parse(hdr_bytes);
        const res = try pair.client_write.decryptRecordInPlace(7, hdr, hdr_bytes, rec[5..total]);
        try std.testing.expectEqual(wire.ContentType.application_data, res.content_type);
        try std.testing.expectEqualStrings(msg, res.plaintext);

        // Wrong sequence number fails AAD verification.
        const total2 = pair.client_write.encryptRecord(8, .application_data, msg, &rec);
        try std.testing.expectError(
            error.TlsBadRecordMac,
            pair.client_write.decryptRecordInPlace(9, wire.RecordHeader.parse(rec[0..5].*), rec[0..5].*, rec[5..total2]),
        );
    }
}

test "TrafficCipher TLS 1.3 zero padding and all-zero inner plaintext rejection" {
    const secret = Transcript.emptyHash(.sha256);
    var cipher = TrafficCipher.fromTls13Secret(.TLS_AES_128_GCM_SHA256, secret);
    defer cipher.deinit();

    // Manually build a TLS 1.3 record with trailing zero padding after inner content type.
    const s = cipher.tls13_aes128_gcm;
    var rec: [64]u8 = undefined;
    const inner = "hi\x17\x00\x00\x00"; // "hi" + application_data (0x17) + 3 padding zeros
    const hdr: wire.RecordHeader = .{
        .content_type = .application_data,
        .legacy_version = .tls_1_2,
        .length = inner.len + 16,
    };
    rec[0..5].* = hdr.encode();
    @memcpy(rec[5..][0..inner.len], inner);
    Aes128Gcm.encrypt(rec[5..][0..inner.len], rec[5 + inner.len ..][0..16], rec[5..][0..inner.len], rec[0..5], TrafficCipher.xorNonce(s.iv, 0), s.key);

    const dec = try cipher.decryptRecordInPlace(0, hdr, rec[0..5].*, rec[5 .. 5 + inner.len + 16]);
    try std.testing.expectEqual(wire.ContentType.application_data, dec.content_type);
    try std.testing.expectEqualStrings("hi", dec.plaintext);

    // All-zero inner plaintext (missing content type) must fail with TlsUnexpectedMessage.
    const all_zero = "\x00\x00\x00\x00";
    const hdr2: wire.RecordHeader = .{
        .content_type = .application_data,
        .legacy_version = .tls_1_2,
        .length = all_zero.len + 16,
    };
    rec[0..5].* = hdr2.encode();
    @memcpy(rec[5..][0..all_zero.len], all_zero);
    Aes128Gcm.encrypt(rec[5..][0..all_zero.len], rec[5 + all_zero.len ..][0..16], rec[5..][0..all_zero.len], rec[0..5], TrafficCipher.xorNonce(s.iv, 1), s.key);

    try std.testing.expectError(
        error.TlsUnexpectedMessage,
        cipher.decryptRecordInPlace(1, hdr2, rec[0..5].*, rec[5 .. 5 + all_zero.len + 16]),
    );
}

test "KeyExchange rejects malformed and low-order peer shares" {
    var prng = std.Random.DefaultPrng.init(0x55aa);
    const rng = prng.random();

    var client: ClientKeyExchange = .{};
    defer client.deinit();
    _ = try client.publicKey(.x25519, rng);
    _ = try client.publicKey(.secp256r1, rng);

    // Wrong length and all-zero X25519 low-order point.
    try std.testing.expectError(error.TlsIllegalParameter, client.deriveShared(.x25519, "short"));
    const zeros: [32]u8 = @splat(0);
    try std.testing.expectError(error.TlsIllegalParameter, client.deriveShared(.x25519, &zeros));
    try std.testing.expectError(error.TlsIllegalParameter, serverKeyExchange(.x25519, &zeros, rng));

    // Invalid SEC1 prefix for P-256.
    var bad_p256: [65]u8 = @splat(0);
    bad_p256[0] = 0x02;
    try std.testing.expectError(error.TlsIllegalParameter, client.deriveShared(.secp256r1, &bad_p256));
}

test "Transcript replaceWithMessageHash matches RFC 8446 §4.4.1" {
    var t = Transcript.init();
    t.update("client_hello_1");
    const ch1_hash = t.peek(.sha256);

    t.replaceWithMessageHash(.sha256);
    var expected = Transcript.init();
    expected.update(&.{ @backingInt(wire.HandshakeType.message_hash), 0, 0, 32 });
    expected.update(ch1_hash.slice());

    try std.testing.expectEqualSlices(u8, expected.peek(.sha256).slice(), t.peek(.sha256).slice());
}
