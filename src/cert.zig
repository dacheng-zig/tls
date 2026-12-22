//! Trust store, X.509 chain and signature verification, and ECDSA/Ed25519 signing.
//!
//! Peer verification supports RSA (2048/3072/4096 PKCS#1 v1.5 & PSS), ECDSA (P-256/P-384),
//! and Ed25519. Local signing supports ECDSA (P-256/P-384) and Ed25519 in PKCS#8 or SEC1 PEM.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const Io = std.Io;
const Certificate = crypto.Certificate;
const der = Certificate.der;
const wire = @import("wire.zig");

const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = crypto.sign.Ed25519;

/// Certificate verification policy for TLS clients.
pub const Verification = union(enum) {
    /// Verify certificate chain against `TrustStore` AND verify peer host name.
    /// The recommended secure default.
    verify_identity: *const TrustStore,
    /// Verify certificate chain against `TrustStore` without matching host name.
    /// Useful when pinning a private CA (e.g., MySQL / RDS / IP endpoints).
    verify_ca: *const TrustStore,
    /// Verify host name and valid self-signature without a CA chain (dev/test only).
    self_signed,
    /// Skip all chain and host name checks (DANGER: defeats TLS authentication; dev/test only).
    insecure_skip_verify,
};

/// Immutable-after-load store of trusted root CA certificates.
/// Once populated, a single `TrustStore` can be shared across concurrent connections
/// and `zio` fibers without locks.
pub const TrustStore = struct {
    bundle: Certificate.Bundle = .empty,

    pub const empty: TrustStore = .{};

    pub fn deinit(self: *TrustStore, gpa: mem.Allocator) void {
        self.bundle.deinit(gpa);
    }

    /// Loads the operating system's root certificate store.
    pub fn fromSystem(gpa: mem.Allocator, io: Io) !TrustStore {
        var store: TrustStore = .{};
        errdefer store.deinit(gpa);
        try store.bundle.rescan(gpa, io, Io.Timestamp.now(io, .real));
        return store;
    }

    /// Appends PEM-encoded certificates from a file path relative to `dir`.
    pub fn addFilePath(
        self: *TrustStore,
        gpa: mem.Allocator,
        io: Io,
        dir: Io.Dir,
        path: []const u8,
    ) !void {
        try self.bundle.addCertsFromFilePath(gpa, io, Io.Timestamp.now(io, .real), dir, path);
    }

    /// Appends PEM-encoded certificates from an absolute file path.
    pub fn addFilePathAbsolute(
        self: *TrustStore,
        gpa: mem.Allocator,
        io: Io,
        path: []const u8,
    ) !void {
        try self.bundle.addCertsFromFilePathAbsolute(gpa, io, Io.Timestamp.now(io, .real), path);
    }

    /// Appends PEM-encoded certificates from an in-memory byte slice.
    pub fn addPem(
        self: *TrustStore,
        gpa: mem.Allocator,
        pem_bytes: []const u8,
        now: Io.Timestamp,
    ) !void {
        const now_sec: i64 = now.toSeconds();
        const b64 = std.base64.standard.decoderWithIgnore(" \t\r\n");
        var iter = PemBlockIterator.init(pem_bytes, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
        var found_any = false;
        while (try iter.next()) |encoded| {
            found_any = true;
            const decoded_upper = encoded.len / 4 * 3 + 3;
            try self.bundle.bytes.ensureUnusedCapacity(gpa, decoded_upper);

            const decoded_start: u32 = @intCast(self.bundle.bytes.items.len);
            const dest = self.bundle.bytes.allocatedSlice()[decoded_start..];
            const decoded_len = try b64.decode(dest, encoded);
            self.bundle.bytes.items.len += decoded_len;
            errdefer self.bundle.bytes.items.len = decoded_start;
            try validateX509Der(self.bundle.bytes.items[decoded_start..]);
            try self.bundle.parseCert(gpa, decoded_start, now_sec);
        }
        if (!found_any) return error.InvalidPemCertificate;
    }

    /// Appends a single DER-encoded certificate from memory.
    pub fn addDer(
        self: *TrustStore,
        gpa: mem.Allocator,
        der_bytes: []const u8,
        now: Io.Timestamp,
    ) !void {
        try validateX509Der(der_bytes);
        const decoded_start: u32 = @intCast(self.bundle.bytes.items.len);
        try self.bundle.bytes.appendSlice(gpa, der_bytes);
        errdefer self.bundle.bytes.items.len = decoded_start;
        try self.bundle.parseCert(gpa, decoded_start, now.toSeconds());
    }
};

/// Bounds-checked DER element parser (std's `der.Element.parse` does not check slice bounds).
fn parseDerElem(bytes: []const u8, start: usize, limit: usize) error{CertificateFieldHasInvalidLength}!der.Element {
    if (limit > bytes.len or start + 2 > limit) return error.CertificateFieldHasInvalidLength;
    const identifier: @FieldType(der.Element, "identifier") = @bitCast(bytes[start]);
    const size_byte = bytes[start + 1];
    var i = start + 2;
    var content_len: usize = 0;

    if ((size_byte >> 7) == 0) {
        content_len = size_byte;
    } else {
        const len_size: u7 = @truncate(size_byte);
        // Reject indefinite length (0x80) and > 4-byte lengths.
        if (len_size == 0 or len_size > 4) return error.CertificateFieldHasInvalidLength;
        if (i + len_size > limit) return error.CertificateFieldHasInvalidLength;
        for (bytes[i .. i + len_size]) |b| {
            content_len = (content_len << 8) | b;
        }
        i += len_size;
    }

    const end = std.math.add(usize, i, content_len) catch return error.CertificateFieldHasInvalidLength;
    if (end > limit) return error.CertificateFieldHasInvalidLength;
    const start_u32 = std.math.cast(u32, i) orelse return error.CertificateFieldHasInvalidLength;
    const end_u32 = std.math.cast(u32, end) orelse return error.CertificateFieldHasInvalidLength;
    return .{
        .identifier = identifier,
        .slice = .{ .start = start_u32, .end = end_u32 },
    };
}

/// Validates X.509 DER element bounds before invoking `std.crypto.Certificate.parse`,
/// preventing out-of-bounds panics on untrusted network certificates.
fn validateX509Der(bytes: []const u8) error{ CertificateFieldHasInvalidLength, CertificateFieldHasWrongDataType }!void {
    const cert_seq = try parseDerElem(bytes, 0, bytes.len);
    if (cert_seq.identifier.tag != .sequence or cert_seq.slice.end != bytes.len) {
        return error.CertificateFieldHasInvalidLength;
    }

    const tbs = try parseDerElem(bytes, cert_seq.slice.start, cert_seq.slice.end);
    if (tbs.identifier.tag != .sequence) return error.CertificateFieldHasWrongDataType;

    const ver_or_serial = try parseDerElem(bytes, tbs.slice.start, tbs.slice.end);
    const serial = if (@as(u8, @bitCast(ver_or_serial.identifier)) == 0xa0) blk: {
        const inner_ver = try parseDerElem(bytes, ver_or_serial.slice.start, ver_or_serial.slice.end);
        if (inner_ver.slice.start >= inner_ver.slice.end) return error.CertificateFieldHasInvalidLength;
        break :blk try parseDerElem(bytes, ver_or_serial.slice.end, tbs.slice.end);
    } else ver_or_serial;

    const tbs_sig = try parseDerElem(bytes, serial.slice.end, tbs.slice.end);
    const issuer = try parseDerElem(bytes, tbs_sig.slice.end, tbs.slice.end);
    const validity = try parseDerElem(bytes, issuer.slice.end, tbs.slice.end);
    const not_before = try parseDerElem(bytes, validity.slice.start, validity.slice.end);
    _ = try parseDerElem(bytes, not_before.slice.end, validity.slice.end);

    const subject = try parseDerElem(bytes, validity.slice.end, tbs.slice.end);
    var name_i: usize = subject.slice.start;
    while (name_i < subject.slice.end) {
        const rdn = try parseDerElem(bytes, name_i, subject.slice.end);
        var rdn_i: usize = rdn.slice.start;
        while (rdn_i < rdn.slice.end) {
            const atav = try parseDerElem(bytes, rdn_i, rdn.slice.end);
            var atav_i: usize = atav.slice.start;
            while (atav_i < atav.slice.end) {
                const ty = try parseDerElem(bytes, atav_i, atav.slice.end);
                const val = try parseDerElem(bytes, ty.slice.end, atav.slice.end);
                atav_i = val.slice.end;
            }
            rdn_i = atav.slice.end;
        }
        name_i = rdn.slice.end;
    }

    const spki = try parseDerElem(bytes, subject.slice.end, tbs.slice.end);
    const spki_alg = try parseDerElem(bytes, spki.slice.start, spki.slice.end);
    const spki_oid = try parseDerElem(bytes, spki_alg.slice.start, spki_alg.slice.end);
    if (spki_oid.slice.end < spki_alg.slice.end) {
        _ = try parseDerElem(bytes, spki_oid.slice.end, spki_alg.slice.end);
    }
    const spki_pk = try parseDerElem(bytes, spki_alg.slice.end, spki.slice.end);
    if (spki_pk.identifier.tag != .bitstring or spki_pk.slice.start >= spki_pk.slice.end) {
        return error.CertificateFieldHasInvalidLength;
    }

    // Optional v3 extensions (tag [3] == 0xa3 -> identifier.tag == .bitstring in std's enum).
    if (spki.slice.end < tbs.slice.end) {
        const outer_ext = try parseDerElem(bytes, spki.slice.end, tbs.slice.end);
        if (outer_ext.identifier.tag == .bitstring) {
            const exts = try parseDerElem(bytes, outer_ext.slice.start, outer_ext.slice.end);
            var ext_i: usize = exts.slice.start;
            while (ext_i < exts.slice.end) {
                const ext = try parseDerElem(bytes, ext_i, exts.slice.end);
                const oid = try parseDerElem(bytes, ext.slice.start, ext.slice.end);
                const next = try parseDerElem(bytes, oid.slice.end, ext.slice.end);
                if (next.identifier.tag == .boolean) {
                    _ = try parseDerElem(bytes, next.slice.end, ext.slice.end);
                }
                ext_i = ext.slice.end;
            }
        }
    }

    const sig_alg = try parseDerElem(bytes, tbs.slice.end, cert_seq.slice.end);
    _ = try parseDerElem(bytes, sig_alg.slice.start, sig_alg.slice.end);
    const sig_val = try parseDerElem(bytes, sig_alg.slice.end, cert_seq.slice.end);
    if (sig_val.identifier.tag != .bitstring or sig_val.slice.start >= sig_val.slice.end) {
        return error.CertificateFieldHasInvalidLength;
    }
}

fn validateRsaKeyDer(bytes: []const u8) error{CertificateFieldHasInvalidLength}!void {
    const seq = try parseDerElem(bytes, 0, bytes.len);
    const mod = try parseDerElem(bytes, seq.slice.start, seq.slice.end);
    _ = try parseDerElem(bytes, mod.slice.end, seq.slice.end);
}

const PemBlockIterator = struct {
    pem: []const u8,
    begin: []const u8,
    end: []const u8,
    pos: usize = 0,

    fn init(pem: []const u8, begin: []const u8, end: []const u8) PemBlockIterator {
        return .{ .pem = pem, .begin = begin, .end = end };
    }

    fn next(self: *PemBlockIterator) !?[]const u8 {
        const begin_pos = mem.findPos(u8, self.pem, self.pos, self.begin) orelse return null;
        const body_start = begin_pos + self.begin.len;
        const body_end = mem.findPos(u8, self.pem, body_start, self.end) orelse
            return error.MissingEndCertificateMarker;
        self.pos = body_end + self.end.len;
        return mem.trim(u8, self.pem[body_start..body_end], " \t\r\n");
    }
};

/// Extracted leaf certificate public key capable of verifying TLS handshake signatures.
pub const PeerPublicKey = struct {
    algo: Certificate.Parsed.PubKeyAlgo = undefined,
    buf: [600]u8 = undefined, // fits 4096-bit RSA SPKI DER (~550 bytes)
    len: usize = 0,

    pub fn fromParsed(parsed: Certificate.Parsed) !PeerPublicKey {
        const pk = parsed.pubKey();
        if (pk.len > 600) return error.CertificatePublicKeyInvalid;
        var out: PeerPublicKey = .{
            .algo = parsed.pub_key_algo,
            .len = pk.len,
        };
        @memcpy(out.buf[0..pk.len], pk);
        return out;
    }

    pub fn keyBytes(self: *const PeerPublicKey) []const u8 {
        return self.buf[0..self.len];
    }

    /// Verifies a TLS 1.3 `CertificateVerify` or TLS 1.2 `ServerKeyExchange` /
    /// `CertificateVerify` signature over `msg`.
    pub fn verifySignature(
        self: *const PeerPublicKey,
        version: wire.Version,
        scheme: wire.SignatureScheme,
        signature: []const u8,
        msg: []const u8,
    ) !void {
        if (version == .tls_1_3 and !scheme.isTls13Allowed()) {
            return error.TlsBadSignatureScheme;
        }
        switch (scheme) {
            .ecdsa_secp256r1_sha256 => {
                if (self.algo != .X9_62_id_ecPublicKey or self.algo.X9_62_id_ecPublicKey != .X9_62_prime256v1) {
                    return error.TlsBadSignatureScheme;
                }
                const pk = EcdsaP256.PublicKey.fromSec1(self.keyBytes()) catch return error.CertificatePublicKeyInvalid;
                const sig = EcdsaP256.Signature.fromDer(signature) catch return error.InvalidSignature;
                sig.verify(msg, pk) catch return error.InvalidSignature;
            },
            .ecdsa_secp384r1_sha384 => {
                if (self.algo != .X9_62_id_ecPublicKey or self.algo.X9_62_id_ecPublicKey != .secp384r1) {
                    return error.TlsBadSignatureScheme;
                }
                const pk = EcdsaP384.PublicKey.fromSec1(self.keyBytes()) catch return error.CertificatePublicKeyInvalid;
                const sig = EcdsaP384.Signature.fromDer(signature) catch return error.InvalidSignature;
                sig.verify(msg, pk) catch return error.InvalidSignature;
            },
            .ed25519 => {
                if (self.algo != .curveEd25519) return error.TlsBadSignatureScheme;
                if (self.len != Ed25519.PublicKey.encoded_length) return error.CertificatePublicKeyInvalid;
                if (signature.len != Ed25519.Signature.encoded_length) return error.InvalidSignature;
                const pk = Ed25519.PublicKey.fromBytes(self.buf[0..32].*) catch return error.CertificatePublicKeyInvalid;
                const sig = Ed25519.Signature.fromBytes(signature[0..64].*);
                sig.verify(msg, pk) catch return error.InvalidSignature;
            },
            .rsa_pss_rsae_sha256 => try self.verifyRsa(.rsaEncryption, .pss, crypto.hash.sha2.Sha256, signature, msg),
            .rsa_pss_rsae_sha384 => try self.verifyRsa(.rsaEncryption, .pss, crypto.hash.sha2.Sha384, signature, msg),
            .rsa_pss_rsae_sha512 => try self.verifyRsa(.rsaEncryption, .pss, crypto.hash.sha2.Sha512, signature, msg),
            .rsa_pss_pss_sha256 => try self.verifyRsa(.rsassa_pss, .pss, crypto.hash.sha2.Sha256, signature, msg),
            .rsa_pss_pss_sha384 => try self.verifyRsa(.rsassa_pss, .pss, crypto.hash.sha2.Sha384, signature, msg),
            .rsa_pss_pss_sha512 => try self.verifyRsa(.rsassa_pss, .pss, crypto.hash.sha2.Sha512, signature, msg),
            .rsa_pkcs1_sha256 => try self.verifyRsa(.rsaEncryption, .pkcs1, crypto.hash.sha2.Sha256, signature, msg),
            .rsa_pkcs1_sha384 => try self.verifyRsa(.rsaEncryption, .pkcs1, crypto.hash.sha2.Sha384, signature, msg),
            .rsa_pkcs1_sha512 => try self.verifyRsa(.rsaEncryption, .pkcs1, crypto.hash.sha2.Sha512, signature, msg),
            else => return error.TlsBadSignatureScheme,
        }
    }

    fn verifyRsa(
        self: *const PeerPublicKey,
        expected_algo: Certificate.AlgorithmCategory,
        comptime mode: enum { pss, pkcs1 },
        comptime Hash: type,
        signature: []const u8,
        msg: []const u8,
    ) !void {
        if (std.meta.activeTag(self.algo) != expected_algo) return error.TlsBadSignatureScheme;
        validateRsaKeyDer(self.keyBytes()) catch return error.CertificatePublicKeyInvalid;
        const pk_parts = Certificate.rsa.PublicKey.parseDer(self.keyBytes()) catch return error.CertificatePublicKeyInvalid;
        const modulus = pk_parts.modulus;
        const pub_key = Certificate.rsa.PublicKey.fromBytes(pk_parts.exponent, modulus) catch return error.CertificatePublicKeyInvalid;

        // Enforce >= 2048-bit RSA modulus (reject weak 1024-bit RSA keys).
        switch (modulus.len) {
            inline 256, 384, 512 => |mod_len| {
                if (signature.len != mod_len) return error.InvalidSignature;
                switch (mode) {
                    .pss => Certificate.rsa.PSSSignature.verify(mod_len, signature[0..mod_len], msg, pub_key, Hash) catch return error.InvalidSignature,
                    .pkcs1 => Certificate.rsa.PKCS1v1_5Signature.verify(mod_len, signature[0..mod_len], msg, pub_key, Hash) catch return error.InvalidSignature,
                }
            },
            else => return error.CertificatePublicKeyInvalid,
        }
    }
};

/// Verifies a peer's TLS `Certificate` handshake message body and extracts its leaf public key.
/// Returns `null` ONLY when `allow_empty` is true and the peer sent an empty certificate list
/// (e.g., optional mTLS client certificate).
pub fn verifyCertificateMessage(
    version: wire.Version,
    body: []const u8,
    host: []const u8,
    verification: Verification,
    now_sec: i64,
    allow_empty: bool,
) !?PeerPublicKey {
    var dec = wire.Decoder.init(body);
    if (version == .tls_1_3) {
        const ctx_len = try dec.readByte();
        if (ctx_len != 0) return error.TlsIllegalParameter;
    }

    var list_dec = try dec.subDecoder(u24);
    try dec.expectEmpty();

    if (list_dec.isEmpty()) {
        if (allow_empty) return null;
        return error.TlsCertificateRequired;
    }

    var parsed_certs: [16]Certificate.Parsed = undefined;
    var cert_count: usize = 0;

    while (!list_dec.isEmpty()) {
        const cert_der = try list_dec.readVec(u24);
        if (cert_der.len == 0) return error.TlsDecodeError;
        if (version == .tls_1_3) {
            var ext_dec = try list_dec.subDecoder(u16);
            while (!ext_dec.isEmpty()) {
                _ = try ext_dec.readInt(u16);
                _ = try ext_dec.readVec(u16);
            }
        }
        if (cert_count >= parsed_certs.len) return error.TlsRecordOverflow;
        try validateX509Der(cert_der);
        const c: Certificate = .{ .buffer = cert_der, .index = 0 };
        parsed_certs[cert_count] = try c.parse();
        cert_count += 1;
    }

    const leaf = parsed_certs[0];
    const leaf_key = try PeerPublicKey.fromParsed(leaf);

    switch (verification) {
        .insecure_skip_verify => return leaf_key,
        .self_signed => {
            if (host.len > 0) try leaf.verifyHostName(host);
            try leaf.verify(leaf, now_sec);
            return leaf_key;
        },
        .verify_identity, .verify_ca => |store| {
            if (verification == .verify_identity) {
                if (host.len == 0) return error.CertificateHostMismatch;
                try leaf.verifyHostName(host);
            }

            if (now_sec < leaf.validity.not_before) return error.CertificateNotYetValid;
            if (now_sec > leaf.validity.not_after) return error.CertificateExpired;

            // Walk chain from leaf toward a trusted anchor in `store`.
            var current = leaf;
            var used: [16]bool = @splat(false);
            used[0] = true;

            while (true) {
                if (store.bundle.verify(current, now_sec)) |_| {
                    return leaf_key;
                } else |err| switch (err) {
                    error.CertificateIssuerNotFound => {},
                    else => return err,
                }

                // Try peer-supplied intermediates matching `current.issuer()`.
                // If multiple share a subject DN (e.g. cross-signed), continue on failure.
                var advanced = false;
                var last_err: ?anyerror = null;
                for (1..cert_count) |i| {
                    if (used[i]) continue;
                    const candidate = parsed_certs[i];
                    if (!mem.eql(u8, current.issuer(), candidate.subject())) continue;
                    current.verify(candidate, now_sec) catch |err| {
                        last_err = err;
                        continue;
                    };
                    used[i] = true;
                    current = candidate;
                    advanced = true;
                    break;
                }
                if (!advanced) return last_err orelse error.CertificateIssuerNotFound;
            }
        },
    }
}

/// Modern signing private key (ECDSA P-256, ECDSA P-384, or Ed25519).
pub const PrivateKey = union(enum) {
    ecdsa_p256: EcdsaP256.KeyPair,
    ecdsa_p384: EcdsaP384.KeyPair,
    ed25519: Ed25519.KeyPair,

    pub fn deinit(self: *PrivateKey) void {
        crypto.secureZero(u8, mem.asBytes(self));
    }

    pub fn signatureScheme(self: PrivateKey) wire.SignatureScheme {
        return switch (self) {
            .ecdsa_p256 => .ecdsa_secp256r1_sha256,
            .ecdsa_p384 => .ecdsa_secp384r1_sha384,
            .ed25519 => .ed25519,
        };
    }

    pub fn matchesLeafCert(self: PrivateKey, parsed_leaf: Certificate.Parsed) bool {
        return switch (self) {
            .ecdsa_p256 => |kp| parsed_leaf.pub_key_algo == .X9_62_id_ecPublicKey and
                parsed_leaf.pub_key_algo.X9_62_id_ecPublicKey == .X9_62_prime256v1 and
                mem.eql(u8, &kp.public_key.toUncompressedSec1(), parsed_leaf.pubKey()),
            .ecdsa_p384 => |kp| parsed_leaf.pub_key_algo == .X9_62_id_ecPublicKey and
                parsed_leaf.pub_key_algo.X9_62_id_ecPublicKey == .secp384r1 and
                mem.eql(u8, &kp.public_key.toUncompressedSec1(), parsed_leaf.pubKey()),
            .ed25519 => |kp| parsed_leaf.pub_key_algo == .curveEd25519 and
                mem.eql(u8, &kp.public_key.toBytes(), parsed_leaf.pubKey()),
        };
    }

    pub const SignatureBuf = struct {
        buf: [104]u8 = undefined, // max: ECDSA P-384 DER = 104 bytes
        len: usize = 0,

        pub fn slice(self: *const SignatureBuf) []const u8 {
            return self.buf[0..self.len];
        }
    };

    /// Signs `msg` with a hedged random nonce where applicable.
    pub fn sign(self: PrivateKey, msg: []const u8, rng: std.Random) !SignatureBuf {
        var out: SignatureBuf = .{};
        switch (self) {
            .ecdsa_p256 => |kp| {
                var noise: [EcdsaP256.noise_length]u8 = undefined;
                defer crypto.secureZero(u8, &noise);
                rng.bytes(&noise);
                const sig = try kp.sign(msg, noise);
                var der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
                const der_slice = sig.toDer(&der_buf);
                @memcpy(out.buf[0..der_slice.len], der_slice);
                out.len = der_slice.len;
            },
            .ecdsa_p384 => |kp| {
                var noise: [EcdsaP384.noise_length]u8 = undefined;
                defer crypto.secureZero(u8, &noise);
                rng.bytes(&noise);
                const sig = try kp.sign(msg, noise);
                var der_buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
                const der_slice = sig.toDer(&der_buf);
                @memcpy(out.buf[0..der_slice.len], der_slice);
                out.len = der_slice.len;
            },
            .ed25519 => |kp| {
                var noise: [Ed25519.noise_length]u8 = undefined;
                defer crypto.secureZero(u8, &noise);
                rng.bytes(&noise);
                const sig = try kp.sign(msg, noise);
                out.buf[0..64].* = sig.toBytes();
                out.len = 64;
            },
        }
        return out;
    }

    /// Signs a precomputed hash (used by TLS 1.2 client `CertificateVerify` for ECDSA).
    pub fn signPrehashed(self: PrivateKey, digest: []const u8, rng: std.Random) !SignatureBuf {
        var out: SignatureBuf = .{};
        switch (self) {
            .ecdsa_p256 => |kp| {
                if (digest.len != 32) return error.TlsIllegalParameter;
                var noise: [EcdsaP256.noise_length]u8 = undefined;
                defer crypto.secureZero(u8, &noise);
                rng.bytes(&noise);
                const sig = try kp.signPrehashed(digest[0..32].*, noise);
                var der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
                const der_slice = sig.toDer(&der_buf);
                @memcpy(out.buf[0..der_slice.len], der_slice);
                out.len = der_slice.len;
            },
            .ecdsa_p384 => |kp| {
                if (digest.len != 48) return error.TlsIllegalParameter;
                var noise: [EcdsaP384.noise_length]u8 = undefined;
                defer crypto.secureZero(u8, &noise);
                rng.bytes(&noise);
                const sig = try kp.signPrehashed(digest[0..48].*, noise);
                var der_buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
                const der_slice = sig.toDer(&der_buf);
                @memcpy(out.buf[0..der_slice.len], der_slice);
                out.len = der_slice.len;
            },
            .ed25519 => return error.TlsBadSignatureScheme,
        }
        return out;
    }

    /// Parses a PEM-encoded PKCS#8 (`PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`) private key.
    pub fn parsePem(pem_bytes: []const u8) !PrivateKey {
        var der_buf: [512]u8 = undefined;
        defer crypto.secureZero(u8, &der_buf);

        if (try decodePemBlock(pem_bytes, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", &der_buf)) |der_slice| {
            return parsePkcs8Der(der_slice);
        }
        if (try decodePemBlock(pem_bytes, "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----", &der_buf)) |der_slice| {
            return parseSec1Der(der_slice, null);
        }
        return error.UnsupportedPrivateKey;
    }

    fn decodePemBlock(
        pem_bytes: []const u8,
        begin_marker: []const u8,
        end_marker: []const u8,
        out_buf: []u8,
    ) !?[]const u8 {
        const start = mem.find(u8, pem_bytes, begin_marker) orelse return null;
        const body_start = start + begin_marker.len;
        const body_end = mem.findPos(u8, pem_bytes, body_start, end_marker) orelse return error.InvalidPrivateKey;
        const encoded = mem.trim(u8, pem_bytes[body_start..body_end], " \t\r\n");
        const b64 = std.base64.standard.decoderWithIgnore(" \t\r\n");
        const len = b64.decode(out_buf, encoded) catch |err| switch (err) {
            error.NoSpaceLeft => return error.UnsupportedPrivateKey,
            else => return error.InvalidPrivateKey,
        };
        return out_buf[0..len];
    }

    const oid_ec_public_key = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
    const oid_prime256v1 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
    const oid_secp384r1 = [_]u8{ 0x2B, 0x81, 0x04, 0x00, 0x22 };
    const oid_ed25519 = [_]u8{ 0x2B, 0x65, 0x70 };

    fn parsePkcs8Der(bytes: []const u8) !PrivateKey {
        // PrivateKeyInfo ::= SEQUENCE { version INTEGER, privateKeyAlgorithm AlgorithmIdentifier, privateKey OCTET STRING }
        const seq = parseDerElem(bytes, 0, bytes.len) catch return error.InvalidPrivateKey;
        if (seq.identifier.tag != .sequence or seq.slice.end != bytes.len) return error.InvalidPrivateKey;

        const ver = parseDerElem(bytes, seq.slice.start, seq.slice.end) catch return error.InvalidPrivateKey;
        if (ver.identifier.tag != .integer) return error.InvalidPrivateKey;

        const alg = parseDerElem(bytes, ver.slice.end, seq.slice.end) catch return error.InvalidPrivateKey;
        if (alg.identifier.tag != .sequence) return error.InvalidPrivateKey;

        const alg_oid = parseDerElem(bytes, alg.slice.start, alg.slice.end) catch return error.InvalidPrivateKey;
        if (alg_oid.identifier.tag != .object_identifier) return error.InvalidPrivateKey;
        const oid_bytes = bytes[alg_oid.slice.start..alg_oid.slice.end];

        const pk_oct = parseDerElem(bytes, alg.slice.end, seq.slice.end) catch return error.InvalidPrivateKey;
        if (pk_oct.identifier.tag != .octetstring) return error.InvalidPrivateKey;
        const pk_bytes = bytes[pk_oct.slice.start..pk_oct.slice.end];

        if (mem.eql(u8, oid_bytes, &oid_ed25519)) {
            // RFC 8410: CurvePrivateKey ::= OCTET STRING (32-byte seed)
            const seed_oct = parseDerElem(pk_bytes, 0, pk_bytes.len) catch return error.InvalidPrivateKey;
            if (seed_oct.identifier.tag != .octetstring or seed_oct.slice.end != pk_bytes.len) return error.InvalidPrivateKey;
            const seed = pk_bytes[seed_oct.slice.start..seed_oct.slice.end];
            if (seed.len != Ed25519.KeyPair.seed_length) return error.InvalidPrivateKey;
            return .{ .ed25519 = try Ed25519.KeyPair.generateDeterministic(seed[0..32].*) };
        }

        if (mem.eql(u8, oid_bytes, &oid_ec_public_key)) {
            var hint_curve: ?Certificate.NamedCurve = null;
            if (alg_oid.slice.end < alg.slice.end) {
                const param_oid = parseDerElem(bytes, alg_oid.slice.end, alg.slice.end) catch return error.InvalidPrivateKey;
                if (param_oid.identifier.tag == .object_identifier) {
                    hint_curve = parseCurveOid(bytes[param_oid.slice.start..param_oid.slice.end]) orelse
                        return error.UnsupportedPrivateKey;
                }
            }
            return parseSec1Der(pk_bytes, hint_curve);
        }

        return error.UnsupportedPrivateKey;
    }

    fn parseSec1Der(bytes: []const u8, hint_curve: ?Certificate.NamedCurve) !PrivateKey {
        // ECPrivateKey ::= SEQUENCE { version INTEGER (1), privateKey OCTET STRING, [0] EXPLICIT NamedCurve OPTIONAL, ... }
        const seq = parseDerElem(bytes, 0, bytes.len) catch return error.InvalidPrivateKey;
        if (seq.identifier.tag != .sequence or seq.slice.end != bytes.len) return error.InvalidPrivateKey;

        const ver = parseDerElem(bytes, seq.slice.start, seq.slice.end) catch return error.InvalidPrivateKey;
        if (ver.identifier.tag != .integer) return error.InvalidPrivateKey;

        const key_oct = parseDerElem(bytes, ver.slice.end, seq.slice.end) catch return error.InvalidPrivateKey;
        if (key_oct.identifier.tag != .octetstring) return error.InvalidPrivateKey;
        const raw_key = bytes[key_oct.slice.start..key_oct.slice.end];

        var curve = hint_curve;
        if (curve == null and key_oct.slice.end < seq.slice.end) {
            const next = parseDerElem(bytes, key_oct.slice.end, seq.slice.end) catch return error.InvalidPrivateKey;
            if (next.identifier.class == .context_specific and @backingInt(next.identifier.tag) == 0) {
                const c_oid = parseDerElem(bytes, next.slice.start, next.slice.end) catch return error.InvalidPrivateKey;
                if (c_oid.identifier.tag == .object_identifier) {
                    curve = parseCurveOid(bytes[c_oid.slice.start..c_oid.slice.end]) orelse
                        return error.UnsupportedPrivateKey;
                }
            }
        }
        if (curve == null) {
            curve = switch (raw_key.len) {
                32 => .X9_62_prime256v1,
                48 => .secp384r1,
                else => return error.UnsupportedPrivateKey,
            };
        }

        switch (curve.?) {
            .X9_62_prime256v1 => {
                if (raw_key.len == 0 or raw_key.len > 32) return error.InvalidPrivateKey;
                var padded: [32]u8 = @splat(0);
                defer crypto.secureZero(u8, &padded);
                @memcpy(padded[32 - raw_key.len ..], raw_key);
                const sk = try EcdsaP256.SecretKey.fromBytes(padded);
                return .{ .ecdsa_p256 = try EcdsaP256.KeyPair.fromSecretKey(sk) };
            },
            .secp384r1 => {
                if (raw_key.len == 0 or raw_key.len > 48) return error.InvalidPrivateKey;
                var padded: [48]u8 = @splat(0);
                defer crypto.secureZero(u8, &padded);
                @memcpy(padded[48 - raw_key.len ..], raw_key);
                const sk = try EcdsaP384.SecretKey.fromBytes(padded);
                return .{ .ecdsa_p384 = try EcdsaP384.KeyPair.fromSecretKey(sk) };
            },
            .secp521r1 => return error.UnsupportedPrivateKey,
        }
    }

    fn parseCurveOid(oid: []const u8) ?Certificate.NamedCurve {
        if (mem.eql(u8, oid, &oid_prime256v1)) return .X9_62_prime256v1;
        if (mem.eql(u8, oid, &oid_secp384r1)) return .secp384r1;
        return null;
    }
};

/// A leaf-first DER certificate chain paired with its matching ECDSA or Ed25519 private key.
/// Used for both mTLS client authentication and TLS 1.3 server identity.
pub const CertKeyPair = struct {
    /// Concatenated DER certificate bytes.
    der_bytes: []u8,
    /// `[start, end)` offsets into `der_bytes`, leaf first.
    cert_ranges: []Range,
    key: PrivateKey,

    pub const Range = struct {
        start: usize,
        end: usize,
    };

    pub fn deinit(self: *CertKeyPair, gpa: mem.Allocator) void {
        self.key.deinit();
        gpa.free(self.der_bytes);
        gpa.free(self.cert_ranges);
        self.* = undefined;
    }

    pub fn certCount(self: *const CertKeyPair) usize {
        return self.cert_ranges.len;
    }

    pub fn certAt(self: *const CertKeyPair, index: usize) []const u8 {
        const r = self.cert_ranges[index];
        return self.der_bytes[r.start..r.end];
    }

    /// Loads a PEM certificate chain and PEM private key from in-memory slices,
    /// validating all certificates in the chain and verifying the private key matches the leaf.
    pub fn fromPem(gpa: mem.Allocator, cert_pem: []const u8, key_pem: []const u8) !CertKeyPair {
        var key = try PrivateKey.parsePem(key_pem);
        errdefer key.deinit();

        const b64 = std.base64.standard.decoderWithIgnore(" \t\r\n");
        var der_list: std.ArrayList(u8) = .empty;
        errdefer der_list.deinit(gpa);
        var ranges: std.ArrayList(Range) = .empty;
        errdefer ranges.deinit(gpa);

        var iter = PemBlockIterator.init(cert_pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
        while (try iter.next()) |encoded| {
            const decoded_upper = encoded.len / 4 * 3 + 3;
            try der_list.ensureUnusedCapacity(gpa, decoded_upper);

            const cert_start = der_list.items.len;
            const dest = der_list.allocatedSlice()[cert_start..];
            const decoded_len = try b64.decode(dest, encoded);
            der_list.items.len += decoded_len;
            try ranges.append(gpa, .{ .start = cert_start, .end = cert_start + decoded_len });
        }

        if (ranges.items.len == 0) return error.InvalidPemCertificate;

        for (ranges.items, 0..) |r, idx| {
            const cert_der = der_list.items[r.start..r.end];
            try validateX509Der(cert_der);
            const parsed = try (Certificate{
                .buffer = cert_der,
                .index = 0,
            }).parse();
            if (idx == 0 and !key.matchesLeafCert(parsed)) return error.PrivateKeyMismatch;
        }

        return .{
            .der_bytes = try der_list.toOwnedSlice(gpa),
            .cert_ranges = try ranges.toOwnedSlice(gpa),
            .key = key,
        };
    }

    /// Loads a PEM certificate chain and PEM private key from files relative to `dir`.
    pub fn fromFilePath(
        gpa: mem.Allocator,
        io: Io,
        dir: Io.Dir,
        cert_path: []const u8,
        key_path: []const u8,
    ) !CertKeyPair {
        const cert_pem = try dir.readFileAlloc(io, cert_path, gpa, .limited(256 * 1024));
        defer gpa.free(cert_pem);
        const key_pem = try dir.readFileAlloc(io, key_path, gpa, .limited(16 * 1024));
        defer {
            crypto.secureZero(u8, key_pem);
            gpa.free(key_pem);
        }
        return fromPem(gpa, cert_pem, key_pem);
    }

    /// Loads a PEM certificate chain and PEM private key from absolute paths.
    pub fn fromFilePathAbsolute(
        gpa: mem.Allocator,
        io: Io,
        cert_path: []const u8,
        key_path: []const u8,
    ) !CertKeyPair {
        return fromFilePath(gpa, io, .cwd(), cert_path, key_path);
    }
};

test "PrivateKey signs, prehash-signs, and verifies ECDSA P-256, P-384, and Ed25519" {
    var prng = std.Random.DefaultPrng.init(0xdead_beef);
    const rng = prng.random();
    const msg = "TLS 1.3 handshake signature check";

    {
        var seed: [EcdsaP256.KeyPair.seed_length]u8 = undefined;
        rng.bytes(&seed);
        const kp = try EcdsaP256.KeyPair.generateDeterministic(seed);
        var pk: PrivateKey = .{ .ecdsa_p256 = kp };
        defer pk.deinit();
        const sig = try pk.sign(msg, rng);

        var peer: PeerPublicKey = .{ .algo = .{ .X9_62_id_ecPublicKey = .X9_62_prime256v1 }, .len = 65 };
        peer.buf[0..65].* = kp.public_key.toUncompressedSec1();
        try peer.verifySignature(.tls_1_3, .ecdsa_secp256r1_sha256, sig.slice(), msg);
        try std.testing.expectError(
            error.TlsBadSignatureScheme,
            peer.verifySignature(.tls_1_3, .ecdsa_secp384r1_sha384, sig.slice(), msg),
        );
        try std.testing.expectError(
            error.TlsBadSignatureScheme,
            peer.verifySignature(.tls_1_3, .rsa_pkcs1_sha256, sig.slice(), msg),
        );
        try std.testing.expectError(
            error.InvalidSignature,
            peer.verifySignature(.tls_1_3, .ecdsa_secp256r1_sha256, sig.slice(), "tampered"),
        );

        var digest: [32]u8 = undefined;
        crypto.hash.sha2.Sha256.hash(msg, &digest, .{});
        const pre_sig = try pk.signPrehashed(&digest, rng);
        try peer.verifySignature(.tls_1_2, .ecdsa_secp256r1_sha256, pre_sig.slice(), msg);
        try std.testing.expectError(error.TlsIllegalParameter, pk.signPrehashed(digest[0..16], rng));
    }

    {
        var seed: [EcdsaP384.KeyPair.seed_length]u8 = undefined;
        rng.bytes(&seed);
        const kp = try EcdsaP384.KeyPair.generateDeterministic(seed);
        var pk: PrivateKey = .{ .ecdsa_p384 = kp };
        defer pk.deinit();
        const sig = try pk.sign(msg, rng);

        var peer: PeerPublicKey = .{ .algo = .{ .X9_62_id_ecPublicKey = .secp384r1 }, .len = 97 };
        peer.buf[0..97].* = kp.public_key.toUncompressedSec1();
        try peer.verifySignature(.tls_1_3, .ecdsa_secp384r1_sha384, sig.slice(), msg);

        var digest: [48]u8 = undefined;
        crypto.hash.sha2.Sha384.hash(msg, &digest, .{});
        const pre_sig = try pk.signPrehashed(&digest, rng);
        try peer.verifySignature(.tls_1_2, .ecdsa_secp384r1_sha384, pre_sig.slice(), msg);
    }

    {
        var seed: [Ed25519.KeyPair.seed_length]u8 = undefined;
        rng.bytes(&seed);
        const kp = try Ed25519.KeyPair.generateDeterministic(seed);
        var pk: PrivateKey = .{ .ed25519 = kp };
        defer pk.deinit();
        const sig = try pk.sign(msg, rng);

        var peer: PeerPublicKey = .{ .algo = .curveEd25519, .len = 32 };
        peer.buf[0..32].* = kp.public_key.toBytes();
        try peer.verifySignature(.tls_1_3, .ed25519, sig.slice(), msg);
        try std.testing.expectError(error.TlsBadSignatureScheme, pk.signPrehashed("01234567890123456789012345678901", rng));
    }
}

test "TrustStore and PrivateKey reject malformed PEM/DER cleanly without corrupting state" {
    const gpa = std.testing.allocator;
    const now: Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };

    var store = TrustStore.empty;
    defer store.deinit(gpa);

    try std.testing.expectError(error.InvalidPemCertificate, store.addPem(gpa, "not a pem", now));
    try std.testing.expectError(
        error.MissingEndCertificateMarker,
        store.addPem(gpa, "-----BEGIN CERTIFICATE-----\nAAAA", now),
    );
    try std.testing.expectError(error.CertificateFieldHasInvalidLength, store.addDer(gpa, &.{ 0x30, 0x80 }, now));
    try std.testing.expectEqual(@as(usize, 0), store.bundle.bytes.items.len);

    try std.testing.expectError(error.UnsupportedPrivateKey, PrivateKey.parsePem("no key here"));
    try std.testing.expectError(error.InvalidPrivateKey, PrivateKey.parsePem("-----BEGIN PRIVATE KEY-----\nAAAA"));
    try std.testing.expectError(
        error.InvalidPrivateKey,
        PrivateKey.parsePem("-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n-----END PRIVATE KEY-----"),
    );

    // Empty TLS 1.3 Certificate message: allowed when allow_empty=true, rejected when false.
    const empty_tls13 = [_]u8{ 0, 0, 0, 0 };
    try std.testing.expectEqual(@as(?PeerPublicKey, null), try verifyCertificateMessage(.tls_1_3, &empty_tls13, "", .insecure_skip_verify, 0, true));
    try std.testing.expectError(error.TlsCertificateRequired, verifyCertificateMessage(.tls_1_3, &empty_tls13, "", .insecure_skip_verify, 0, false));
    // Non-empty certificate_request_context rejected.
    try std.testing.expectError(error.TlsIllegalParameter, verifyCertificateMessage(.tls_1_3, &.{ 1, 0, 0, 0, 0 }, "", .insecure_skip_verify, 0, true));
}
