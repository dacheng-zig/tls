//! Stateless TLS 1.3 / 1.2 wire types, constants, and bounds-checked codecs.
//! Zero I/O and zero heap allocations.

const std = @import("std");
const mem = std.mem;

pub const record_header_len: usize = 5;
pub const handshake_header_len: usize = 4;

/// Maximum plaintext bytes per TLS record (RFC 8446 §5.1 / RFC 5246 §6.2.1).
pub const max_cleartext_len: usize = 1 << 14; // 16384

/// Maximum TLS 1.3 TLSCiphertext payload length: 2^14 + 256 (RFC 8446 §5.2).
pub const max_ciphertext_len: usize = max_cleartext_len + 256; // 16640

/// Minimum input buffer size for in-place record decryption (5 + 16640).
pub const max_ciphertext_record_len: usize = record_header_len + max_ciphertext_len; // 16645

/// Recommended output buffer size for a full-size encrypted record (5 + 8 + 16384 + 16).
pub const max_encrypted_record_len: usize = record_header_len + 8 + max_cleartext_len + 16; // 16413

/// Minimum output buffer size accepted by handshake and connection entrypoints.
pub const min_output_buffer_len: usize = 2048;

/// RFC 8446 §4.1.3: Special ServerHello.random value indicating HelloRetryRequest.
pub const hello_retry_request_random: [32]u8 = .{
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

/// RFC 8446 §4.1.3 downgrade protection sentinels placed in ServerHello.random[24..32].
pub const downgrade_tls12_sentinel: [8]u8 = .{ 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01 };
pub const downgrade_tls11_sentinel: [8]u8 = .{ 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00 };

/// Legacy dummy ChangeCipherSpec record for TLS 1.3 middlebox compatibility (RFC 8446 §D.4).
pub const change_cipher_spec_record: [6]u8 = .{
    @backingInt(ContentType.change_cipher_spec),
    0x03,
    0x03,
    0x00,
    0x01,
    0x01,
};

pub const Version = enum(u16) {
    tls_1_0 = 0x0301,
    tls_1_1 = 0x0302,
    tls_1_2 = 0x0303,
    tls_1_3 = 0x0304,
    _,
};

pub const ContentType = enum(u8) {
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
    _,
};

pub const HandshakeType = enum(u8) {
    hello_request = 0,
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    end_of_early_data = 5,
    encrypted_extensions = 8,
    certificate = 11,
    server_key_exchange = 12,
    certificate_request = 13,
    server_hello_done = 14,
    certificate_verify = 15,
    client_key_exchange = 16,
    finished = 20,
    key_update = 24,
    message_hash = 254,
    _,
};

pub const ExtensionType = enum(u16) {
    server_name = 0,
    status_request = 5,
    supported_groups = 10,
    ec_point_formats = 11,
    signature_algorithms = 13,
    alpn = 16,
    signed_certificate_timestamp = 18,
    extended_master_secret = 23,
    session_ticket = 35,
    pre_shared_key = 41,
    early_data = 42,
    supported_versions = 43,
    cookie = 44,
    psk_key_exchange_modes = 45,
    certificate_authorities = 47,
    post_handshake_auth = 49,
    signature_algorithms_cert = 50,
    key_share = 51,
    renegotiation_info = 0xff01,
    _,
};

pub const NamedGroup = enum(u16) {
    secp256r1 = 0x0017,
    secp384r1 = 0x0018,
    x25519 = 0x001d,
    x25519_ml_kem768 = 0x11ec,
    _,

    pub const default_client: []const NamedGroup = &.{
        .x25519_ml_kem768,
        .x25519,
        .secp256r1,
        .secp384r1,
    };

    pub const default_server: []const NamedGroup = &.{
        .x25519_ml_kem768,
        .x25519,
        .secp256r1,
        .secp384r1,
    };

    pub fn isTls12Curve(self: NamedGroup) bool {
        return switch (self) {
            .x25519, .secp256r1, .secp384r1 => true,
            else => false,
        };
    }

    pub fn isSupported(self: NamedGroup) bool {
        return switch (self) {
            .x25519_ml_kem768, .x25519, .secp256r1, .secp384r1 => true,
            else => false,
        };
    }
};

pub const SignatureScheme = enum(u16) {
    rsa_pkcs1_sha256 = 0x0401,
    rsa_pkcs1_sha384 = 0x0501,
    rsa_pkcs1_sha512 = 0x0601,
    ecdsa_secp256r1_sha256 = 0x0403,
    ecdsa_secp384r1_sha384 = 0x0503,
    rsa_pss_rsae_sha256 = 0x0804,
    rsa_pss_rsae_sha384 = 0x0805,
    rsa_pss_rsae_sha512 = 0x0806,
    ed25519 = 0x0807,
    rsa_pss_pss_sha256 = 0x0809,
    rsa_pss_pss_sha384 = 0x080a,
    rsa_pss_pss_sha512 = 0x080b,
    _,

    /// Modern signature schemes supported for verification (no SHA-1 / MD5).
    pub const supported_verify: []const SignatureScheme = &.{
        .ecdsa_secp256r1_sha256,
        .ecdsa_secp384r1_sha384,
        .ed25519,
        .rsa_pss_rsae_sha256,
        .rsa_pss_rsae_sha384,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha256,
        .rsa_pss_pss_sha384,
        .rsa_pss_pss_sha512,
        .rsa_pkcs1_sha256,
        .rsa_pkcs1_sha384,
        .rsa_pkcs1_sha512,
    };

    pub fn isTls13Allowed(self: SignatureScheme) bool {
        return switch (self) {
            .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            .ed25519,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            => true,
            else => false,
        };
    }

    pub fn isRsa(self: SignatureScheme) bool {
        return switch (self) {
            .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            => true,
            else => false,
        };
    }

    pub fn isEcdsa(self: SignatureScheme) bool {
        return switch (self) {
            .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 => true,
            else => false,
        };
    }
};

pub const HashAlgo = enum {
    sha256,
    sha384,

    pub const max_digest_len: usize = 48;

    pub fn digestLen(self: HashAlgo) usize {
        return switch (self) {
            .sha256 => 32,
            .sha384 => 48,
        };
    }
};

pub const CipherSuite = enum(u16) {
    // TLS 1.3 AEAD suites (RFC 8446 §B.4)
    TLS_AES_128_GCM_SHA256 = 0x1301,
    TLS_AES_256_GCM_SHA384 = 0x1302,
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303,

    // Modern TLS 1.2 ECDHE + AEAD suites (RFC 5289 / RFC 7905)
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xc02b,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xc02f,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xc02c,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xc030,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xcca9,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xcca8,
    _,

    /// Default client cipher suite preference: TLS 1.3 first, then modern TLS 1.2 ECDHE-AEAD.
    pub const default_all: []const CipherSuite = &.{
        .TLS_AES_128_GCM_SHA256,
        .TLS_AES_256_GCM_SHA384,
        .TLS_CHACHA20_POLY1305_SHA256,
        .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };

    /// TLS 1.3 only cipher suites.
    pub const tls13_only: []const CipherSuite = &.{
        .TLS_AES_128_GCM_SHA256,
        .TLS_AES_256_GCM_SHA384,
        .TLS_CHACHA20_POLY1305_SHA256,
    };

    /// Modern TLS 1.2 ECDHE + AEAD suites only.
    pub const tls12_only: []const CipherSuite = &.{
        .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };

    pub fn protocolVersion(self: CipherSuite) ?Version {
        return switch (self) {
            .TLS_AES_128_GCM_SHA256,
            .TLS_AES_256_GCM_SHA384,
            .TLS_CHACHA20_POLY1305_SHA256,
            => .tls_1_3,
            .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            => .tls_1_2,
            else => null,
        };
    }

    pub fn hashAlgo(self: CipherSuite) ?HashAlgo {
        return switch (self) {
            .TLS_AES_128_GCM_SHA256,
            .TLS_CHACHA20_POLY1305_SHA256,
            .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            => .sha256,
            .TLS_AES_256_GCM_SHA384,
            .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            => .sha384,
            else => null,
        };
    }

    pub fn isTls12Ecdsa(self: CipherSuite) bool {
        return switch (self) {
            .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            => true,
            else => false,
        };
    }

    pub fn isTls12Rsa(self: CipherSuite) bool {
        return switch (self) {
            .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            => true,
            else => false,
        };
    }
};

pub const Alert = struct {
    level: Level,
    description: Description,

    pub const Level = enum(u8) {
        warning = 1,
        fatal = 2,
        _,
    };

    pub const Description = enum(u8) {
        close_notify = 0,
        unexpected_message = 10,
        bad_record_mac = 20,
        record_overflow = 22,
        handshake_failure = 40,
        bad_certificate = 42,
        unsupported_certificate = 43,
        certificate_revoked = 44,
        certificate_expired = 45,
        certificate_unknown = 46,
        illegal_parameter = 47,
        unknown_ca = 48,
        access_denied = 49,
        decode_error = 50,
        decrypt_error = 51,
        protocol_version = 70,
        insufficient_security = 71,
        internal_error = 80,
        inappropriate_fallback = 86,
        user_canceled = 90,
        missing_extension = 109,
        unsupported_extension = 110,
        unrecognized_name = 112,
        bad_certificate_status_response = 113,
        unknown_psk_identity = 115,
        certificate_required = 116,
        no_application_protocol = 120,
        _,

        pub const Error = error{
            TlsAlertUnexpectedMessage,
            TlsAlertBadRecordMac,
            TlsAlertRecordOverflow,
            TlsAlertHandshakeFailure,
            TlsAlertBadCertificate,
            TlsAlertUnsupportedCertificate,
            TlsAlertCertificateRevoked,
            TlsAlertCertificateExpired,
            TlsAlertCertificateUnknown,
            TlsAlertIllegalParameter,
            TlsAlertUnknownCa,
            TlsAlertAccessDenied,
            TlsAlertDecodeError,
            TlsAlertDecryptError,
            TlsAlertProtocolVersion,
            TlsAlertInsufficientSecurity,
            TlsAlertInternalError,
            TlsAlertInappropriateFallback,
            TlsAlertUserCanceled,
            TlsAlertMissingExtension,
            TlsAlertUnsupportedExtension,
            TlsAlertUnrecognizedName,
            TlsAlertBadCertificateStatusResponse,
            TlsAlertUnknownPskIdentity,
            TlsAlertCertificateRequired,
            TlsAlertNoApplicationProtocol,
            TlsAlertUnknown,
        };

        pub fn toError(self: Description) Error {
            return switch (self) {
                .unexpected_message => error.TlsAlertUnexpectedMessage,
                .bad_record_mac => error.TlsAlertBadRecordMac,
                .record_overflow => error.TlsAlertRecordOverflow,
                .handshake_failure => error.TlsAlertHandshakeFailure,
                .bad_certificate => error.TlsAlertBadCertificate,
                .unsupported_certificate => error.TlsAlertUnsupportedCertificate,
                .certificate_revoked => error.TlsAlertCertificateRevoked,
                .certificate_expired => error.TlsAlertCertificateExpired,
                .certificate_unknown => error.TlsAlertCertificateUnknown,
                .illegal_parameter => error.TlsAlertIllegalParameter,
                .unknown_ca => error.TlsAlertUnknownCa,
                .access_denied => error.TlsAlertAccessDenied,
                .decode_error => error.TlsAlertDecodeError,
                .decrypt_error => error.TlsAlertDecryptError,
                .protocol_version => error.TlsAlertProtocolVersion,
                .insufficient_security => error.TlsAlertInsufficientSecurity,
                .internal_error => error.TlsAlertInternalError,
                .inappropriate_fallback => error.TlsAlertInappropriateFallback,
                .user_canceled => error.TlsAlertUserCanceled,
                .missing_extension => error.TlsAlertMissingExtension,
                .unsupported_extension => error.TlsAlertUnsupportedExtension,
                .unrecognized_name => error.TlsAlertUnrecognizedName,
                .bad_certificate_status_response => error.TlsAlertBadCertificateStatusResponse,
                .unknown_psk_identity => error.TlsAlertUnknownPskIdentity,
                .certificate_required => error.TlsAlertCertificateRequired,
                .no_application_protocol => error.TlsAlertNoApplicationProtocol,
                else => error.TlsAlertUnknown,
            };
        }
    };

    pub const close_notify: Alert = .{ .level = .warning, .description = .close_notify };

    pub fn fatal(desc: Description) Alert {
        return .{ .level = .fatal, .description = desc };
    }

    pub fn fromBytes(bytes: [2]u8) Alert {
        return .{
            .level = @fromBackingInt(bytes[0]),
            .description = @fromBackingInt(bytes[1]),
        };
    }

    pub fn toBytes(self: Alert) [2]u8 {
        return .{ @backingInt(self.level), @backingInt(self.description) };
    }
};

pub const RecordHeader = struct {
    content_type: ContentType,
    legacy_version: Version,
    length: u16,

    pub fn parse(bytes: [record_header_len]u8) RecordHeader {
        return .{
            .content_type = @fromBackingInt(bytes[0]),
            .legacy_version = @fromBackingInt(mem.readInt(u16, bytes[1..3], .big)),
            .length = mem.readInt(u16, bytes[3..5], .big),
        };
    }

    pub fn encode(self: RecordHeader) [record_header_len]u8 {
        var out: [record_header_len]u8 = undefined;
        out[0] = @backingInt(self.content_type);
        mem.writeInt(u16, out[1..3], @backingInt(self.legacy_version), .big);
        mem.writeInt(u16, out[3..5], self.length, .big);
        return out;
    }
};

pub const DecodeError = error{TlsDecodeError};
pub const EncodeError = error{TlsBufferTooSmall};

/// Bounds-checked big-endian wire decoder over an immutable byte slice.
pub const Decoder = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn init(buf: []const u8) Decoder {
        return .{ .buf = buf, .pos = 0 };
    }

    pub fn remaining(self: Decoder) usize {
        return self.buf.len - self.pos;
    }

    pub fn rest(self: Decoder) []const u8 {
        return self.buf[self.pos..];
    }

    pub fn isEmpty(self: Decoder) bool {
        return self.pos == self.buf.len;
    }

    pub fn expectEmpty(self: Decoder) DecodeError!void {
        if (self.pos != self.buf.len) return error.TlsDecodeError;
    }

    pub fn readByte(self: *Decoder) DecodeError!u8 {
        if (self.remaining() < 1) return error.TlsDecodeError;
        const b = self.buf[self.pos];
        self.pos += 1;
        return b;
    }

    pub fn readInt(self: *Decoder, comptime T: type) DecodeError!T {
        const size = @divExact(@bitSizeOf(T), 8);
        if (self.remaining() < size) return error.TlsDecodeError;
        const val = mem.readInt(T, self.buf[self.pos..][0..size], .big);
        self.pos += size;
        return val;
    }

    pub fn readEnum(self: *Decoder, comptime E: type) DecodeError!E {
        const Backing = std.meta.BackingInt(E);
        return @fromBackingInt(try self.readInt(Backing));
    }

    pub fn readArray(self: *Decoder, comptime n: usize) DecodeError![n]u8 {
        if (self.remaining() < n) return error.TlsDecodeError;
        const out = self.buf[self.pos..][0..n].*;
        self.pos += n;
        return out;
    }

    pub fn readSlice(self: *Decoder, len: usize) DecodeError![]const u8 {
        if (self.remaining() < len) return error.TlsDecodeError;
        const out = self.buf[self.pos .. self.pos + len];
        self.pos += len;
        return out;
    }

    pub fn skip(self: *Decoder, len: usize) DecodeError!void {
        if (self.remaining() < len) return error.TlsDecodeError;
        self.pos += len;
    }

    /// Reads a length-prefixed TLS vector (`opaque data<0..2^bits-1>`) and returns its slice.
    pub fn readVec(self: *Decoder, comptime LenT: type) DecodeError![]const u8 {
        const len = try self.readInt(LenT);
        return self.readSlice(len);
    }

    /// Reads a length-prefixed TLS vector as a nested bounded `Decoder`.
    pub fn subDecoder(self: *Decoder, comptime LenT: type) DecodeError!Decoder {
        return init(try self.readVec(LenT));
    }
};

/// Bounds-checked big-endian wire encoder over a caller-provided mutable slice.
pub const Encoder = struct {
    buf: []u8,
    pos: usize = 0,

    pub const Mark = struct {
        len_pos: usize,
        len_size: usize,
    };

    pub fn init(buf: []u8) Encoder {
        return .{ .buf = buf, .pos = 0 };
    }

    pub fn written(self: Encoder) []const u8 {
        return self.buf[0..self.pos];
    }

    pub fn writtenMut(self: *Encoder) []u8 {
        return self.buf[0..self.pos];
    }

    pub fn remaining(self: Encoder) usize {
        return self.buf.len - self.pos;
    }

    pub fn writeByte(self: *Encoder, b: u8) EncodeError!void {
        if (self.remaining() < 1) return error.TlsBufferTooSmall;
        self.buf[self.pos] = b;
        self.pos += 1;
    }

    pub fn writeInt(self: *Encoder, comptime T: type, val: T) EncodeError!void {
        const size = @divExact(@bitSizeOf(T), 8);
        if (self.remaining() < size) return error.TlsBufferTooSmall;
        mem.writeInt(T, self.buf[self.pos..][0..size], val, .big);
        self.pos += size;
    }

    pub fn writeEnum(self: *Encoder, val: anytype) EncodeError!void {
        const Backing = std.meta.BackingInt(@TypeOf(val));
        try self.writeInt(Backing, @backingInt(val));
    }

    pub fn writeSlice(self: *Encoder, bytes: []const u8) EncodeError!void {
        if (self.remaining() < bytes.len) return error.TlsBufferTooSmall;
        @memcpy(self.buf[self.pos .. self.pos + bytes.len], bytes);
        self.pos += bytes.len;
    }

    pub fn writeVec(self: *Encoder, comptime LenT: type, bytes: []const u8) EncodeError!void {
        const len = std.math.cast(LenT, bytes.len) orelse return error.TlsBufferTooSmall;
        try self.writeInt(LenT, len);
        try self.writeSlice(bytes);
    }

    pub fn beginVec(self: *Encoder, comptime LenT: type) EncodeError!Mark {
        const size = @divExact(@bitSizeOf(LenT), 8);
        if (self.remaining() < size) return error.TlsBufferTooSmall;
        const mark: Mark = .{ .len_pos = self.pos, .len_size = size };
        self.pos += size;
        return mark;
    }

    pub fn endVec(self: *Encoder, comptime LenT: type, mark: Mark) EncodeError!void {
        const size = @divExact(@bitSizeOf(LenT), 8);
        std.debug.assert(mark.len_size == size);
        const body_len = self.pos - (mark.len_pos + size);
        const len = std.math.cast(LenT, body_len) orelse return error.TlsBufferTooSmall;
        mem.writeInt(LenT, self.buf[mark.len_pos..][0..size], len, .big);
    }

    pub fn beginHandshake(self: *Encoder, hs_type: HandshakeType) EncodeError!Mark {
        try self.writeEnum(hs_type);
        return self.beginVec(u24);
    }

    pub fn endHandshake(self: *Encoder, mark: Mark) EncodeError!void {
        return self.endVec(u24, mark);
    }

    pub fn beginExtension(self: *Encoder, ext_type: ExtensionType) EncodeError!Mark {
        try self.writeEnum(ext_type);
        return self.beginVec(u16);
    }

    pub fn endExtension(self: *Encoder, mark: Mark) EncodeError!void {
        return self.endVec(u16, mark);
    }
};

/// Tracks extension types seen within one extension block to reject duplicates (RFC 8446 §4.2).
pub const ExtensionSet = struct {
    seen: [64]u16 = undefined,
    len: usize = 0,

    pub fn add(self: *ExtensionSet, ext_type: ExtensionType) error{TlsIllegalParameter}!void {
        const raw = @backingInt(ext_type);
        for (self.seen[0..self.len]) |prev| {
            if (prev == raw) return error.TlsIllegalParameter;
        }
        if (self.len < self.seen.len) {
            self.seen[self.len] = raw;
            self.len += 1;
        }
    }
};

/// Maps an internal protocol error to its RFC 8446 / 5246 fatal alert description,
/// or `null` for local transport/resource errors.
pub fn alertForError(err: anyerror) ?Alert.Description {
    return switch (err) {
        error.TlsUnexpectedMessage => .unexpected_message,
        error.TlsBadRecordMac => .bad_record_mac,
        error.TlsRecordOverflow => .record_overflow,
        error.TlsDecodeError => .decode_error,
        error.TlsDecryptError, error.InvalidSignature, error.SignatureVerificationFailed => .decrypt_error,
        error.TlsIllegalParameter, error.TlsBadSignatureScheme => .illegal_parameter,
        error.TlsUnsupportedVersion => .protocol_version,
        error.TlsMissingExtension => .missing_extension,
        error.TlsUnsupportedExtension => .unsupported_extension,
        error.TlsUnrecognizedName => .unrecognized_name,
        error.TlsNoApplicationProtocol => .no_application_protocol,
        error.TlsHandshakeFailure => .handshake_failure,
        error.TlsCertificateRequired => .certificate_required,
        error.CertificateExpired, error.CertificateNotYetValid => .certificate_expired,
        error.CertificateIssuerNotFound => .unknown_ca,
        error.CertificateHostMismatch,
        error.CertificateSignatureInvalid,
        error.CertificateIssuerMismatch,
        error.CertificatePublicKeyInvalid,
        error.CertificateFieldHasInvalidLength,
        error.CertificateFieldHasWrongDataType,
        error.CertificateSignatureAlgorithmMismatch,
        error.CertificateSignatureAlgorithmUnsupported,
        error.CertificateSignatureInvalidLength,
        error.CertificateSignatureNamedCurveUnsupported,
        error.CertificateSignatureUnsupportedBitCount,
        error.UnsupportedCertificateVersion,
        error.CertificateTimeInvalid,
        error.CertificateHasUnrecognizedObjectId,
        error.CertificateHasInvalidBitString,
        error.TlsCertificateNotVerified,
        => .bad_certificate,
        else => null,
    };
}

test "Decoder and Encoder round-trip nested vectors and bounds" {
    var buf: [64]u8 = undefined;
    var enc = Encoder.init(&buf);

    const hs = try enc.beginHandshake(.client_hello);
    try enc.writeEnum(Version.tls_1_2);
    const ext = try enc.beginExtension(.server_name);
    try enc.writeVec(u16, "example.com");
    try enc.endExtension(ext);
    try enc.endHandshake(hs);

    var dec = Decoder.init(enc.written());
    try std.testing.expectEqual(HandshakeType.client_hello, try dec.readEnum(HandshakeType));
    var body = try dec.subDecoder(u24);
    try dec.expectEmpty();

    try std.testing.expectEqual(Version.tls_1_2, try body.readEnum(Version));
    try std.testing.expectEqual(ExtensionType.server_name, try body.readEnum(ExtensionType));
    var ext_dec = try body.subDecoder(u16);
    try body.expectEmpty();
    try std.testing.expectEqualStrings("example.com", try ext_dec.readVec(u16));
    try ext_dec.expectEmpty();

    // Truncated input and trailing bytes both fail cleanly.
    var bad = Decoder.init(enc.written()[0..5]);
    try std.testing.expectError(error.TlsDecodeError, bad.readSlice(6));
    var trailing = Decoder.init(enc.written());
    _ = try trailing.readByte();
    try std.testing.expectError(error.TlsDecodeError, trailing.expectEmpty());

    // Encoder rejects buffer overflow and vector length overflow.
    var tiny: [3]u8 = undefined;
    var small_enc = Encoder.init(&tiny);
    try std.testing.expectError(error.TlsBufferTooSmall, small_enc.writeSlice("abcd"));
    var big_buf: [300]u8 = undefined;
    var big_enc = Encoder.init(&big_buf);
    try std.testing.expectError(error.TlsBufferTooSmall, big_enc.writeVec(u8, big_buf[0..256]));
}

test "RecordHeader, Alert, ExtensionSet, and algorithm classification" {
    const hdr: RecordHeader = .{
        .content_type = .application_data,
        .legacy_version = .tls_1_2,
        .length = 1234,
    };
    try std.testing.expectEqual(hdr, RecordHeader.parse(hdr.encode()));

    const alert = Alert.fatal(.bad_record_mac);
    try std.testing.expectEqual(alert, Alert.fromBytes(alert.toBytes()));
    try std.testing.expectEqual(error.TlsAlertBadRecordMac, alert.description.toError());
    try std.testing.expectEqual(error.TlsAlertUnknown, (@as(Alert.Description, @fromBackingInt(250))).toError());

    try std.testing.expectEqual(@as(?Alert.Description, .decode_error), alertForError(error.TlsDecodeError));
    try std.testing.expectEqual(@as(?Alert.Description, .unknown_ca), alertForError(error.CertificateIssuerNotFound));
    try std.testing.expectEqual(@as(?Alert.Description, null), alertForError(error.ReadFailed));

    var exts: ExtensionSet = .{};
    try exts.add(.server_name);
    try exts.add(.alpn);
    try std.testing.expectError(error.TlsIllegalParameter, exts.add(.server_name));

    try std.testing.expect(!SignatureScheme.rsa_pkcs1_sha256.isTls13Allowed());
    try std.testing.expect(SignatureScheme.rsa_pss_rsae_sha256.isTls13Allowed());
    try std.testing.expect(!NamedGroup.x25519_ml_kem768.isTls12Curve());
    try std.testing.expect(NamedGroup.x25519_ml_kem768.isSupported());
    try std.testing.expectEqual(@as(?Version, null), (@as(CipherSuite, @fromBackingInt(0x002f))).protocolVersion());
}
