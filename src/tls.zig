//! Modern, pure-Zig TLS 1.3 / 1.2 library built on `std.Io` and `std.crypto`.
//!
//! Designed as a small, deep, zero-dependency infrastructure layer that works
//! identically over `std.Io.net.Stream`, `zio.net.Stream`, or any `*std.Io.Reader`
//! and `*std.Io.Writer` pair without depending on any runtime.
//!
//! Quick start (client):
//! ```zig
//! var input_buf: [tls.input_buffer_len]u8 = undefined;
//! var output_buf: [tls.output_buffer_len]u8 = undefined;
//! var r = stream.reader(&input_buf);
//! var w = stream.writer(&output_buf);
//!
//! var conn = try tls.client(&r.interface, &w.interface, .{
//!     .host = "example.com",
//!     .verification = .{ .verify_identity = &trust_store },
//!     .io = io,
//! });
//! defer conn.deinit();
//! ```

const std = @import("std");
const Io = std.Io;

pub const wire = @import("wire.zig");
pub const crypto = @import("crypto.zig");
pub const cert = @import("cert.zig");
pub const connection = @import("connection.zig");
pub const handshake = struct {
    pub const stream = @import("handshake/stream.zig");
    pub const client = @import("handshake/client.zig");
    pub const server = @import("handshake/server.zig");
};

// Top-level ergonomic exports
pub const Connection = connection.Connection;
pub const HandshakeInfo = connection.HandshakeInfo;
pub const input_buffer_len = connection.input_buffer_len;
pub const output_buffer_len = connection.output_buffer_len;

pub const ClientConfig = handshake.client.ClientConfig;
pub const ServerConfig = handshake.server.ServerConfig;
pub const ClientAuth = handshake.server.ClientAuth;
pub const KeyLog = handshake.stream.KeyLog;

pub const TrustStore = cert.TrustStore;
pub const Verification = cert.Verification;
pub const CertKeyPair = cert.CertKeyPair;
pub const PrivateKey = cert.PrivateKey;

pub const Version = wire.Version;
pub const CipherSuite = wire.CipherSuite;
pub const NamedGroup = wire.NamedGroup;
pub const SignatureScheme = wire.SignatureScheme;
pub const Alert = wire.Alert;

/// Upgrades an existing transport reader/writer pair using a TLS 1.3 or modern
/// TLS 1.2 (ECDHE + AEAD + EMS) client handshake.
///
/// Requirements:
/// - `input.buffer` must be writable and at least `input_buffer_len` (16645) bytes.
/// - `output.buffer` must be at least 2048 bytes (`output_buffer_len` = 16413 recommended).
pub fn client(input: *Io.Reader, output: *Io.Writer, config: ClientConfig) !Connection {
    return handshake.client.handshake(input, output, config);
}

/// Upgrades an existing transport reader/writer pair using a TLS 1.3 server handshake.
///
/// Requirements:
/// - `input.buffer` must be writable and at least `input_buffer_len` (16645) bytes.
/// - `output.buffer` must be at least 2048 bytes (`output_buffer_len` = 16413 recommended).
pub fn server(input: *Io.Reader, output: *Io.Writer, config: ServerConfig) !Connection {
    return handshake.server.handshake(input, output, config);
}

test {
    _ = wire;
    _ = crypto;
    _ = cert;
    _ = connection;
    _ = handshake.stream;
    _ = handshake.client;
    _ = handshake.server;
}
