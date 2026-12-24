# tls

[English](README.md) | [简体中文](README.zh_CN.md)

[![Zig 0.17+](https://img.shields.io/badge/Zig-0.17%2B-f7a41d?logo=zig&logoColor=white)](https://ziglang.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-2563eb)](build.zig.zon)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**A modern, zero-dependency, pure-Zig TLS 1.3 and TLS 1.2 library**, built directly on Zig 0.17 `std.Io` and `std.crypto`.

---

## Why `tls`?

Zig's `std.crypto.tls` is still incomplete for real-world production infrastructure: it cannot answer server `CertificateRequest` messages (breaking TLS against MySQL/MariaDB and mTLS endpoints), lacks a TLS 1.3 server, requires four 16 KiB buffers per connection, and is not structured for lock-free concurrent full-duplex reads and writes.

`tls` fills that gap as a **small, auditable, deep-module foundation** designed to power networking libraries (database drivers, HTTP/RPC clients and servers, `zio`-based services) until `std.crypto.tls` reaches full parity and retires it.

Key design goals:

- **Zero runtime coupling**: operates strictly over `*std.Io.Reader` and `*std.Io.Writer`, so it works seamlessly with `std.Io.net.Stream`, `zio.net.Stream`, or in-memory test streams without depending on `zio` or any external package.
- **Zero hand-rolled cryptography**: 100% of AEAD, HKDF, HMAC, SHA-2, ECDH, ML-KEM-768, ECDSA, Ed25519, and X.509 signature verification delegates directly to `std.crypto`.
- **High performance & low memory footprint**: in-place AEAD encrypt/decrypt requires only **2 record buffers (~33 KiB)** per connection (half of `std.crypto.tls.Client`). `Connection` data-path methods (`next`, `read`, `write`, `writeAll`, `close`) take no `std.mem.Allocator`, guaranteeing **zero heap allocations** at compile time.
- **Lock-free full-duplex concurrency**: read-half and write-half cipher states are physically disjoint with atomic shutdown and `KeyUpdate` coordination — one fiber/thread can read while another writes without a mutex.
- **Idiomatic `std.Io` DX**: explicit verification policies (no silent insecure defaults), standard `std.Io.Reader` / `std.Io.Writer` adapters, structured `Alert` diagnostics, and Wireshark `SSLKEYLOGFILE` support.

---

## Protocol & Algorithm Support

### Supported

| Category | Support |
| --- | --- |
| **TLS 1.3 (RFC 8446)** | Client & Server; 1-RTT, `HelloRetryRequest`, `KeyUpdate`, `CertificateRequest` (empty reply & mTLS), SNI, ALPN, RFC 8446 §4.1.3 downgrade sentinel protection |
| **TLS 1.2 (RFC 5246)** | Client only; modern ECDHE + AEAD suites with Extended Master Secret (RFC 7627), empty `renegotiation_info` (RFC 5746), `CertificateRequest` (empty reply & ECDSA mTLS), ALPN |
| **Cipher Suites (TLS 1.3)** | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| **Cipher Suites (TLS 1.2)** | `TLS_ECDHE_{ECDSA,RSA}_WITH_{AES_128_GCM_SHA256,AES_256_GCM_SHA384,CHACHA20_POLY1305_SHA256}` |
| **Key Exchange** | `X25519MLKEM768` (post-quantum hybrid), `X25519`, `secp256r1` (P-256), `secp384r1` (P-384) |
| **Peer Cert Verification** | RSA (2048 / 3072 / 4096-bit, PKCS#1 v1.5 & RSA-PSS), ECDSA (P-256 / P-384), Ed25519 |
| **Own Cert Signing (mTLS / Server)** | ECDSA (P-256 / P-384) and Ed25519 private keys in PKCS#8 (`PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`) PEM format |
| **Verification Policies** | `.verify_identity` (CA + host), `.verify_ca` (CA only, ideal for MySQL/RDS/IPs), `.self_signed`, `.insecure_skip_verify` |

### Intentionally Excluded

Legacy and weakened mechanisms are rejected by design:

- TLS 1.0 / TLS 1.1 and SSLv3
- CBC cipher suites, static RSA key exchange, RC4, 3DES, DHE
- SHA-1 / MD5 handshake signatures and RSA keys smaller than 2048 bits
- TLS 1.2 renegotiation (`HelloRequest`) and TLS compression

---

## Installation

Using [`rig`](https://github.com/getzig/rig) (recommended for SemVer constraints, lockfiles, and `rig update`):

```bash
rig add tls --git https://github.com/dacheng-zig/tls --version ^0.1.3
```

Or using Zig's native `zig fetch`:

```bash
zig fetch --save git+https://github.com/dacheng-zig/tls#0.1.3
```

Wire the module in `build.zig`:

```zig
const tls_dep = b.dependency("tls", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("tls", tls_dep.module("tls"));
```

---

## Quick Start

### 1. TLS Client (`std.Io.net.Stream` or `zio.net.Stream`)

```zig
const std = @import("std");
const tls = @import("tls");

pub fn connectHttps(gpa: std.mem.Allocator, io: std.Io, host: []const u8) !void {
    // Load OS root certificates once and share immutably across connections/fibers.
    var store = try tls.TrustStore.fromSystem(gpa, io);
    defer store.deinit(gpa);

    const host_name = try std.Io.net.HostName.init(host);
    var tcp = try host_name.connect(io, 443, .{ .mode = .stream });
    defer tcp.close(io);

    // Only 2 record buffers (~33 KiB total) are needed per connection.
    var in_buf: [tls.input_buffer_len]u8 = undefined;
    var out_buf: [tls.output_buffer_len]u8 = undefined;
    var r = tcp.reader(io, &in_buf); // with zio: `tcp.reader(&in_buf)`
    var w = tcp.writer(io, &out_buf); // with zio: `tcp.writer(&out_buf)`

    var conn = try tls.client(&r.interface, &w.interface, .{
        .host = host,
        .verification = .{ .verify_identity = &store },
        .alpn_protocols = &.{"http/1.1"},
        .io = io, // or pass `.rng` and `.now` directly without `std.Io`
    });
    defer conn.deinit();

    try conn.writeAll("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");

    var resp_buf: [4096]u8 = undefined;
    while (true) {
        const n = try conn.read(&resp_buf);
        if (n == 0) break;
        // process resp_buf[0..n]
    }
    try conn.close();
}
```

> **Note for `zio` users**: `zio.net.Stream.reader(&in_buf)` and `zio.net.Stream.writer(&out_buf)` already implement `std.Io.Reader` and `std.Io.Writer` without blocking the event loop, and `rt.io()` provides `std.Io`. If your transport does not carry a `std.Io`, supply `.rng` and `.now` in `ClientConfig` / `ServerConfig` instead.

### 2. Database / Pinned CA (`verify_ca`) & mTLS Client

```zig
var store = tls.TrustStore.empty;
defer store.deinit(gpa);
try store.addFilePath(gpa, io, .cwd(), "ca.pem");
// Or load from an in-memory PEM slice:
// try store.addPem(gpa, ca_pem_bytes, std.Io.Timestamp.now(io, .real));

// Optional client certificate for mTLS (ECDSA P-256/P-384 or Ed25519).
// Leave `.auth = null` to reply with an empty Certificate message (e.g. MySQL default).
var client_cert = try tls.CertKeyPair.fromFilePath(gpa, io, .cwd(), "client.crt", "client.key");
defer client_cert.deinit(gpa);

var conn = try tls.client(&r.interface, &w.interface, .{
    .host = "127.0.0.1", // IP literals are automatically omitted from SNI per RFC 6066
    .verification = .{ .verify_ca = &store },
    .auth = &client_cert,
    .io = io,
});
defer conn.deinit();
```

### 3. TLS 1.3 Server (Static Identity, SNI Callback, mTLS)

```zig
var server_cert = try tls.CertKeyPair.fromFilePath(gpa, io, .cwd(), "server.crt", "server.key");
defer server_cert.deinit(gpa);

var client_ca = tls.TrustStore.empty;
defer client_ca.deinit(gpa);
try client_ca.addFilePath(gpa, io, .cwd(), "client-ca.pem");

var conn = try tls.server(&r.interface, &w.interface, .{
    .identity = .{ .static = &server_cert },
    // Or select certificates dynamically by SNI:
    // .identity = .{ .select = .{ .context = &router, .selectFn = Router.selectCert } },
    .client_auth = .{ .require = &client_ca }, // `.none`, `.request`, or `.require`
    .alpn_protocols = &.{ "h2", "http/1.1" },
    .io = io,
});
defer conn.deinit();
```

### 4. `std.Io.Reader` / `std.Io.Writer` Adapters & Diagnostics

```zig
// Wrap a Connection as standard Zig 0.17 buffered Reader / Writer:
var r_buf: [4096]u8 = undefined;
var w_buf: [4096]u8 = undefined;
var tls_reader = conn.reader(&r_buf);
var tls_writer = conn.writer(&w_buf);

try tls_writer.interface.print("hello {s}\n", .{"tls"});
try tls_writer.interface.flush();

// Inspect negotiated handshake parameters:
const ver = conn.info.version;
const suite = conn.info.cipher_suite;
const alpn = conn.alpnProtocol();
_ = .{ ver, suite, alpn };
```

To inspect failures or decrypt captures in Wireshark, pass `.alert_out = &alert` and `.key_log = .{ .writer = &keylog_writer }` in `ClientConfig` or `ServerConfig`.

---

## Architecture & Performance

Dependencies are strictly unidirectional across five focused modules:

```text
src/
  tls.zig               Public API facade
  wire.zig              Stateless record/handshake/extension codecs (zero I/O, zero alloc)
  crypto.zig            Thin std.crypto adapter (Transcript, KeySchedule, PRF, TrafficCipher, KeyExchange)
  cert.zig              TrustStore, X.509 chain & signature verification, ECDSA/Ed25519 CertKeyPair
  connection.zig        Lock-free concurrent dual-half Connection + std.Io.Reader/Writer adapters
  handshake/
    stream.zig          Record reassembly, cross-epoch alignment guard, fatal alerts, KeyLog
    client.zig          TLS 1.3 + modern TLS 1.2 client state machine
    server.zig          TLS 1.3 server state machine
```

- **In-place AEAD**: `Connection.next()` decrypts each TLS record directly inside `input.buffer` and returns a zero-copy slice; `Connection.write()` / `writeAll()` encrypts directly into `output.buffer`.
- **Buffer budget**: `input_buffer_len` = `16,645 B`, `output_buffer_len` = `16,413 B` (~33 KiB total per connection).
- **Cross-epoch safety**: `HandshakeStream.expectAligned()` forbids switching cipher epochs while unconsumed handshake bytes remain buffered from the previous epoch.
- **Secret hygiene**: Ephemeral keys, shared secrets, key schedules, private keys, and traffic ciphers are zeroized via `std.crypto.secureZero` on teardown.

---

## Security Scope & Limitations

Be aware of the explicit boundaries of this library before deploying to hostile public networks:

- **No independent security audit**: Although all cryptographic primitives come from Zig `std.crypto`, the TLS protocol state machine has not undergone a formal third-party security audit.
- **Signing key algorithms**: Local private-key signing (mTLS client auth and TLS 1.3 server certificates) currently supports **ECDSA (P-256 / P-384)** and **Ed25519** only. Peer verification fully supports **RSA (2048/3072/4096)**, ECDSA, and Ed25519.
- **X.509 checks**: Certificate parsing and chain verification build on `std.crypto.Certificate` (no CRL / OCSP revocation checking).
- **Session resumption / 0-RTT**: Not implemented; server-sent `NewSessionTicket` messages are parsed and safely skipped.

---

## Testing & Verification

- **Offline tests (`zig build test`)**: require Zig `0.17+` only (zero external dependencies).
- **Interop tests (`zig build interop_test`)**: require local `openssl` and `go` on `PATH`.

```bash
# Format verification
zig build fmt

# Offline test suite (unit tests, RFC 8448 §3 vectors, loopback matrix, fuzz smoke)
zig build test --summary all

# Fuzz wire codecs
zig build test --fuzz=500K --summary all

# Live interoperability against local OpenSSL and Go crypto/tls
zig build interop_test --summary all

# Release verification
zig build test -Doptimize=fast --summary all
zig build interop_test -Doptimize=fast --summary all
```

What is verified:

- **RFC 8448 §3 test vectors** (`tests/rfc8448_test.zig`): byte-for-byte verification of X25519 shared secret, transcript hash, early/handshake/master & traffic secrets, Finished MAC, and encrypted TLS 1.3 record framing.
- **Offline loopback & negative tests** (`tests/loopback_test.zig`): all 3 TLS 1.3 suites × all 4 groups (incl. `X25519MLKEM768`), HRR, SNI callback & `unrecognized_name`, ALPN, empty `CertificateRequest` & mTLS, all 4 verification policies, 128 KiB concurrent full-duplex streaming + `KeyUpdate` + `SSLKEYLOGFILE`, RFC 8446 §4.1.3 downgrade sentinel rejection, and `std.testing.fuzz` decoder smoke testing.
- **Independent interop** (`tests/interop_test.zig`): bidirectional tests against **OpenSSL** (`s_server` / `s_client`, including `-verify 1` MySQL-style `CertificateRequest` on TLS 1.3 & TLS 1.2) and **Go `crypto/tls`** (all 6 TLS 1.2 ECDHE-AEAD suites + EMS, TLS 1.3 RSA/ECDSA/Ed25519, HRR, ALPN, KeyUpdate, and mTLS).

---

## FAQ

- **Why must `input.buffer` be writable and at least `16,645 B` (`input_buffer_len`)?** `Connection` decrypts each TLS ciphertext record in place directly inside `input.buffer` (max RFC 8446 record size `5 + 16,640 = 16,645 B`) and hands back a zero-copy slice via `next()`. This cuts per-connection TLS buffers in half (~33 KiB vs ~66 KiB in `std.crypto.tls.Client`).
- **How do I read and write concurrently on one `Connection` (e.g. in `zio` fibers)?** Read-half and write-half cipher states are physically disjoint with atomic close/`KeyUpdate` flags: one fiber/thread may call `read` / `next` while another concurrently calls `write` / `writeAll` / `close` without a mutex. Do not issue concurrent reads from multiple tasks or concurrent writes from multiple tasks.
- **Can `tls` connect to servers with RSA certificates if RSA signing isn't supported?** Yes. Peer certificate verification fully supports RSA (2048/3072/4096-bit PKCS#1 v1.5 and PSS), ECDSA, and Ed25519 via `std.crypto.Certificate`. Only **local private-key signing** (your own mTLS client cert or TLS 1.3 server cert) is restricted to ECDSA (P-256 / P-384) and Ed25519 because `std.crypto` does not provide constant-time RSA private-key signing.

---

## License

MIT — Copyright (c) 2026 Dacheng Gao. See [LICENSE](LICENSE).
