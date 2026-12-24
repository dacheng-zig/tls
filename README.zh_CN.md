# tls

[English](README.md) | [简体中文](README.zh_CN.md)

[![Zig 0.17+](https://img.shields.io/badge/Zig-0.17%2B-f7a41d?logo=zig&logoColor=white)](https://ziglang.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-2563eb)](build.zig.zon)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**面向 Zig 0.17 的现代、零依赖、纯 Zig TLS 1.3 / 1.2 基础库**，直接构建在 `std.Io` 与 `std.crypto` 之上。

---

## 为什么做 `tls`？

Zig 标准库 `std.crypto.tls` 目前在生产基础设施场景仍有明显缺口：无法响应服务端的 `CertificateRequest`（导致无法用 TLS 连接标准 MySQL/MariaDB 及 mTLS 服务）、缺少 TLS 1.3 服务端、单连接需要 4 块 16 KiB 缓冲，也不支持无锁全双工并发读写。

`tls` 的定位是一个**小而美、深模块、可通读审计的底层 TLS 设施**，为数据库驱动、HTTP/RPC 客户端与服务端及 `zio` 生态提供开箱即用的加密传输能力，直到 `std.crypto.tls` 完整成熟后平滑退位。

核心设计目标：

- **零运行时耦合**：核心严格面向 `*std.Io.Reader` 与 `*std.Io.Writer`，无需依赖 `zio` 或任何第三方包，即可原生运行在 `std.Io.net.Stream`、`zio.net.Stream` 及纯内存测试流之上。
- **零手写密码原语**：AEAD、HKDF、HMAC、SHA-2、ECDH、ML-KEM-768、ECDSA、Ed25519 与 X.509 验签 100% 委托给 `std.crypto`。
- **高性能与低内存占用**：原地 AEAD 加解密使单连接仅需 **2 块 record 缓冲（约 33 KiB）**（仅为 `std.crypto.tls.Client` 的一半）。`Connection` 的数据面方法（`next`、`read`、`write`、`writeAll`、`close`）均不接收 `std.mem.Allocator`，在**编译期即保证 0 堆分配**。
- **无锁全双工并发**：读半区与写半区加密状态物理隔离，仅通过轻量原子状态协调 `close_notify` 与 `KeyUpdate`，天然契合 `zio` 一协程读、一协程写的并发模型。
- **贴近 `std.Io` 的友好 DX**：强制显式选择证书校验策略（杜绝静默不安全默认）、提供标准 `std.Io.Reader` / `std.Io.Writer` 适配器、保留对端具体 `Alert` 诊断码并支持 Wireshark `SSLKEYLOGFILE`。

---

## 协议与算法支持

### 已支持

| 类别 | 支持范围 |
| --- | --- |
| **TLS 1.3（RFC 8446）** | 客户端与服务端；1-RTT、`HelloRetryRequest`、`KeyUpdate`、`CertificateRequest`（空证书应答与 mTLS）、SNI、ALPN、RFC 8446 §4.1.3 降级哨兵防护 |
| **TLS 1.2（RFC 5246）** | 仅客户端；现代 ECDHE + AEAD 套件、Extended Master Secret（RFC 7627）、空 `renegotiation_info`（RFC 5746）、`CertificateRequest`（空证书应答与 ECDSA mTLS）、ALPN |
| **TLS 1.3 密码套件** | `TLS_AES_128_GCM_SHA256`、`TLS_AES_256_GCM_SHA384`、`TLS_CHACHA20_POLY1305_SHA256` |
| **TLS 1.2 密码套件** | `TLS_ECDHE_{ECDSA,RSA}_WITH_{AES_128_GCM_SHA256,AES_256_GCM_SHA384,CHACHA20_POLY1305_SHA256}` |
| **密钥交换组** | `X25519MLKEM768`（后量子混合）、`X25519`、`secp256r1`（P-256）、`secp384r1`（P-384） |
| **对端证书验签** | RSA（2048 / 3072 / 4096 位，PKCS#1 v1.5 与 RSA-PSS）、ECDSA（P-256 / P-384）、Ed25519 |
| **自身私钥签名（mTLS / 服务端）** | ECDSA（P-256 / P-384）与 Ed25519，支持 PKCS#8（`PRIVATE KEY`）与 SEC1（`EC PRIVATE KEY`）PEM 格式 |
| **证书校验策略** | `.verify_identity`（CA + 主机名）、`.verify_ca`（仅验 CA 链，适合 MySQL/RDS/IP）、`.self_signed`、`.insecure_skip_verify` |

### 明确不支持（按安全设计拒绝）

- TLS 1.0 / TLS 1.1 与 SSLv3
- CBC 套件、静态 RSA 密钥交换、RC4、3DES、DHE
- SHA-1 / MD5 握手签名及小于 2048 位的弱 RSA 密钥
- TLS 1.2 重协商（`HelloRequest`）与 TLS 压缩

---

## 安装接入

使用 [`rig`](https://github.com/getzig/rig)（支持 SemVer 版本范围、锁文件与 `rig update` 升级）：

```bash
rig add tls --git https://github.com/dacheng-zig/tls --version ^0.1.3
```

或使用 Zig 原生 `zig fetch`：

```bash
zig fetch --save git+https://github.com/dacheng-zig/tls#0.1.3
```

在 `build.zig` 中导入模块：

```zig
const tls_dep = b.dependency("tls", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("tls", tls_dep.module("tls"));
```

---

## 快速上手

### 1. TLS 客户端（同时兼容 `std.Io.net.Stream` 与 `zio.net.Stream`）

```zig
const std = @import("std");
const tls = @import("tls");

pub fn connectHttps(gpa: std.mem.Allocator, io: std.Io, host: []const u8) !void {
    // 系统根证书加载一次后不可变，可无锁跨连接/协程共享。
    var store = try tls.TrustStore.fromSystem(gpa, io);
    defer store.deinit(gpa);

    const host_name = try std.Io.net.HostName.init(host);
    var tcp = try host_name.connect(io, 443, .{ .mode = .stream });
    defer tcp.close(io);

    // 单连接仅需 2 块 record 缓冲（共约 33 KiB）。
    var in_buf: [tls.input_buffer_len]u8 = undefined;
    var out_buf: [tls.output_buffer_len]u8 = undefined;
    var r = tcp.reader(io, &in_buf); // 若使用 zio：`tcp.reader(&in_buf)`
    var w = tcp.writer(io, &out_buf); // 若使用 zio：`tcp.writer(&out_buf)`

    var conn = try tls.client(&r.interface, &w.interface, .{
        .host = host,
        .verification = .{ .verify_identity = &store },
        .alpn_protocols = &.{"http/1.1"},
        .io = io, // 不传 `std.Io` 时也可直接传 `.rng` 与 `.now`
    });
    defer conn.deinit();

    try conn.writeAll("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");

    var resp_buf: [4096]u8 = undefined;
    while (true) {
        const n = try conn.read(&resp_buf);
        if (n == 0) break;
        // 处理 resp_buf[0..n]
    }
    try conn.close();
}
```

> **`zio` 生态说明**：`zio.net.Stream.reader(&in_buf)` 与 `zio.net.Stream.writer(&out_buf)` 已原生实现 `std.Io.Reader` / `std.Io.Writer` 且不阻塞事件循环，`rt.io()` 亦提供 `std.Io`。若底层传输不持有 `std.Io`，直接在 `ClientConfig` / `ServerConfig` 传入 `.rng` 与 `.now` 即可。

### 2. 数据库 / 固定 CA（`verify_ca`）与 mTLS 客户端

```zig
var store = tls.TrustStore.empty;
defer store.deinit(gpa);
try store.addFilePath(gpa, io, .cwd(), "ca.pem");
// 也可直接从内存 PEM 切片加载：
// try store.addPem(gpa, ca_pem_bytes, std.Io.Timestamp.now(io, .real));

// 可选客户端证书（ECDSA P-256/P-384 或 Ed25519）；
// 保持 `.auth = null` 时收到服务端 CertificateRequest 会按 RFC 回复空证书（兼容 MySQL 默认行为）。
var client_cert = try tls.CertKeyPair.fromFilePath(gpa, io, .cwd(), "client.crt", "client.key");
defer client_cert.deinit(gpa);

var conn = try tls.client(&r.interface, &w.interface, .{
    .host = "127.0.0.1", // IP 字面量按 RFC 6066 自动从 SNI 中省略
    .verification = .{ .verify_ca = &store },
    .auth = &client_cert,
    .io = io,
});
defer conn.deinit();
```

### 3. TLS 1.3 服务端（静态证书、动态 SNI 与 mTLS）

```zig
var server_cert = try tls.CertKeyPair.fromFilePath(gpa, io, .cwd(), "server.crt", "server.key");
defer server_cert.deinit(gpa);

var client_ca = tls.TrustStore.empty;
defer client_ca.deinit(gpa);
try client_ca.addFilePath(gpa, io, .cwd(), "client-ca.pem");

var conn = try tls.server(&r.interface, &w.interface, .{
    .identity = .{ .static = &server_cert },
    // 或通过 SNI 回调动态选择证书：
    // .identity = .{ .select = .{ .context = &router, .selectFn = Router.selectCert } },
    .client_auth = .{ .require = &client_ca }, // `.none`、`.request` 或 `.require`
    .alpn_protocols = &.{ "h2", "http/1.1" },
    .io = io,
});
defer conn.deinit();
```

### 4. `std.Io.Reader` / `std.Io.Writer` 适配器与排障诊断

```zig
// 包装为标准 Zig 0.17 缓冲 Reader / Writer：
var r_buf: [4096]u8 = undefined;
var w_buf: [4096]u8 = undefined;
var tls_reader = conn.reader(&r_buf);
var tls_writer = conn.writer(&w_buf);

try tls_writer.interface.print("hello {s}\n", .{"tls"});
try tls_writer.interface.flush();

// 查看协商结果：
const ver = conn.info.version;
const suite = conn.info.cipher_suite;
const alpn = conn.alpnProtocol();
_ = .{ ver, suite, alpn };
```

在 `ClientConfig` 或 `ServerConfig` 中传入 `.alert_out = &alert` 可获取对端具体 TLS Alert 码；传入 `.key_log = .{ .writer = &keylog_writer }` 可导出 `SSLKEYLOGFILE` 供 Wireshark 解密抓包。

---

## 架构与性能模型

内部保持严格单向分层，共 5 个核心深模块：

```text
src/
  tls.zig               公共 API 入口
  wire.zig              无状态 record/handshake/extension 编解码（零 I/O、零分配）
  crypto.zig            基于 std.crypto 的薄封装（Transcript、KeySchedule、PRF、TrafficCipher、KeyExchange）
  cert.zig              TrustStore、X.509 链与签名验证、ECDSA/Ed25519 CertKeyPair
  connection.zig        无锁并发双半区 Connection + std.Io.Reader/Writer 适配器
  handshake/
    stream.zig          握手分片重组、跨纪元对齐守卫、Alert 发送与 KeyLog
    client.zig          TLS 1.3 + 现代 TLS 1.2 客户端状态机
    server.zig          TLS 1.3 服务端状态机
```

- **原地 AEAD**：`Connection.next()` 直接在 `input.buffer` 内原地解密并返回零拷贝切片；`Connection.write()` / `writeAll()` 直接在 `output.buffer` 内原地加密。
- **内存开销**：`input_buffer_len = 16,645 B`、`output_buffer_len = 16,413 B`（单连接合计约 33 KiB）。
- **跨纪元安全**：`HandshakeStream.expectAligned()` 禁止在旧加密纪元仍有未消费握手字节时切换密钥。
- **密钥清零**：临时密钥、共享密钥、密钥派生状态、私钥与流量密码器在销毁时均通过 `std.crypto.secureZero` 清零。

---

## 安全边界与已知限制

在部署到不受信任公网环境前，请明确以下边界：

- **未经第三方正式安全审计**：尽管底层密码算法全部复用 Zig `std.crypto`，TLS 协议状态机本身尚未经过独立第三方安全审计。
- **自身私钥签名算法**：作为 mTLS 客户端或 TLS 1.3 服务端使用自身私钥签名时，目前仅支持 **ECDSA（P-256 / P-384）** 与 **Ed25519**；对端证书验签完整支持 **RSA（2048/3072/4096）**、ECDSA 与 Ed25519。
- **X.509 校验范围**：证书解析与链校验依托 `std.crypto.Certificate`，暂不含 CRL / OCSP 吊销检查。
- **会话复用 / 0-RTT**：暂未实现会话票据缓存（收到服务端 `NewSessionTicket` 会安全解析并跳过）。

---

## 测试与验证

- **离线测试（`zig build test`）**：仅需 Zig `0.17+`（零外部依赖）。
- **互操作测试（`zig build interop_test`）**：需本机 `PATH` 中具备 `openssl` 与 `go`。

```bash
# 源码格式检查
zig build fmt

# 离线全量测试（模块单测、RFC 8448 §3 官方向量、本地回环矩阵、解析器 fuzz 冒烟）
zig build test --summary all

# 线协议解码器模糊测试
zig build test --fuzz=500K --summary all

# 真实互操作测试（依赖本机 OpenSSL 与 Go crypto/tls）
zig build interop_test --summary all

# Release 模式验证
zig build test -Doptimize=fast --summary all
zig build interop_test -Doptimize=fast --summary all
```

覆盖范围：

- **RFC 8448 §3 官方向量**（`tests/rfc8448_test.zig`）：逐字节验证 X25519 共享密钥、Transcript 哈希、Early/Handshake/Master 及各流量密钥与 IV、Finished MAC 和 TLS 1.3 加密记录帧。
- **离线回环与负面安全测试**（`tests/loopback_test.zig`）：全部 3 个 TLS 1.3 套件 × 4 个密钥交换组（含 `X25519MLKEM768`）、HRR、动态 SNI 与 `unrecognized_name`、ALPN、空 `CertificateRequest` 与 mTLS、4 种校验策略、128 KiB 并发全双工 + `KeyUpdate` + `SSLKEYLOGFILE`、RFC 8446 §4.1.3 降级哨兵拒绝以及 `std.testing.fuzz` 解析器测试。
- **独立双实现互操作**（`tests/interop_test.zig`）：与 **OpenSSL**（`s_server` / `s_client`，含 TLS 1.3/1.2 `-verify 1` 复现 MySQL `CertificateRequest`）及 **Go `crypto/tls`**（全部 6 个 TLS 1.2 ECDHE-AEAD 套件 + EMS、TLS 1.3 RSA/ECDSA/Ed25519、HRR、ALPN、KeyUpdate 与双向 mTLS）双向实测。

---

## 常见问题（FAQ）

- **为什么 `input.buffer` 必须可写且至少为 `16,645 B`（`input_buffer_len`）？** `Connection` 直接在 `input.buffer` 内原地解密整条 TLS 密文记录（RFC 8446 最大记录长度 `5 + 16,640 = 16,645 B`）并通过 `next()` 返回零拷贝切片，从而把每连接 TLS 缓冲砍半（约 33 KiB，对比 `std.crypto.tls.Client` 的约 66 KiB）。
- **如何在 `zio` 协程中并发读写同一条 `Connection`？** 读半区与写半区加密状态物理隔离，仅用原子标志协调关闭与 `KeyUpdate`：允许一个协程/线程调用 `read` / `next` 的同时，另一个协程/线程调用 `write` / `writeAll` / `close` 且无需加锁；不要从多个协程并发读或并发写。
- **不支持 RSA 私钥签名，会影响连 RSA 证书的服务器吗？** 不会。对端证书验签通过 `std.crypto.Certificate` 完整支持 RSA（2048/3072/4096 位 PKCS#1 v1.5 与 PSS）、ECDSA 和 Ed25519；仅**自身亮出证书时的私钥签名**（mTLS 客户端或 TLS 1.3 服务端）限定为 ECDSA（P-256 / P-384）与 Ed25519，避免在 `std.crypto` 缺失 RSA 签名时手写存在侧信道风险的大数私钥运算。

---

## 许可证

MIT — Copyright (c) 2026 Dacheng Gao。详见 [LICENSE](LICENSE)。
