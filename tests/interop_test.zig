//! Independent real-world interoperability test suite against:
//! 1. Local OpenSSL (`openssl s_server` / `openssl s_client`) — same TLS stack as MySQL.
//! 2. Local Go `crypto/tls` (both server and client) — independent TLS 1.3 & 1.2 implementation.
//!
//! Covers:
//! - Our Client -> Go Server: TLS 1.3 (RSA-2048, ECDSA P-256/P-384, Ed25519, X25519MLKEM768,
//!   HRR, ALPN, empty CertificateRequest, P-256 & Ed25519 mTLS, KeyUpdate, 64 KiB stream).
//! - Our Client -> Go Server: TLS 1.2 (all 6 ECDHE-AEAD suites: RSA & ECDSA x AES128/AES256/ChaCha20,
//!   Extended Master Secret, empty CertificateRequest, ECDSA P-256 mTLS, 64 KiB stream).
//! - Go Client -> Our Server: TLS 1.3 (ECDSA P-256/P-384/Ed25519 server certs, SNI, ALPN, HRR,
//!   empty CertificateRequest, mTLS with P-256, Ed25519, and RSA-2048 client certs!).
//! - Our Client -> OpenSSL s_server: TLS 1.3 (RSA-2048 + -verify empty cert) & TLS 1.2 (RSA-2048 + -verify empty cert).
//! - OpenSSL s_client -> Our Server: TLS 1.3 (ECDSA P-256 + ALPN + mTLS RSA-2048 client cert).

const std = @import("std");
const Io = std.Io;
const tls = @import("tls");
const td = @import("testdata.zig");

const testing = std.testing;

const go_helper_src =
    \\package main
    \\
    \\import (
    \\    "crypto/tls"
    \\    "crypto/x509"
    \\    "flag"
    \\    "fmt"
    \\    "io"
    \\    "net"
    \\    "os"
    \\    "strings"
    \\)
    \\
    \\func parseVersion(s string) uint16 {
    \\    switch s {
    \\    case "1.2":
    \\        return tls.VersionTLS12
    \\    case "1.3":
    \\        return tls.VersionTLS13
    \\    default:
    \\        panic("bad version: " + s)
    \\    }
    \\}
    \\
    \\func parseSuite(s string) []uint16 {
    \\    if s == "" {
    \\        return nil
    \\    }
    \\    switch s {
    \\    case "ECDHE_RSA_AES128":
    \\        return []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
    \\    case "ECDHE_RSA_AES256":
    \\        return []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}
    \\    case "ECDHE_RSA_CHACHA20":
    \\        return []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}
    \\    case "ECDHE_ECDSA_AES128":
    \\        return []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
    \\    case "ECDHE_ECDSA_AES256":
    \\        return []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}
    \\    case "ECDHE_ECDSA_CHACHA20":
    \\        return []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}
    \\    default:
    \\        panic("bad suite: " + s)
    \\    }
    \\}
    \\
    \\func parseCurves(s string) []tls.CurveID {
    \\    if s == "" {
    \\        return nil
    \\    }
    \\    var out []tls.CurveID
    \\    for _, part := range strings.Split(s, ",") {
    \\        switch part {
    \\        case "X25519":
    \\            out = append(out, tls.X25519)
    \\        case "P256":
    \\            out = append(out, tls.CurveP256)
    \\        case "P384":
    \\            out = append(out, tls.CurveP384)
    \\        case "X25519MLKEM768":
    \\            out = append(out, tls.X25519MLKEM768)
    \\        default:
    \\            panic("bad curve: " + part)
    \\        }
    \\    }
    \\    return out
    \\}
    \\
    \\func loadPool(path string) *x509.CertPool {
    \\    pemBytes, err := os.ReadFile(path)
    \\    if err != nil {
    \\        panic(err)
    \\    }
    \\    pool := x509.NewCertPool()
    \\    if !pool.AppendCertsFromPEM(pemBytes) {
    \\        panic("failed to parse CA PEM")
    \\    }
    \\    return pool
    \\}
    \\
    \\func main() {
    \\    mode := flag.String("mode", "server", "server or client")
    \\    addr := flag.String("addr", "127.0.0.1:0", "listen or dial addr")
    \\    ver := flag.String("ver", "1.3", "1.2 or 1.3")
    \\    certPath := flag.String("cert", "", "cert pem")
    \\    keyPath := flag.String("key", "", "key pem")
    \\    caPath := flag.String("ca", "", "ca pem")
    \\    clientAuth := flag.String("client-auth", "none", "none, request, require")
    \\    suite := flag.String("suite", "", "tls12 suite filter")
    \\    curves := flag.String("curves", "", "curves csv")
    \\    alpn := flag.String("alpn", "", "alpn csv")
    \\    sni := flag.String("sni", "localhost", "server name for client")
    \\    msg := flag.String("msg", "hello-from-go", "message for client mode")
    \\    flag.Parse()
    \\
    \\    v := parseVersion(*ver)
    \\    var nextProtos []string
    \\    if *alpn != "" {
    \\        nextProtos = strings.Split(*alpn, ",")
    \\    }
    \\
    \\    if *mode == "server" {
    \\        cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
    \\        if err != nil {
    \\            panic(err)
    \\        }
    \\        cfg := &tls.Config{
    \\            Certificates:     []tls.Certificate{cert},
    \\            MinVersion:       v,
    \\            MaxVersion:       v,
    \\            CipherSuites:     parseSuite(*suite),
    \\            CurvePreferences: parseCurves(*curves),
    \\            NextProtos:       nextProtos,
    \\        }
    \\        switch *clientAuth {
    \\        case "none":
    \\            cfg.ClientAuth = tls.NoClientCert
    \\        case "request":
    \\            cfg.ClientAuth = tls.VerifyClientCertIfGiven
    \\            cfg.ClientCAs = loadPool(*caPath)
    \\        case "require":
    \\            cfg.ClientAuth = tls.RequireAndVerifyClientCert
    \\            cfg.ClientCAs = loadPool(*caPath)
    \\        }
    \\        ln, err := net.Listen("tcp", *addr)
    \\        if err != nil {
    \\            panic(err)
    \\        }
    \\        defer ln.Close()
    \\        fmt.Printf("READY %s\n", ln.Addr().String())
    \\        os.Stdout.Sync()
    \\
    \\        raw, err := ln.Accept()
    \\        if err != nil {
    \\            panic(err)
    \\        }
    \\        conn := tls.Server(raw, cfg)
    \\        defer conn.Close()
    \\        if err := conn.Handshake(); err != nil {
    \\            fmt.Fprintf(os.Stderr, "server handshake err: %v\n", err)
    \\            os.Exit(2)
    \\        }
    \\        st := conn.ConnectionState()
    \\        fmt.Fprintf(os.Stderr, "OK ver=%x suite=%x alpn=%s peers=%d\n", st.Version, st.CipherSuite, st.NegotiatedProtocol, len(st.PeerCertificates))
    \\        if _, err := io.Copy(conn, conn); err != nil {
    \\            fmt.Fprintf(os.Stderr, "echo err: %v\n", err)
    \\            os.Exit(3)
    \\        }
    \\        return
    \\    }
    \\
    \\    // Client mode
    \\    cfg := &tls.Config{
    \\        ServerName:       *sni,
    \\        RootCAs:          loadPool(*caPath),
    \\        MinVersion:       v,
    \\        MaxVersion:       v,
    \\        CurvePreferences: parseCurves(*curves),
    \\        NextProtos:       nextProtos,
    \\    }
    \\    if *certPath != "" && *keyPath != "" {
    \\        cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
    \\        if err != nil {
    \\            panic(err)
    \\        }
    \\        cfg.Certificates = []tls.Certificate{cert}
    \\    }
    \\    conn, err := tls.Dial("tcp", *addr, cfg)
    \\    if err != nil {
    \\        fmt.Fprintf(os.Stderr, "client dial err: %v\n", err)
    \\        os.Exit(2)
    \\    }
    \\    if _, err := conn.Write([]byte(*msg)); err != nil {
    \\        panic(err)
    \\    }
    \\    buf := make([]byte, len(*msg))
    \\    if _, err := io.ReadFull(conn, buf); err != nil {
    \\        panic(err)
    \\    }
    \\    if string(buf) != *msg {
    \\        panic("echo mismatch")
    \\    }
    \\    st := conn.ConnectionState()
    \\    fmt.Printf("OK ver=%x suite=%x alpn=%s\n", st.Version, st.CipherSuite, st.NegotiatedProtocol)
    \\    _ = conn.Close()
    \\}
;

const Fixtures = struct {
    tmp: testing.TmpDir,
    dir_path: [:0]u8,
    go_bin: []u8,

    fn init(gpa: std.mem.Allocator, io: Io) !Fixtures {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();

        const files = [_]struct { name: []const u8, data: []const u8 }{
            .{ .name = "ca.crt", .data = td.ca_crt },
            .{ .name = "srv_p256.crt", .data = td.srv_p256_crt },
            .{ .name = "srv_p256.key", .data = td.srv_p256_key },
            .{ .name = "srv_p384.crt", .data = td.srv_p384_crt },
            .{ .name = "srv_p384.key", .data = td.srv_p384_key },
            .{ .name = "srv_ed25519.crt", .data = td.srv_ed25519_crt },
            .{ .name = "srv_ed25519.key", .data = td.srv_ed25519_key },
            .{ .name = "srv_rsa.crt", .data = td.srv_rsa_crt },
            .{ .name = "srv_rsa.key", .data = td.srv_rsa_key },
            .{ .name = "cli_p256.crt", .data = td.cli_p256_crt },
            .{ .name = "cli_p256.key", .data = td.cli_p256_key },
            .{ .name = "cli_ed25519.crt", .data = td.cli_ed25519_crt },
            .{ .name = "cli_ed25519.key", .data = td.cli_ed25519_key },
            .{ .name = "cli_rsa.crt", .data = td.cli_rsa_crt },
            .{ .name = "cli_rsa.key", .data = td.cli_rsa_key },
            .{ .name = "helper.go", .data = go_helper_src },
        };
        for (files) |f| {
            try tmp.dir.writeFile(io, .{ .sub_path = f.name, .data = f.data });
        }

        const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
        errdefer gpa.free(dir_path);

        const go_bin = try gpa.print("{s}/go_helper", .{dir_path});
        errdefer gpa.free(go_bin);
        const go_src = try gpa.print("{s}/helper.go", .{dir_path});
        defer gpa.free(go_src);

        const build_res = try std.process.run(gpa, io, .{
            .argv = &.{ "go", "build", "-o", go_bin, go_src },
        });
        defer gpa.free(build_res.stdout);
        defer gpa.free(build_res.stderr);
        if (build_res.term != .exited or build_res.term.exited != 0) {
            std.debug.print("go build failed: {s}\n", .{build_res.stderr});
            return error.GoBuildFailed;
        }

        return .{ .tmp = tmp, .dir_path = dir_path, .go_bin = go_bin };
    }

    fn deinit(self: *Fixtures, gpa: std.mem.Allocator) void {
        gpa.free(self.go_bin);
        gpa.free(self.dir_path);
        self.tmp.cleanup();
    }

    fn path(self: *const Fixtures, gpa: std.mem.Allocator, name: []const u8) ![]u8 {
        return gpa.print("{s}/{s}", .{ self.dir_path, name });
    }
};

fn readReadyPort(io: Io, stdout_file: Io.File) !u16 {
    var buf: [256]u8 = undefined;
    var r = stdout_file.reader(io, &buf);
    const line = try r.interface.takeDelimiter('\n') orelse return error.ServerExitedEarly;
    const trimmed = std.mem.trim(u8, line, " \r\n");
    const colon = std.mem.findScalarLast(u8, trimmed, ':') orelse return error.BadReadyLine;
    return try std.fmt.parseInt(u16, trimmed[colon + 1 ..], 10);
}

fn runClientAgainstGoServer(
    gpa: std.mem.Allocator,
    io: Io,
    fx: *const Fixtures,
    go_args: []const []const u8,
    client_cfg: tls.ClientConfig,
    payload: []const u8,
    do_key_update: bool,
) !tls.HandshakeInfo {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.append(gpa, fx.go_bin);
    try argv.append(gpa, "-mode=server");
    try argv.appendSlice(gpa, go_args);

    var child = try std.process.spawn(io, .{
        .argv = argv.items,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);

    const port = try readReadyPort(io, child.stdout.?);
    const addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(port) };
    var tcp = try addr.connect(io, .{ .mode = .stream });
    defer tcp.close(io);

    var in_buf: [tls.input_buffer_len]u8 = undefined;
    var out_buf: [tls.output_buffer_len]u8 = undefined;
    var r = tcp.reader(io, &in_buf);
    var w = tcp.writer(io, &out_buf);

    var conn = try tls.client(&r.interface, &w.interface, client_cfg);
    defer conn.deinit();

    if (do_key_update) {
        try conn.sendKeyUpdate(true);
    }

    const got = try gpa.alloc(u8, payload.len);
    defer gpa.free(got);

    if (payload.len <= 8192) {
        try conn.writeAll(payload);
        var off: usize = 0;
        while (off < payload.len) {
            const n = try conn.read(got[off..]);
            if (n == 0) return error.UnexpectedEof;
            off += n;
        }
    } else {
        const WCtx = struct {
            conn: *tls.Connection,
            data: []const u8,
            err: ?anyerror = null,
            fn run(ctx: *@This()) void {
                ctx.conn.writeAll(ctx.data) catch |e| {
                    ctx.err = e;
                };
            }
        };
        var wctx: WCtx = .{ .conn = &conn, .data = payload };
        const t = try std.Thread.spawn(.{}, WCtx.run, .{&wctx});
        var off: usize = 0;
        while (off < payload.len) {
            const n = try conn.read(got[off..]);
            if (n == 0) break;
            off += n;
        }
        t.join();
        if (wctx.err) |e| return e;
        try testing.expectEqual(payload.len, off);
    }
    try testing.expectEqualSlices(u8, payload, got);
    try conn.close();
    const info = conn.info;

    const term = try child.wait(io);
    try testing.expect(term == .exited and term.exited == 0);
    return info;
}

test "Interop: Our Client <-> Go crypto/tls Server (TLS 1.3 full matrix)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var fx = try Fixtures.init(gpa, io);
    defer fx.deinit(gpa);

    var store = tls.TrustStore.empty;
    defer store.deinit(gpa);
    try store.addPem(gpa, td.ca_crt, Io.Timestamp.now(io, .real));

    var cli_p256 = try tls.CertKeyPair.fromPem(gpa, td.cli_p256_crt, td.cli_p256_key);
    defer cli_p256.deinit(gpa);
    var cli_ed = try tls.CertKeyPair.fromPem(gpa, td.cli_ed25519_crt, td.cli_ed25519_key);
    defer cli_ed.deinit(gpa);

    const ca_flag = try gpa.print("-ca={s}/ca.crt", .{fx.dir_path});
    defer gpa.free(ca_flag);

    // 1. RSA-2048, ECDSA P-256, ECDSA P-384, Ed25519 server certs + X25519MLKEM768 + KeyUpdate.
    const cert_cases = [_]struct { cert: []const u8, key: []const u8, host: []const u8 }{
        .{ .cert = "srv_rsa.crt", .key = "srv_rsa.key", .host = "rsa.example.test" },
        .{ .cert = "srv_p256.crt", .key = "srv_p256.key", .host = "localhost" },
        .{ .cert = "srv_p384.crt", .key = "srv_p384.key", .host = "p384.example.test" },
        .{ .cert = "srv_ed25519.crt", .key = "srv_ed25519.key", .host = "ed25519.example.test" },
    };
    for (cert_cases) |c| {
        const cf = try gpa.print("-cert={s}/{s}", .{ fx.dir_path, c.cert });
        defer gpa.free(cf);
        const kf = try gpa.print("-key={s}/{s}", .{ fx.dir_path, c.key });
        defer gpa.free(kf);

        const info = try runClientAgainstGoServer(
            gpa,
            io,
            &fx,
            &.{ "-ver=1.3", cf, kf, "-alpn=h2,http/1.1" },
            .{
                .host = c.host,
                .verification = .{ .verify_identity = &store },
                .alpn_protocols = &.{ "h2", "http/1.1" },
                .io = io,
            },
            "hello go tls 1.3",
            true,
        );
        try testing.expectEqual(tls.Version.tls_1_3, info.version);
        try testing.expectEqualStrings("h2", info.alpnProtocol().?);
    }

    // 2. HelloRetryRequest (Go server forces P-256 while our client shares X25519MLKEM768 + X25519).
    {
        const cf = try gpa.print("-cert={s}/srv_rsa.crt", .{fx.dir_path});
        defer gpa.free(cf);
        const kf = try gpa.print("-key={s}/srv_rsa.key", .{fx.dir_path});
        defer gpa.free(kf);

        const info = try runClientAgainstGoServer(
            gpa,
            io,
            &fx,
            &.{ "-ver=1.3", cf, kf, "-curves=P256" },
            .{
                .host = "rsa.example.test",
                .verification = .{ .verify_identity = &store },
                .io = io,
            },
            "go hrr p256 ok",
            false,
        );
        try testing.expect(info.hello_retry_request);
        try testing.expectEqual(tls.NamedGroup.secp256r1, info.named_group);
    }

    // 3. CertificateRequest: empty client cert (MySQL pattern) + P-256 mTLS + Ed25519 mTLS + 64 KiB stream.
    {
        const cf = try gpa.print("-cert={s}/srv_rsa.crt", .{fx.dir_path});
        defer gpa.free(cf);
        const kf = try gpa.print("-key={s}/srv_rsa.key", .{fx.dir_path});
        defer gpa.free(kf);

        // Empty cert reply
        _ = try runClientAgainstGoServer(
            gpa,
            io,
            &fx,
            &.{ "-ver=1.3", cf, kf, ca_flag, "-client-auth=request" },
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .io = io },
            "tls13 empty client cert against Go",
            false,
        );

        // P-256 mTLS + 64 KiB stream
        const big = try gpa.alloc(u8, 64 * 1024 + 19);
        defer gpa.free(big);
        for (big, 0..) |*b, i| b.* = @truncate(i * 17 + 3);

        _ = try runClientAgainstGoServer(
            gpa,
            io,
            &fx,
            &.{ "-ver=1.3", cf, kf, ca_flag, "-client-auth=require" },
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .auth = &cli_p256, .io = io },
            big,
            false,
        );

        // Ed25519 mTLS
        _ = try runClientAgainstGoServer(
            gpa,
            io,
            &fx,
            &.{ "-ver=1.3", cf, kf, ca_flag, "-client-auth=require" },
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .auth = &cli_ed, .io = io },
            "tls13 ed25519 mtls against Go",
            false,
        );
    }
}

test "Interop: Our Client <-> Go crypto/tls Server (TLS 1.2 all 6 ECDHE-AEAD suites + EMS + mTLS)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var fx = try Fixtures.init(gpa, io);
    defer fx.deinit(gpa);

    var store = tls.TrustStore.empty;
    defer store.deinit(gpa);
    try store.addPem(gpa, td.ca_crt, Io.Timestamp.now(io, .real));

    var cli_p256 = try tls.CertKeyPair.fromPem(gpa, td.cli_p256_crt, td.cli_p256_key);
    defer cli_p256.deinit(gpa);

    const ca_flag = try gpa.print("-ca={s}/ca.crt", .{fx.dir_path});
    defer gpa.free(ca_flag);

    const suites = [_]struct { flag: []const u8, cert: []const u8, key: []const u8, expected: tls.CipherSuite }{
        .{ .flag = "-suite=ECDHE_RSA_AES128", .cert = "srv_rsa.crt", .key = "srv_rsa.key", .expected = .TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 },
        .{ .flag = "-suite=ECDHE_RSA_AES256", .cert = "srv_rsa.crt", .key = "srv_rsa.key", .expected = .TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 },
        .{ .flag = "-suite=ECDHE_RSA_CHACHA20", .cert = "srv_rsa.crt", .key = "srv_rsa.key", .expected = .TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 },
        .{ .flag = "-suite=ECDHE_ECDSA_AES128", .cert = "srv_p256.crt", .key = "srv_p256.key", .expected = .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 },
        .{ .flag = "-suite=ECDHE_ECDSA_AES256", .cert = "srv_p256.crt", .key = "srv_p256.key", .expected = .TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 },
        .{ .flag = "-suite=ECDHE_ECDSA_CHACHA20", .cert = "srv_p256.crt", .key = "srv_p256.key", .expected = .TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 },
        .{ .flag = "-suite=ECDHE_ECDSA_AES128", .cert = "srv_ed25519.crt", .key = "srv_ed25519.key", .expected = .TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 },
    };

    for (suites) |s| {
        const cf = try gpa.print("-cert={s}/{s}", .{ fx.dir_path, s.cert });
        defer gpa.free(cf);
        const kf = try gpa.print("-key={s}/{s}", .{ fx.dir_path, s.key });
        defer gpa.free(kf);

        const info = try runClientAgainstGoServer(
            gpa,
            io,
            &fx,
            &.{ "-ver=1.2", cf, kf, s.flag },
            .{
                .host = "localhost",
                .verification = .{ .verify_identity = &store },
                .cipher_suites = tls.CipherSuite.tls12_only,
                .io = io,
            },
            "hello go tls 1.2 aead + ems",
            false,
        );
        try testing.expectEqual(tls.Version.tls_1_2, info.version);
        try testing.expectEqual(s.expected, info.cipher_suite);
        try testing.expect(info.extended_master_secret);
    }

    // TLS 1.2 CertificateRequest: empty cert (MySQL 5.7/TLS1.2 pattern) AND ECDSA P-256 mTLS!
    const cf = try gpa.print("-cert={s}/srv_rsa.crt", .{fx.dir_path});
    defer gpa.free(cf);
    const kf = try gpa.print("-key={s}/srv_rsa.key", .{fx.dir_path});
    defer gpa.free(kf);

    _ = try runClientAgainstGoServer(
        gpa,
        io,
        &fx,
        &.{ "-ver=1.2", cf, kf, ca_flag, "-client-auth=request" },
        .{
            .host = "localhost",
            .verification = .{ .verify_identity = &store },
            .cipher_suites = tls.CipherSuite.tls12_only,
            .io = io,
        },
        "tls12 empty cert reply",
        false,
    );

    const big = try gpa.alloc(u8, 64 * 1024 + 7);
    defer gpa.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i * 13 + 5);

    _ = try runClientAgainstGoServer(
        gpa,
        io,
        &fx,
        &.{ "-ver=1.2", cf, kf, ca_flag, "-client-auth=require" },
        .{
            .host = "localhost",
            .verification = .{ .verify_identity = &store },
            .cipher_suites = tls.CipherSuite.tls12_only,
            .auth = &cli_p256,
            .io = io,
        },
        big,
        false,
    );
}

test "Interop: Go crypto/tls Client <-> Our TLS 1.3 Server (P-256/P-384/Ed25519 + HRR + mTLS incl. RSA client)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var fx = try Fixtures.init(gpa, io);
    defer fx.deinit(gpa);

    var store = tls.TrustStore.empty;
    defer store.deinit(gpa);
    try store.addPem(gpa, td.ca_crt, Io.Timestamp.now(io, .real));

    var srv_p256 = try tls.CertKeyPair.fromPem(gpa, td.srv_p256_crt, td.srv_p256_key);
    defer srv_p256.deinit(gpa);
    var srv_p384 = try tls.CertKeyPair.fromPem(gpa, td.srv_p384_crt, td.srv_p384_key);
    defer srv_p384.deinit(gpa);
    var srv_ed = try tls.CertKeyPair.fromPem(gpa, td.srv_ed25519_crt, td.srv_ed25519_key);
    defer srv_ed.deinit(gpa);

    const cases = [_]struct {
        srv_pair: *const tls.CertKeyPair,
        sni: []const u8,
        srv_groups: []const tls.NamedGroup,
        cli_curves: ?[]const u8 = null,
        client_auth: tls.ClientAuth,
        cli_cert: ?[]const u8,
        cli_key: ?[]const u8,
        expect_auth: bool,
        expect_hrr: bool,
    }{
        .{ .srv_pair = &srv_p256, .sni = "localhost", .srv_groups = tls.NamedGroup.default_server, .client_auth = .none, .cli_cert = null, .cli_key = null, .expect_auth = false, .expect_hrr = false },
        // Go orders X25519 ahead of P-256 across all Go versions -> CH1 shares X25519, server forces HRR to P-256.
        .{ .srv_pair = &srv_p384, .sni = "p384.example.test", .srv_groups = &.{.secp256r1}, .cli_curves = "X25519,P256", .client_auth = .none, .cli_cert = null, .cli_key = null, .expect_auth = false, .expect_hrr = true },
        .{ .srv_pair = &srv_ed, .sni = "ed25519.example.test", .srv_groups = tls.NamedGroup.default_server, .client_auth = .{ .request = &store }, .cli_cert = null, .cli_key = null, .expect_auth = false, .expect_hrr = false },
        .{ .srv_pair = &srv_p256, .sni = "localhost", .srv_groups = tls.NamedGroup.default_server, .client_auth = .{ .require = &store }, .cli_cert = "cli_p256.crt", .cli_key = "cli_p256.key", .expect_auth = true, .expect_hrr = false },
        .{ .srv_pair = &srv_p256, .sni = "localhost", .srv_groups = tls.NamedGroup.default_server, .client_auth = .{ .require = &store }, .cli_cert = "cli_ed25519.crt", .cli_key = "cli_ed25519.key", .expect_auth = true, .expect_hrr = false },
        .{ .srv_pair = &srv_p256, .sni = "localhost", .srv_groups = tls.NamedGroup.default_server, .client_auth = .{ .require = &store }, .cli_cert = "cli_rsa.crt", .cli_key = "cli_rsa.key", .expect_auth = true, .expect_hrr = false },
    };

    for (cases) |c| {
        const bind_addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(0) };
        var listener = try bind_addr.listen(io, .{});
        defer listener.deinit(io);
        const port = listener.socket.address.ip4.port;

        const SrvCtx = struct {
            listener: *Io.net.Server,
            io: Io,
            cfg: tls.ServerConfig,
            info: tls.HandshakeInfo = undefined,
            err: ?anyerror = null,

            fn run(ctx: *@This()) void {
                ctx.runInner() catch |e| {
                    ctx.err = e;
                };
            }

            fn runInner(ctx: *@This()) !void {
                var tcp = try ctx.listener.accept(ctx.io);
                defer tcp.close(ctx.io);
                var in_buf: [tls.input_buffer_len]u8 = undefined;
                var out_buf: [tls.output_buffer_len]u8 = undefined;
                var r = tcp.reader(ctx.io, &in_buf);
                var w = tcp.writer(ctx.io, &out_buf);
                var conn = try tls.server(&r.interface, &w.interface, ctx.cfg);
                defer conn.deinit();
                ctx.info = conn.info;

                var buf: [256]u8 = undefined;
                const n = try conn.read(&buf);
                try conn.writeAll(buf[0..n]);
                try conn.close();
            }
        };

        var srv_ctx: SrvCtx = .{
            .listener = &listener,
            .io = io,
            .cfg = .{
                .identity = .{ .static = c.srv_pair },
                .client_auth = c.client_auth,
                .named_groups = c.srv_groups,
                .alpn_protocols = &.{ "h2", "http/1.1" },
                .io = io,
            },
        };
        const thread = try std.Thread.spawn(.{}, SrvCtx.run, .{&srv_ctx});

        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(gpa);
        const addr_arg = try gpa.print("-addr=127.0.0.1:{d}", .{port});
        defer gpa.free(addr_arg);
        const ca_arg = try gpa.print("-ca={s}/ca.crt", .{fx.dir_path});
        defer gpa.free(ca_arg);
        const sni_arg = try gpa.print("-sni={s}", .{c.sni});
        defer gpa.free(sni_arg);

        try argv.appendSlice(gpa, &.{ fx.go_bin, "-mode=client", addr_arg, "-ver=1.3", ca_arg, sni_arg, "-alpn=h2" });

        var curves_arg: ?[]u8 = null;
        defer if (curves_arg) |a| gpa.free(a);
        if (c.cli_curves) |cc| {
            curves_arg = try gpa.print("-curves={s}", .{cc});
            try argv.append(gpa, curves_arg.?);
        }

        var cli_cert_arg: ?[]u8 = null;
        defer if (cli_cert_arg) |a| gpa.free(a);
        var cli_key_arg: ?[]u8 = null;
        defer if (cli_key_arg) |a| gpa.free(a);
        if (c.cli_cert) |cc| {
            cli_cert_arg = try gpa.print("-cert={s}/{s}", .{ fx.dir_path, cc });
            cli_key_arg = try gpa.print("-key={s}/{s}", .{ fx.dir_path, c.cli_key.? });
            try argv.appendSlice(gpa, &.{ cli_cert_arg.?, cli_key_arg.? });
        }

        const res = try std.process.run(gpa, io, .{ .argv = argv.items });
        defer gpa.free(res.stdout);
        defer gpa.free(res.stderr);

        thread.join();
        if (srv_ctx.err) |e| {
            std.debug.print("Go client stderr: {s}\n", .{res.stderr});
            return e;
        }
        if (res.term != .exited or res.term.exited != 0) {
            std.debug.print("Go client failed: {s}\n", .{res.stderr});
            return error.GoClientFailed;
        }
        try testing.expectEqual(c.expect_auth, srv_ctx.info.peer_authenticated);
        try testing.expectEqual(c.expect_hrr, srv_ctx.info.hello_retry_request);
    }
}

test "Interop: OpenSSL s_client <-> Our TLS 1.3 Server (ECDSA P-256 + ALPN + RSA-2048 mTLS)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var fx = try Fixtures.init(gpa, io);
    defer fx.deinit(gpa);

    var store = tls.TrustStore.empty;
    defer store.deinit(gpa);
    try store.addPem(gpa, td.ca_crt, Io.Timestamp.now(io, .real));

    var srv_p256 = try tls.CertKeyPair.fromPem(gpa, td.srv_p256_crt, td.srv_p256_key);
    defer srv_p256.deinit(gpa);

    const bind_addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(0) };
    var listener = try bind_addr.listen(io, .{});
    defer listener.deinit(io);
    const port = listener.socket.address.ip4.port;

    const SrvCtx = struct {
        listener: *Io.net.Server,
        io: Io,
        cfg: tls.ServerConfig,
        info: tls.HandshakeInfo = undefined,
        err: ?anyerror = null,

        fn run(ctx: *@This()) void {
            ctx.runInner() catch |e| {
                ctx.err = e;
            };
        }

        fn runInner(ctx: *@This()) !void {
            var tcp = try ctx.listener.accept(ctx.io);
            defer tcp.close(ctx.io);
            var in_buf: [tls.input_buffer_len]u8 = undefined;
            var out_buf: [tls.output_buffer_len]u8 = undefined;
            var r = tcp.reader(ctx.io, &in_buf);
            var w = tcp.writer(ctx.io, &out_buf);
            var conn = try tls.server(&r.interface, &w.interface, ctx.cfg);
            defer conn.deinit();
            ctx.info = conn.info;

            try conn.writeAll("HELLO_OPENSSL\n");
            try conn.close();
        }
    };

    var srv_ctx: SrvCtx = .{
        .listener = &listener,
        .io = io,
        .cfg = .{
            .identity = .{ .static = &srv_p256 },
            .client_auth = .{ .require = &store },
            .alpn_protocols = &.{"h2"},
            .io = io,
        },
    };
    const thread = try std.Thread.spawn(.{}, SrvCtx.run, .{&srv_ctx});

    const connect_arg = try gpa.print("127.0.0.1:{d}", .{port});
    defer gpa.free(connect_arg);
    const ca_path = try fx.path(gpa, "ca.crt");
    defer gpa.free(ca_path);
    const cli_cert = try fx.path(gpa, "cli_rsa.crt");
    defer gpa.free(cli_cert);
    const cli_key = try fx.path(gpa, "cli_rsa.key");
    defer gpa.free(cli_key);

    const res = try std.process.run(gpa, io, .{
        .argv = &.{
            "openssl",
            "s_client",
            "-connect",
            connect_arg,
            "-servername",
            "localhost",
            "-CAfile",
            ca_path,
            "-verify_return_error",
            "-cert",
            cli_cert,
            "-key",
            cli_key,
            "-alpn",
            "h2",
            "-tls1_3",
            "-quiet",
        },
    });
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);

    thread.join();
    if (srv_ctx.err) |e| {
        std.debug.print("openssl s_client stderr: {s}\n", .{res.stderr});
        return e;
    }
    try testing.expect(res.term == .exited and res.term.exited == 0);
    try testing.expect(std.mem.find(u8, res.stdout, "HELLO_OPENSSL") != null);
    try testing.expect(srv_ctx.info.peer_authenticated);
}

test "Interop: Our Client <-> OpenSSL s_server (TLS 1.3 & TLS 1.2 + -verify MySQL pattern)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var fx = try Fixtures.init(gpa, io);
    defer fx.deinit(gpa);

    var store = tls.TrustStore.empty;
    defer store.deinit(gpa);
    try store.addPem(gpa, td.ca_crt, Io.Timestamp.now(io, .real));

    const cert_path = try fx.path(gpa, "srv_rsa.crt");
    defer gpa.free(cert_path);
    const key_path = try fx.path(gpa, "srv_rsa.key");
    defer gpa.free(key_path);
    const ca_path = try fx.path(gpa, "ca.crt");
    defer gpa.free(ca_path);

    const modes = [_]struct { ver_flag: []const u8, suites: []const tls.CipherSuite, expected: tls.Version }{
        .{ .ver_flag = "-tls1_3", .suites = tls.CipherSuite.default_all, .expected = .tls_1_3 },
        .{ .ver_flag = "-tls1_2", .suites = tls.CipherSuite.tls12_only, .expected = .tls_1_2 },
    };

    for (modes, 0..) |m, idx| {
        // Reserve a free ephemeral port cleanly.
        const port: u16 = blk: {
            const bind_addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(0) };
            var l = try bind_addr.listen(io, .{});
            const p = l.socket.address.ip4.port;
            l.deinit(io);
            break :blk p;
        };
        const accept_arg = try gpa.print("127.0.0.1:{d}", .{port});
        defer gpa.free(accept_arg);
        _ = idx;

        var child = try std.process.spawn(io, .{
            .argv = &.{
                "openssl",
                "s_server",
                "-accept",
                accept_arg,
                "-cert",
                cert_path,
                "-key",
                key_path,
                "-CAfile",
                ca_path,
                "-verify",
                "1", // Request optional client cert — exact MySQL SSL_VERIFY_PEER behavior!
                "-naccept",
                "1",
                "-rev", // Reverse each line echoed back!
                m.ver_flag,
            },
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        });
        defer child.kill(io);

        // Retry connect briefly while openssl s_server binds.
        const addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(port) };
        var tcp: Io.net.Stream = undefined;
        var connected = false;
        for (0..40) |_| {
            if (addr.connect(io, .{ .mode = .stream })) |s| {
                tcp = s;
                connected = true;
                break;
            } else |_| {
                try io.sleep(.fromMilliseconds(25), .awake);
            }
        }
        try testing.expect(connected);
        defer tcp.close(io);

        var in_buf: [tls.input_buffer_len]u8 = undefined;
        var out_buf: [tls.output_buffer_len]u8 = undefined;
        var r = tcp.reader(io, &in_buf);
        var w = tcp.writer(io, &out_buf);

        var conn = try tls.client(&r.interface, &w.interface, .{
            .host = "rsa.example.test",
            .verification = .{ .verify_identity = &store },
            .cipher_suites = m.suites,
            .io = io,
        });
        defer conn.deinit();

        try testing.expectEqual(m.expected, conn.info.version);
        try conn.writeAll("hello\n");
        var reply: [32]u8 = undefined;
        const n = try conn.read(&reply);
        try testing.expectEqualStrings("olleh\n", reply[0..n]);
        try conn.close();
    }
}
