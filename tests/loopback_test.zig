//! Comprehensive offline client<->server loopback and adversarial protocol test suite.

const std = @import("std");
const Io = std.Io;
const tls = @import("tls");
const td = @import("testdata.zig");

const testing = std.testing;

fn makeTrustStore(gpa: std.mem.Allocator, io: Io) !tls.TrustStore {
    var store = tls.TrustStore.empty;
    errdefer store.deinit(gpa);
    try store.addPem(gpa, td.ca_crt, Io.Timestamp.now(io, .real));
    return store;
}

const LoopbackResult = struct {
    client_info: tls.HandshakeInfo,
    server_info: tls.HandshakeInfo,
};

fn runLoopback(
    io: Io,
    client_cfg: tls.ClientConfig,
    server_cfg: tls.ServerConfig,
    payload: []const u8,
    do_key_update: bool,
) !struct { client_err: ?anyerror, server_err: ?anyerror, res: LoopbackResult } {
    const bind_addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(0) };
    var listener = try bind_addr.listen(io, .{});
    defer listener.deinit(io);
    const addr = listener.socket.address;

    const ServerCtx = struct {
        listener: *Io.net.Server,
        io: Io,
        cfg: tls.ServerConfig,
        payload_len: usize,
        res_info: tls.HandshakeInfo = undefined,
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

            ctx.res_info = conn.info;

            var remaining = ctx.payload_len;
            var tmp: [8192]u8 = undefined;
            while (remaining > 0) {
                const n = try conn.read(tmp[0..@min(tmp.len, remaining)]);
                if (n == 0) return error.UnexpectedEof;
                try conn.writeAll(tmp[0..n]);
                remaining -= n;
            }
            try conn.close();
        }
    };

    var srv_ctx: ServerCtx = .{
        .listener = &listener,
        .io = io,
        .cfg = server_cfg,
        .payload_len = payload.len,
    };
    const thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&srv_ctx});

    var res: LoopbackResult = .{
        .client_info = undefined,
        .server_info = undefined,
    };
    var client_err: ?anyerror = null;

    client_blk: {
        var tcp = addr.connect(io, .{ .mode = .stream }) catch |e| {
            client_err = e;
            break :client_blk;
        };
        defer tcp.close(io);

        var in_buf: [tls.input_buffer_len]u8 = undefined;
        var out_buf: [tls.output_buffer_len]u8 = undefined;
        var r = tcp.reader(io, &in_buf);
        var w = tcp.writer(io, &out_buf);

        var conn = tls.client(&r.interface, &w.interface, client_cfg) catch |e| {
            client_err = e;
            break :client_blk;
        };
        defer conn.deinit();

        res.client_info = conn.info;

        if (do_key_update) {
            conn.sendKeyUpdate(true) catch |e| {
                client_err = e;
                break :client_blk;
            };
        }

        const received = testing.allocator.alloc(u8, payload.len) catch |e| {
            client_err = e;
            break :client_blk;
        };
        defer testing.allocator.free(received);

        if (payload.len <= 8192) {
            conn.writeAll(payload) catch |e| {
                client_err = e;
                break :client_blk;
            };
            var off: usize = 0;
            while (off < payload.len) {
                const n = conn.read(received[off..]) catch |e| {
                    client_err = e;
                    break :client_blk;
                };
                if (n == 0) {
                    client_err = error.UnexpectedEof;
                    break :client_blk;
                }
                off += n;
            }
        } else {
            const WriterCtx = struct {
                conn: *tls.Connection,
                data: []const u8,
                err: ?anyerror = null,

                fn run(ctx: *@This()) void {
                    ctx.conn.writeAll(ctx.data) catch |e| {
                        ctx.err = e;
                    };
                }
            };
            var w_ctx: WriterCtx = .{ .conn = &conn, .data = payload };
            const w_thread = std.Thread.spawn(.{}, WriterCtx.run, .{&w_ctx}) catch |e| {
                client_err = e;
                break :client_blk;
            };
            var off: usize = 0;
            while (off < payload.len) {
                const n = conn.read(received[off..]) catch |e| {
                    client_err = e;
                    break;
                };
                if (n == 0) break;
                off += n;
            }
            w_thread.join();
            if (w_ctx.err) |e| {
                client_err = e;
                break :client_blk;
            }
            if (off != payload.len) {
                client_err = error.UnexpectedEof;
                break :client_blk;
            }
        }

        if (!std.mem.eql(u8, payload, received)) {
            client_err = error.PayloadMismatch;
            break :client_blk;
        }
        var eof_buf: [1]u8 = undefined;
        const eof_n = conn.read(&eof_buf) catch |e| {
            client_err = e;
            break :client_blk;
        };
        if (eof_n != 0) {
            client_err = error.ExpectedEof;
            break :client_blk;
        }
        conn.close() catch |e| {
            client_err = e;
            break :client_blk;
        };
    }

    thread.join();
    res.server_info = srv_ctx.res_info;

    return .{ .client_err = client_err, .server_err = srv_ctx.err, .res = res };
}

test "CertKeyPair rejects mismatched certificate and private key" {
    try testing.expectError(
        error.PrivateKeyMismatch,
        tls.CertKeyPair.fromPem(testing.allocator, td.srv_p256_crt, td.cli_p256_key),
    );
}

test "TLS 1.3 all cipher suites and all 4 key exchange groups (incl. X25519MLKEM768)" {
    const gpa = testing.allocator;
    const io = testing.io;

    var store = try makeTrustStore(gpa, io);
    defer store.deinit(gpa);
    var srv_pair = try tls.CertKeyPair.fromPem(gpa, td.srv_p256_crt, td.srv_p256_key);
    defer srv_pair.deinit(gpa);

    for (tls.CipherSuite.tls13_only) |suite| {
        for (tls.NamedGroup.default_client) |group| {
            const r = try runLoopback(
                io,
                .{
                    .host = "localhost",
                    .verification = .{ .verify_identity = &store },
                    .cipher_suites = &.{suite},
                    .named_groups = &.{group},
                    .io = io,
                    .strict_close_notify = true,
                },
                .{
                    .identity = .{ .static = &srv_pair },
                    .cipher_suites = &.{suite},
                    .named_groups = &.{group},
                    .io = io,
                    .strict_close_notify = true,
                },
                "hello tls 1.3 matrix",
                false,
            );
            try testing.expectEqual(@as(?anyerror, null), r.client_err);
            try testing.expectEqual(@as(?anyerror, null), r.server_err);
            try testing.expectEqual(tls.Version.tls_1_3, r.res.client_info.version);
            try testing.expectEqual(suite, r.res.client_info.cipher_suite);
            try testing.expectEqual(group, r.res.client_info.named_group);
            try testing.expect(!r.res.client_info.hello_retry_request);
        }
    }
}

test "TLS 1.3 HelloRetryRequest, ALPN, SNI selector, P-384 and Ed25519 server certs" {
    const gpa = testing.allocator;
    const io = testing.io;

    var store = try makeTrustStore(gpa, io);
    defer store.deinit(gpa);
    var p384_pair = try tls.CertKeyPair.fromPem(gpa, td.srv_p384_crt, td.srv_p384_key);
    defer p384_pair.deinit(gpa);
    var ed_pair = try tls.CertKeyPair.fromPem(gpa, td.srv_ed25519_crt, td.srv_ed25519_key);
    defer ed_pair.deinit(gpa);

    const Selector = struct {
        p384: *const tls.CertKeyPair,
        ed: *const tls.CertKeyPair,

        fn select(raw: *anyopaque, server_name: ?[]const u8) ?*const tls.CertKeyPair {
            const self: *@This() = @ptrCast(@alignCast(raw));
            const name = server_name orelse return null;
            if (std.mem.eql(u8, name, "p384.example.test")) return self.p384;
            if (std.mem.eql(u8, name, "ed25519.example.test")) return self.ed;
            return null;
        }
    };
    var sel: Selector = .{ .p384 = &p384_pair, .ed = &ed_pair };

    // 1. P-384 cert selected via SNI + HRR (client shares X25519 first, server forces secp256r1) + ALPN.
    {
        const r = try runLoopback(
            io,
            .{
                .host = "p384.example.test",
                .verification = .{ .verify_identity = &store },
                .named_groups = &.{ .x25519, .secp256r1 },
                .alpn_protocols = &.{ "h2", "http/1.1" },
                .io = io,
            },
            .{
                .identity = .{ .select = .{ .context = &sel, .selectFn = Selector.select } },
                .named_groups = &.{.secp256r1},
                .alpn_protocols = &.{"http/1.1"},
                .io = io,
            },
            "hrr + sni + alpn + p384",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r.client_err);
        try testing.expectEqual(@as(?anyerror, null), r.server_err);
        try testing.expect(r.res.client_info.hello_retry_request);
        try testing.expect(r.res.server_info.hello_retry_request);
        try testing.expectEqual(tls.NamedGroup.secp256r1, r.res.client_info.named_group);
        try testing.expectEqualStrings("http/1.1", r.res.client_info.alpnProtocol().?);
        try testing.expectEqualStrings("http/1.1", r.res.server_info.alpnProtocol().?);
    }

    // 2. Ed25519 cert selected via SNI.
    {
        const r = try runLoopback(
            io,
            .{
                .host = "ed25519.example.test",
                .verification = .{ .verify_identity = &store },
                .io = io,
            },
            .{
                .identity = .{ .select = .{ .context = &sel, .selectFn = Selector.select } },
                .io = io,
            },
            "ed25519 server cert",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r.client_err);
        try testing.expectEqual(@as(?anyerror, null), r.server_err);
    }

    // 3. Unknown SNI rejected with unrecognized_name alert.
    {
        var alert: tls.Alert = undefined;
        const r = try runLoopback(
            io,
            .{
                .host = "unknown.example.test",
                .verification = .{ .verify_identity = &store },
                .alert_out = &alert,
                .io = io,
            },
            .{
                .identity = .{ .select = .{ .context = &sel, .selectFn = Selector.select } },
                .io = io,
            },
            "should fail",
            false,
        );
        try testing.expectEqual(error.TlsAlertUnrecognizedName, r.client_err.?);
        try testing.expectEqual(error.TlsUnrecognizedName, r.server_err.?);
        try testing.expectEqual(tls.Alert.Description.unrecognized_name, alert.description);
    }

    // 4. ALPN mismatch rejected when server sets require_alpn_match = true.
    {
        var cli_alert: tls.Alert = undefined;
        var srv_alert: tls.Alert = undefined;
        const r = try runLoopback(
            io,
            .{
                .host = "p384.example.test",
                .verification = .{ .verify_identity = &store },
                .alpn_protocols = &.{"h2"},
                .alert_out = &cli_alert,
                .io = io,
            },
            .{
                .identity = .{ .static = &p384_pair },
                .alpn_protocols = &.{"http/1.1"},
                .require_alpn_match = true,
                .alert_out = &srv_alert,
                .io = io,
            },
            "should fail",
            false,
        );
        try testing.expectEqual(error.TlsAlertNoApplicationProtocol, r.client_err.?);
        try testing.expectEqual(error.TlsNoApplicationProtocol, r.server_err.?);
        try testing.expectEqual(tls.Alert.Description.no_application_protocol, cli_alert.description);
        try testing.expectEqual(tls.Alert.Description.no_application_protocol, srv_alert.description);
    }
}

test "TLS 1.3 CertificateRequest: empty reply (MySQL pattern), mTLS P-256/Ed25519, and rejection" {
    const gpa = testing.allocator;
    const io = testing.io;

    var store = try makeTrustStore(gpa, io);
    defer store.deinit(gpa);
    var srv_pair = try tls.CertKeyPair.fromPem(gpa, td.srv_p256_crt, td.srv_p256_key);
    defer srv_pair.deinit(gpa);
    var cli_p256 = try tls.CertKeyPair.fromPem(gpa, td.cli_p256_crt, td.cli_p256_key);
    defer cli_p256.deinit(gpa);
    var cli_ed = try tls.CertKeyPair.fromPem(gpa, td.cli_ed25519_crt, td.cli_ed25519_key);
    defer cli_ed.deinit(gpa);
    var cli_untrusted = try tls.CertKeyPair.fromPem(gpa, td.self_signed_crt, td.self_signed_key);
    defer cli_untrusted.deinit(gpa);

    // 1. Optional CertificateRequest with NO client cert (MySQL default behavior).
    {
        const r = try runLoopback(
            io,
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .io = io },
            .{ .identity = .{ .static = &srv_pair }, .client_auth = .{ .request = &store }, .io = io },
            "empty client cert ok",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r.client_err);
        try testing.expectEqual(@as(?anyerror, null), r.server_err);
        try testing.expect(!r.res.server_info.peer_authenticated);
    }

    // 2. Required mTLS with ECDSA P-256 client cert.
    {
        const r = try runLoopback(
            io,
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .auth = &cli_p256, .io = io },
            .{ .identity = .{ .static = &srv_pair }, .client_auth = .{ .require = &store }, .io = io },
            "mtls p256 ok",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r.client_err);
        try testing.expectEqual(@as(?anyerror, null), r.server_err);
        try testing.expect(r.res.server_info.peer_authenticated);
    }

    // 3. Required mTLS with Ed25519 client cert.
    {
        const r = try runLoopback(
            io,
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .auth = &cli_ed, .io = io },
            .{ .identity = .{ .static = &srv_pair }, .client_auth = .{ .require = &store }, .io = io },
            "mtls ed25519 ok",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r.client_err);
        try testing.expectEqual(@as(?anyerror, null), r.server_err);
        try testing.expect(r.res.server_info.peer_authenticated);
    }

    // 4. Required mTLS with missing client cert fails.
    {
        const r = try runLoopback(
            io,
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .io = io },
            .{ .identity = .{ .static = &srv_pair }, .client_auth = .{ .require = &store }, .io = io },
            "must fail",
            false,
        );
        try testing.expectEqual(error.TlsCertificateRequired, r.server_err.?);
    }

    // 5. Required mTLS with untrusted client cert fails.
    {
        const r = try runLoopback(
            io,
            .{ .host = "localhost", .verification = .{ .verify_identity = &store }, .auth = &cli_untrusted, .io = io },
            .{ .identity = .{ .static = &srv_pair }, .client_auth = .{ .require = &store }, .io = io },
            "must fail",
            false,
        );
        try testing.expectEqual(error.CertificateIssuerNotFound, r.server_err.?);
    }
}

test "Verification policies: verify_identity, verify_ca, self_signed, insecure_skip_verify" {
    const gpa = testing.allocator;
    const io = testing.io;

    var store = try makeTrustStore(gpa, io);
    defer store.deinit(gpa);
    var srv_pair = try tls.CertKeyPair.fromPem(gpa, td.srv_p256_crt, td.srv_p256_key);
    defer srv_pair.deinit(gpa);
    var self_pair = try tls.CertKeyPair.fromPem(gpa, td.self_signed_crt, td.self_signed_key);
    defer self_pair.deinit(gpa);

    // Wrong hostname fails under verify_identity and reports local bad_certificate alert...
    {
        var cli_alert: tls.Alert = undefined;
        const r = try runLoopback(
            io,
            .{
                .host = "wrong.example.test",
                .verification = .{ .verify_identity = &store },
                .alert_out = &cli_alert,
                .io = io,
            },
            .{ .identity = .{ .static = &srv_pair }, .io = io },
            "x",
            false,
        );
        try testing.expectEqual(error.CertificateHostMismatch, r.client_err.?);
        try testing.expectEqual(tls.Alert.Description.bad_certificate, cli_alert.description);
    }
    // ...but succeeds under verify_ca (MySQL VERIFY_CA)!
    {
        const r = try runLoopback(
            io,
            .{ .host = "wrong.example.test", .verification = .{ .verify_ca = &store }, .io = io },
            .{ .identity = .{ .static = &srv_pair }, .io = io },
            "verify_ca ok",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r.client_err);
        try testing.expectEqual(@as(?anyerror, null), r.server_err);
    }
    // Untrusted self-signed cert fails verify_identity, succeeds self_signed and insecure_skip_verify.
    {
        const r1 = try runLoopback(
            io,
            .{ .host = "self.example.test", .verification = .{ .verify_identity = &store }, .io = io },
            .{ .identity = .{ .static = &self_pair }, .io = io },
            "x",
            false,
        );
        try testing.expectEqual(error.CertificateIssuerNotFound, r1.client_err.?);

        const r2 = try runLoopback(
            io,
            .{ .host = "self.example.test", .verification = .self_signed, .io = io },
            .{ .identity = .{ .static = &self_pair }, .io = io },
            "self signed ok",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r2.client_err);

        const r3 = try runLoopback(
            io,
            .{ .host = "anything.invalid", .verification = .insecure_skip_verify, .io = io },
            .{ .identity = .{ .static = &self_pair }, .io = io },
            "insecure ok",
            false,
        );
        try testing.expectEqual(@as(?anyerror, null), r3.client_err);
    }
}

test "Large 128 KiB concurrent full-duplex streaming + KeyUpdate + SSLKEYLOGFILE" {
    const gpa = testing.allocator;
    const io = testing.io;

    var store = try makeTrustStore(gpa, io);
    defer store.deinit(gpa);
    var srv_pair = try tls.CertKeyPair.fromPem(gpa, td.srv_p256_crt, td.srv_p256_key);
    defer srv_pair.deinit(gpa);

    const payload = try gpa.alloc(u8, 128 * 1024 + 37);
    defer gpa.free(payload);
    for (payload, 0..) |*b, i| b.* = @truncate((i * 31 + 7) & 0xff);

    var keylog_buf: [2048]u8 = undefined;
    var keylog_w = Io.Writer.fixed(&keylog_buf);

    const r = try runLoopback(
        io,
        .{
            .host = "127.0.0.1", // also verifies IP literal SAN match & SNI omission!
            .verification = .{ .verify_identity = &store },
            .key_log = .{ .writer = &keylog_w },
            .io = io,
        },
        .{
            .identity = .{ .static = &srv_pair },
            .io = io,
        },
        payload,
        true,
    );
    try testing.expectEqual(@as(?anyerror, null), r.client_err);
    try testing.expectEqual(@as(?anyerror, null), r.server_err);

    const kl = keylog_w.buffered();
    try testing.expect(std.mem.find(u8, kl, "CLIENT_HANDSHAKE_TRAFFIC_SECRET ") != null);
    try testing.expect(std.mem.find(u8, kl, "SERVER_HANDSHAKE_TRAFFIC_SECRET ") != null);
    try testing.expect(std.mem.find(u8, kl, "CLIENT_TRAFFIC_SECRET_0 ") != null);
    try testing.expect(std.mem.find(u8, kl, "SERVER_TRAFFIC_SECRET_0 ") != null);
}

test "Adversarial: RFC 8446 §4.1.3 TLS 1.3 -> 1.2 downgrade sentinel rejected" {
    // Craft a raw TLS 1.2 ServerHello carrying the RFC 8446 downgrade sentinel in random[24..32].
    var sh_buf: [128]u8 = undefined;
    var enc = tls.wire.Encoder.init(&sh_buf);
    const hs = try enc.beginHandshake(.server_hello);
    try enc.writeEnum(tls.Version.tls_1_2);
    var srv_rand: [32]u8 = @splat(0xaa);
    srv_rand[24..32].* = tls.wire.downgrade_tls12_sentinel;
    try enc.writeSlice(&srv_rand);
    try enc.writeByte(0); // session_id len
    try enc.writeEnum(tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    try enc.writeByte(0); // compression
    try enc.endHandshake(hs);

    var wire_in: [tls.input_buffer_len]u8 = undefined;
    const rec_hdr: tls.wire.RecordHeader = .{
        .content_type = .handshake,
        .legacy_version = .tls_1_2,
        .length = @intCast(enc.written().len),
    };
    wire_in[0..5].* = rec_hdr.encode();
    @memcpy(wire_in[5..][0..enc.written().len], enc.written());

    var reader = Io.Reader.fixed(&wire_in);
    reader.end = 5 + enc.written().len;
    var wire_out: [tls.output_buffer_len]u8 = undefined;
    var writer = Io.Writer.fixed(&wire_out);

    var prng = std.Random.DefaultPrng.init(1);
    try testing.expectError(
        error.TlsIllegalParameter,
        tls.client(&reader, &writer, .{
            .host = "localhost",
            .verification = .insecure_skip_verify,
            .rng = prng.random(),
            .now = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s },
        }),
    );
}

test "Fuzz smoke: wire and certificate decoders never panic on arbitrary input" {
    const Fuzz = struct {
        fn testOne(_: void, smith: *testing.Smith) anyerror!void {
            var buf: [256]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 0);
            const input = buf[0..len];
            if (input.len >= 5) {
                _ = tls.wire.RecordHeader.parse(input[0..5].*);
            }
            var dec = tls.wire.Decoder.init(input);
            while (!dec.isEmpty()) {
                _ = dec.readVec(u16) catch break;
            }
            _ = tls.cert.verifyCertificateMessage(.tls_1_3, input, "localhost", .insecure_skip_verify, 0, true) catch {};
            _ = tls.cert.verifyCertificateMessage(.tls_1_2, input, "localhost", .insecure_skip_verify, 0, false) catch {};
        }
    };
    try testing.fuzz({}, Fuzz.testOne, .{});
}
