//! TLS 1.3 (RFC 8446) server handshake.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const wire = @import("../wire.zig");
const crypto = @import("../crypto.zig");
const cert = @import("../cert.zig");
const conn_mod = @import("../connection.zig");
const hs_stream = @import("stream.zig");

const HandshakeStream = hs_stream.HandshakeStream;
pub const KeyLog = hs_stream.KeyLog;

pub const ClientAuth = union(enum) {
    /// Do not send `CertificateRequest`.
    none,
    /// Send `CertificateRequest`; accept an empty certificate, or verify against `TrustStore`.
    request: *const cert.TrustStore,
    /// Send `CertificateRequest` and require a client certificate chaining to `TrustStore`.
    require: *const cert.TrustStore,
};

pub const CertSelector = struct {
    context: *anyopaque,
    selectFn: *const fn (context: *anyopaque, server_name: ?[]const u8) ?*const cert.CertKeyPair,

    pub fn select(self: CertSelector, server_name: ?[]const u8) ?*const cert.CertKeyPair {
        return self.selectFn(self.context, server_name);
    }
};

pub const ServerIdentity = union(enum) {
    static: *const cert.CertKeyPair,
    select: CertSelector,
};

pub const ServerConfig = struct {
    /// Server certificate chain + ECDSA/Ed25519 private key (static or SNI callback).
    identity: ServerIdentity,
    /// Client certificate authentication policy.
    client_auth: ClientAuth = .none,
    /// Allowed TLS 1.3 cipher suites in server preference order.
    cipher_suites: []const wire.CipherSuite = wire.CipherSuite.tls13_only,
    /// Allowed key exchange groups in server preference order.
    named_groups: []const wire.NamedGroup = wire.NamedGroup.default_server,
    /// Supported ALPN protocols in server preference order.
    alpn_protocols: []const []const u8 = &.{},
    /// If true and both sides advertise ALPN without overlap, fail with `no_application_protocol`.
    require_alpn_match: bool = false,
    /// Optional CSPRNG; defaults to `io` OS CSPRNG when omitted.
    rng: ?std.Random = null,
    /// Optional wall-clock timestamp; defaults to `io` realtime clock when omitted.
    now: ?Io.Timestamp = null,
    /// Optional `std.Io` used when `rng` or `now` is omitted.
    io: ?Io = null,
    /// Require peer `close_notify` before EOF.
    strict_close_notify: bool = false,
    /// Optional NSS Key Log writer for Wireshark diagnostics.
    key_log: ?KeyLog = null,
    /// Populated on handshake failure with the received peer alert or the local fatal alert.
    alert_out: ?*wire.Alert = null,
};

pub fn handshake(
    input: *Io.Reader,
    output: *Io.Writer,
    config: ServerConfig,
) !conn_mod.Connection {
    var stream = try HandshakeStream.init(input, output);
    defer stream.deinit();

    return handshakeInner(&stream, config) catch |err| {
        hs_stream.finishError(&stream, config.alert_out, err);
        return err;
    };
}

fn handshakeInner(stream: *HandshakeStream, config: ServerConfig) !conn_mod.Connection {
    var rt: hs_stream.Runtime = .{};
    try rt.init(config.rng, config.now, config.io);

    var has_tls13_suite = false;
    for (config.cipher_suites) |cs| {
        if (cs.protocolVersion() == .tls_1_3) has_tls13_suite = true;
    }
    if (!has_tls13_suite) return error.TlsIllegalParameter;

    var has_supported_group = false;
    for (config.named_groups) |g| {
        if (g.isSupported()) has_supported_group = true;
    }
    if (!has_supported_group) return error.TlsIllegalParameter;

    var transcript = crypto.Transcript.init();

    const ch1_msg = try stream.nextMessage();
    if (ch1_msg.hs_type != .client_hello) return error.TlsUnexpectedMessage;
    transcript.update(ch1_msg.raw);

    const ch1 = try parseClientHello(ch1_msg.body);
    if (!ch1.supports_tls13) return error.TlsUnsupportedVersion;
    if (!ch1.has_sig_algs) return error.TlsMissingExtension;

    const suite = selectCipherSuite(config.cipher_suites, ch1.cipher_suites_raw) orelse
        return error.TlsHandshakeFailure;
    const algo = suite.hashAlgo().?;

    // Copy session_id and SNI before subsequent reads overwrite `stream.pending_buf`.
    var session_id_buf: [32]u8 = undefined;
    const session_id_len = ch1.session_id.len;
    @memcpy(session_id_buf[0..session_id_len], ch1.session_id);
    const session_id = session_id_buf[0..session_id_len];

    var sni_buf: [255]u8 = undefined;
    const sni: ?[]const u8 = if (ch1.sni) |s| blk: {
        if (s.len > sni_buf.len) return error.TlsIllegalParameter;
        @memcpy(sni_buf[0..s.len], s);
        break :blk sni_buf[0..s.len];
    } else null;

    var alpn_buf: [255]u8 = undefined;
    var selected_alpn: ?[]const u8 = null;
    if (ch1.alpn_raw) |client_alpn| {
        if (config.alpn_protocols.len > 0) {
            if (try selectAlpn(config.alpn_protocols, client_alpn)) |proto| {
                @memcpy(alpn_buf[0..proto.len], proto);
                selected_alpn = alpn_buf[0..proto.len];
            } else if (config.require_alpn_match) {
                return error.TlsNoApplicationProtocol;
            }
        }
    }

    const pair = switch (config.identity) {
        .static => |p| p,
        .select => |sel| sel.select(sni) orelse return error.TlsUnrecognizedName,
    };
    const server_sig_scheme = pair.key.signatureScheme();
    if (!ch1.supportsSigScheme(server_sig_scheme)) return error.TlsHandshakeFailure;

    var did_hrr = false;
    var selected_group: wire.NamedGroup = undefined;
    var client_share_buf: crypto.KeyShareBuf = .{};

    if (ch1.findMatchingShare(config.named_groups)) |match| {
        selected_group = match.group;
        if (match.data.len > client_share_buf.buf.len) return error.TlsIllegalParameter;
        @memcpy(client_share_buf.buf[0..match.data.len], match.data);
        client_share_buf.len = match.data.len;
    } else {
        selected_group = ch1.findMatchingGroup(config.named_groups) orelse
            return error.TlsHandshakeFailure;
        did_hrr = true;

        transcript.replaceWithMessageHash(algo);
        try sendHelloRetryRequest(stream, &transcript, session_id, suite, selected_group);
        try stream.writeChangeCipherSpec();
        try stream.flush();

        stream.allow_tls13_ccs = true;
        const ch2_msg = try stream.nextMessage();
        if (ch2_msg.hs_type != .client_hello) return error.TlsUnexpectedMessage;
        transcript.update(ch2_msg.raw);

        const ch2 = try parseClientHello(ch2_msg.body);
        if (!ch2.supports_tls13 or !ch2.has_sig_algs) return error.TlsIllegalParameter;
        if (!mem.eql(u8, ch2.session_id, session_id)) return error.TlsIllegalParameter;
        if (selectCipherSuite(&.{suite}, ch2.cipher_suites_raw) == null) return error.TlsIllegalParameter;
        // RFC 8446 §4.2.8: CH2 after HRR MUST contain a single KeyShareEntry matching selected_group.
        if (ch2.share_count != 1) return error.TlsIllegalParameter;
        const ch2_share = ch2.findExactShare(selected_group) orelse return error.TlsIllegalParameter;
        if (ch2_share.len > client_share_buf.buf.len) return error.TlsIllegalParameter;
        @memcpy(client_share_buf.buf[0..ch2_share.len], ch2_share);
        client_share_buf.len = ch2_share.len;
    }

    var kx_res = try crypto.serverKeyExchange(selected_group, client_share_buf.slice(), rt.rng);
    defer kx_res.shared_secret.zero();

    var server_random: [32]u8 = undefined;
    rt.rng.bytes(&server_random);
    if (mem.eql(u8, &server_random, &wire.hello_retry_request_random)) server_random[0] ^= 1;

    transcript.select(algo);
    try sendServerHello(
        stream,
        &transcript,
        &server_random,
        session_id,
        suite,
        selected_group,
        kx_res.server_share.slice(),
    );
    if (!did_hrr) {
        try stream.writeChangeCipherSpec();
    }

    var ks = crypto.KeySchedule.init(algo);
    defer ks.deinit();

    var hs_secrets = ks.deriveHandshakeTraffic(kx_res.shared_secret.slice(), transcript.peek(algo));
    defer hs_secrets.deinit();

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_HANDSHAKE_TRAFFIC_SECRET", &ch1.client_random, hs_secrets.client.slice());
        kl.writeSecret("SERVER_HANDSHAKE_TRAFFIC_SECRET", &ch1.client_random, hs_secrets.server.slice());
    }

    stream.allow_tls13_ccs = true;
    try stream.setReadCipher(crypto.TrafficCipher.fromTls13Secret(suite, hs_secrets.client));
    stream.setWriteCipher(crypto.TrafficCipher.fromTls13Secret(suite, hs_secrets.server));

    try sendEncryptedExtensions(stream, &transcript, sni != null, selected_alpn);

    if (config.client_auth != .none) {
        try sendCertificateRequest(stream, &transcript);
    }

    try hs_stream.sendCertificate(stream, &transcript, .tls_1_3, pair);
    try hs_stream.sendTls13CertificateVerify(stream, &transcript, pair.key, algo, .server, rt.rng);

    const srv_vd = crypto.KeySchedule.finishedVerifyData(
        algo,
        hs_secrets.server.slice(),
        transcript.peek(algo),
    );
    try hs_stream.sendFinished(stream, &transcript, srv_vd.slice());
    try stream.flush();

    // RFC 8446 §7.1: application traffic secrets derive from Transcript(CH..ServerFinished).
    var app_secrets = ks.deriveAppTraffic(transcript.peek(algo));
    defer app_secrets.deinit();

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_TRAFFIC_SECRET_0", &ch1.client_random, app_secrets.client.slice());
        kl.writeSecret("SERVER_TRAFFIC_SECRET_0", &ch1.client_random, app_secrets.server.slice());
    }

    var peer_authenticated = false;
    switch (config.client_auth) {
        .none => {},
        .request, .require => |store| {
            const cert_msg = try stream.nextMessage();
            if (cert_msg.hs_type != .certificate) return error.TlsUnexpectedMessage;
            transcript.update(cert_msg.raw);

            const maybe_key = try cert.verifyCertificateMessage(
                .tls_1_3,
                cert_msg.body,
                "",
                .{ .verify_ca = store },
                rt.now_sec,
                config.client_auth == .request,
            );
            if (maybe_key) |client_key| {
                const cv_msg = try stream.nextMessage();
                try hs_stream.verifyTls13CertificateVerify(cv_msg, &client_key, &transcript, algo, .client);
                peer_authenticated = true;
            }
        },
    }

    const cli_fin = try stream.nextMessage();
    const expected_cli = crypto.KeySchedule.finishedVerifyData(
        algo,
        hs_secrets.client.slice(),
        transcript.peek(algo),
    );
    try hs_stream.verifyFinished(cli_fin, expected_cli.slice(), null);
    try stream.expectAligned();

    var info: conn_mod.HandshakeInfo = .{
        .version = .tls_1_3,
        .cipher_suite = suite,
        .named_group = selected_group,
        .peer_authenticated = peer_authenticated,
        .hello_retry_request = did_hrr,
    };
    info.setAlpn(selected_alpn);

    return conn_mod.Connection.init(
        stream.input,
        stream.output,
        crypto.TrafficCipher.fromTls13Secret(suite, app_secrets.client),
        crypto.TrafficCipher.fromTls13Secret(suite, app_secrets.server),
        info,
        .server,
        config.strict_close_notify,
    );
}

const KeyShareEntry = struct {
    group: wire.NamedGroup,
    data: []const u8,
};

const ParsedClientHello = struct {
    client_random: [32]u8,
    session_id: []const u8,
    cipher_suites_raw: []const u8,
    supports_tls13: bool = false,
    has_sig_algs: bool = false,
    sni: ?[]const u8 = null,
    alpn_raw: ?[]const u8 = null,
    supported_groups_raw: []const u8 = &.{},
    sig_algs_raw: []const u8 = &.{},
    shares: [8]KeyShareEntry = undefined,
    share_count: usize = 0,

    fn supportsSigScheme(self: ParsedClientHello, target: wire.SignatureScheme) bool {
        var dec = wire.Decoder.init(self.sig_algs_raw);
        while (!dec.isEmpty()) {
            const s = dec.readEnum(wire.SignatureScheme) catch return false;
            if (s == target) return true;
        }
        return false;
    }

    fn findMatchingShare(self: ParsedClientHello, server_groups: []const wire.NamedGroup) ?KeyShareEntry {
        for (server_groups) |sg| {
            if (!sg.isSupported()) continue;
            for (self.shares[0..self.share_count]) |entry| {
                if (entry.group == sg) return entry;
            }
        }
        return null;
    }

    fn findExactShare(self: ParsedClientHello, group: wire.NamedGroup) ?[]const u8 {
        for (self.shares[0..self.share_count]) |entry| {
            if (entry.group == group) return entry.data;
        }
        return null;
    }

    fn findMatchingGroup(self: ParsedClientHello, server_groups: []const wire.NamedGroup) ?wire.NamedGroup {
        for (server_groups) |sg| {
            if (!sg.isSupported()) continue;
            var dec = wire.Decoder.init(self.supported_groups_raw);
            while (!dec.isEmpty()) {
                const cg = dec.readEnum(wire.NamedGroup) catch break;
                if (cg == sg) return sg;
            }
        }
        return null;
    }
};

fn parseClientHello(body: []const u8) !ParsedClientHello {
    var dec = wire.Decoder.init(body);
    const legacy_version = try dec.readEnum(wire.Version);
    if (legacy_version != .tls_1_2) return error.TlsUnsupportedVersion;

    const client_random = try dec.readArray(32);
    const session_id = try dec.readVec(u8);
    if (session_id.len > 32) return error.TlsDecodeError;

    const cs_raw = try dec.readVec(u16);
    if (cs_raw.len == 0 or (cs_raw.len % 2) != 0) return error.TlsDecodeError;

    const comp = try dec.readVec(u8);
    if (mem.findScalar(u8, comp, 0) == null) return error.TlsIllegalParameter;

    var out: ParsedClientHello = .{
        .client_random = client_random,
        .session_id = session_id,
        .cipher_suites_raw = cs_raw,
    };

    if (dec.isEmpty()) return out;
    var exts = try dec.subDecoder(u16);
    try dec.expectEmpty();

    var seen_ext: wire.ExtensionSet = .{};

    while (!exts.isEmpty()) {
        const ext_type = try exts.readEnum(wire.ExtensionType);
        try seen_ext.add(ext_type);

        var ext_dec = try exts.subDecoder(u16);
        switch (ext_type) {
            .server_name => {
                var list = try ext_dec.subDecoder(u16);
                try ext_dec.expectEmpty();
                while (!list.isEmpty()) {
                    const name_type = try list.readByte();
                    const name = try list.readVec(u16);
                    if (name_type == 0) {
                        if (name.len == 0) return error.TlsDecodeError;
                        // RFC 6066 §3: at most one host_name entry per SNI extension.
                        if (out.sni != null) return error.TlsIllegalParameter;
                        out.sni = name;
                    }
                }
            },
            .supported_versions => {
                var list = try ext_dec.subDecoder(u8);
                try ext_dec.expectEmpty();
                if (list.remaining() == 0 or (list.remaining() % 2) != 0) return error.TlsDecodeError;
                while (!list.isEmpty()) {
                    const v = try list.readEnum(wire.Version);
                    if (v == .tls_1_3) out.supports_tls13 = true;
                }
            },
            .supported_groups => {
                const raw = try ext_dec.readVec(u16);
                try ext_dec.expectEmpty();
                if ((raw.len % 2) != 0) return error.TlsDecodeError;
                out.supported_groups_raw = raw;
            },
            .signature_algorithms => {
                const raw = try ext_dec.readVec(u16);
                try ext_dec.expectEmpty();
                if (raw.len == 0 or (raw.len % 2) != 0) return error.TlsDecodeError;
                out.has_sig_algs = true;
                out.sig_algs_raw = raw;
            },
            .alpn => {
                const raw = try ext_dec.readVec(u16);
                try ext_dec.expectEmpty();
                if (raw.len == 0) return error.TlsDecodeError;
                var check = wire.Decoder.init(raw);
                while (!check.isEmpty()) {
                    const p = try check.readVec(u8);
                    if (p.len == 0) return error.TlsDecodeError;
                }
                out.alpn_raw = raw;
            },
            .key_share => {
                var list = try ext_dec.subDecoder(u16);
                try ext_dec.expectEmpty();
                while (!list.isEmpty()) {
                    const group = try list.readEnum(wire.NamedGroup);
                    const data = try list.readVec(u16);
                    // RFC 8446 §4.2.8: client MUST NOT offer duplicate key_share groups.
                    for (out.shares[0..out.share_count]) |prev| {
                        if (prev.group == group) return error.TlsIllegalParameter;
                    }
                    if (out.share_count < out.shares.len) {
                        out.shares[out.share_count] = .{ .group = group, .data = data };
                        out.share_count += 1;
                    }
                }
            },
            else => {},
        }
    }

    // RFC 8446 §4.1.2: TLS 1.3 ClientHello MUST have exactly one null compression method.
    if (out.supports_tls13 and (comp.len != 1 or comp[0] != 0)) {
        return error.TlsIllegalParameter;
    }
    return out;
}

fn selectCipherSuite(server_suites: []const wire.CipherSuite, client_raw: []const u8) ?wire.CipherSuite {
    for (server_suites) |ss| {
        if (ss.protocolVersion() != .tls_1_3) continue;
        var dec = wire.Decoder.init(client_raw);
        while (!dec.isEmpty()) {
            const cs = dec.readEnum(wire.CipherSuite) catch return null;
            if (cs == ss) return ss;
        }
    }
    return null;
}

fn selectAlpn(server_protos: []const []const u8, client_raw: []const u8) !?[]const u8 {
    for (server_protos) |sp| {
        var dec = wire.Decoder.init(client_raw);
        while (!dec.isEmpty()) {
            const cp = try dec.readVec(u8);
            if (mem.eql(u8, sp, cp)) return sp;
        }
    }
    return null;
}

fn sendHelloRetryRequest(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    session_id: []const u8,
    suite: wire.CipherSuite,
    selected_group: wire.NamedGroup,
) !void {
    var buf: [256]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.server_hello);
    try enc.writeEnum(wire.Version.tls_1_2);
    try enc.writeSlice(&wire.hello_retry_request_random);
    try enc.writeVec(u8, session_id);
    try enc.writeEnum(suite);
    try enc.writeByte(0); // compression

    const exts = try enc.beginVec(u16);
    {
        const sv = try enc.beginExtension(.supported_versions);
        try enc.writeEnum(wire.Version.tls_1_3);
        try enc.endExtension(sv);
    }
    {
        const ks = try enc.beginExtension(.key_share);
        try enc.writeEnum(selected_group);
        try enc.endExtension(ks);
    }
    try enc.endVec(u16, exts);
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
}

fn sendServerHello(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    server_random: *const [32]u8,
    session_id: []const u8,
    suite: wire.CipherSuite,
    selected_group: wire.NamedGroup,
    server_share: []const u8,
) !void {
    var buf: [2048]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.server_hello);
    try enc.writeEnum(wire.Version.tls_1_2);
    try enc.writeSlice(server_random);
    try enc.writeVec(u8, session_id);
    try enc.writeEnum(suite);
    try enc.writeByte(0);

    const exts = try enc.beginVec(u16);
    {
        const sv = try enc.beginExtension(.supported_versions);
        try enc.writeEnum(wire.Version.tls_1_3);
        try enc.endExtension(sv);
    }
    {
        const ks = try enc.beginExtension(.key_share);
        try enc.writeEnum(selected_group);
        try enc.writeVec(u16, server_share);
        try enc.endExtension(ks);
    }
    try enc.endVec(u16, exts);
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
}

fn sendEncryptedExtensions(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    ack_sni: bool,
    selected_alpn: ?[]const u8,
) !void {
    var buf: [512]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.encrypted_extensions);
    const exts = try enc.beginVec(u16);
    if (ack_sni) {
        const sn = try enc.beginExtension(.server_name);
        try enc.endExtension(sn);
    }
    if (selected_alpn) |proto| {
        const ext = try enc.beginExtension(.alpn);
        const list = try enc.beginVec(u16);
        try enc.writeVec(u8, proto);
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }
    try enc.endVec(u16, exts);
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
}

fn sendCertificateRequest(stream: *HandshakeStream, transcript: *crypto.Transcript) !void {
    var buf: [128]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.certificate_request);
    try enc.writeByte(0); // empty certificate_request_context
    const exts = try enc.beginVec(u16);
    {
        const sa = try enc.beginExtension(.signature_algorithms);
        const list = try enc.beginVec(u16);
        for (wire.SignatureScheme.supported_verify) |s| {
            if (s.isTls13Allowed()) try enc.writeEnum(s);
        }
        try enc.endVec(u16, list);
        try enc.endExtension(sa);
    }
    try enc.endVec(u16, exts);
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
}

test "parseClientHello rejects duplicate extensions, duplicate key_share, bad compression, and duplicate SNI" {
    var buf: [256]u8 = undefined;

    // 1. Extra non-null compression method in TLS 1.3 ClientHello -> TlsIllegalParameter.
    {
        var enc = wire.Encoder.init(&buf);
        try enc.writeEnum(wire.Version.tls_1_2);
        try enc.writeSlice(&@as([32]u8, @splat(0)));
        try enc.writeByte(0);
        const cs = try enc.beginVec(u16);
        try enc.writeEnum(wire.CipherSuite.TLS_AES_128_GCM_SHA256);
        try enc.endVec(u16, cs);
        try enc.writeVec(u8, &.{ 1, 0 }); // non-compliant for TLS 1.3
        const exts = try enc.beginVec(u16);
        const sv = try enc.beginExtension(.supported_versions);
        const sv_list = try enc.beginVec(u8);
        try enc.writeEnum(wire.Version.tls_1_3);
        try enc.endVec(u8, sv_list);
        try enc.endExtension(sv);
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsIllegalParameter, parseClientHello(enc.written()));
    }

    // 2. Duplicate key_share group -> TlsIllegalParameter.
    {
        var enc = wire.Encoder.init(&buf);
        try enc.writeEnum(wire.Version.tls_1_2);
        try enc.writeSlice(&@as([32]u8, @splat(0)));
        try enc.writeByte(0);
        const cs = try enc.beginVec(u16);
        try enc.writeEnum(wire.CipherSuite.TLS_AES_128_GCM_SHA256);
        try enc.endVec(u16, cs);
        try enc.writeVec(u8, &.{0});
        const exts = try enc.beginVec(u16);
        const ks = try enc.beginExtension(.key_share);
        const ks_list = try enc.beginVec(u16);
        for (0..2) |_| {
            try enc.writeEnum(wire.NamedGroup.x25519);
            try enc.writeVec(u16, "abcd");
        }
        try enc.endVec(u16, ks_list);
        try enc.endExtension(ks);
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsIllegalParameter, parseClientHello(enc.written()));
    }

    // 3. Duplicate host_name in SNI -> TlsIllegalParameter.
    {
        var enc = wire.Encoder.init(&buf);
        try enc.writeEnum(wire.Version.tls_1_2);
        try enc.writeSlice(&@as([32]u8, @splat(0)));
        try enc.writeByte(0);
        const cs = try enc.beginVec(u16);
        try enc.writeEnum(wire.CipherSuite.TLS_AES_128_GCM_SHA256);
        try enc.endVec(u16, cs);
        try enc.writeVec(u8, &.{0});
        const exts = try enc.beginVec(u16);
        const sn = try enc.beginExtension(.server_name);
        const list = try enc.beginVec(u16);
        try enc.writeByte(0);
        try enc.writeVec(u16, "a.test");
        try enc.writeByte(0);
        try enc.writeVec(u16, "b.test");
        try enc.endVec(u16, list);
        try enc.endExtension(sn);
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsIllegalParameter, parseClientHello(enc.written()));
    }

    // 4. Empty ALPN protocol name -> TlsDecodeError even before ALPN selection.
    {
        var enc = wire.Encoder.init(&buf);
        try enc.writeEnum(wire.Version.tls_1_2);
        try enc.writeSlice(&@as([32]u8, @splat(0)));
        try enc.writeByte(0);
        const cs = try enc.beginVec(u16);
        try enc.writeEnum(wire.CipherSuite.TLS_AES_128_GCM_SHA256);
        try enc.endVec(u16, cs);
        try enc.writeVec(u8, &.{0});
        const exts = try enc.beginVec(u16);
        const alpn = try enc.beginExtension(.alpn);
        const list = try enc.beginVec(u16);
        try enc.writeByte(0); // empty protocol string
        try enc.endVec(u16, list);
        try enc.endExtension(alpn);
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsDecodeError, parseClientHello(enc.written()));
    }
}
