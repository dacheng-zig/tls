//! TLS 1.3 (RFC 8446) and modern TLS 1.2 (RFC 5246 + RFC 7627 EMS) client handshake.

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

pub const ClientConfig = struct {
    /// Target host name for SNI (omitted if IP literal) and identity verification.
    host: []const u8 = "",
    /// Server certificate verification policy (explicit choice required).
    verification: cert.Verification,
    /// Optional client certificate + ECDSA/Ed25519 private key for mTLS (`CertificateRequest`).
    auth: ?*const cert.CertKeyPair = null,
    /// Allowed cipher suites in preference order.
    cipher_suites: []const wire.CipherSuite = wire.CipherSuite.default_all,
    /// Supported key exchange groups in preference order.
    named_groups: []const wire.NamedGroup = wire.NamedGroup.default_client,
    /// Optional ALPN protocol list (e.g., `&.{ "h2", "http/1.1" }`).
    alpn_protocols: []const []const u8 = &.{},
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
    config: ClientConfig,
) !conn_mod.Connection {
    var stream = try HandshakeStream.init(input, output);
    defer stream.deinit();

    return handshakeInner(&stream, config) catch |err| {
        hs_stream.finishError(&stream, config.alert_out, err);
        return err;
    };
}

fn handshakeInner(stream: *HandshakeStream, config: ClientConfig) !conn_mod.Connection {
    var rt: hs_stream.Runtime = .{};
    try rt.init(config.rng, config.now, config.io);

    var offer_tls13 = false;
    var offer_tls12 = false;
    for (config.cipher_suites) |cs| {
        switch (cs.protocolVersion() orelse return error.TlsIllegalParameter) {
            .tls_1_3 => offer_tls13 = true,
            .tls_1_2 => offer_tls12 = true,
            else => return error.TlsIllegalParameter,
        }
    }
    if (!offer_tls13 and !offer_tls12) return error.TlsIllegalParameter;
    if (config.named_groups.len == 0) return error.TlsIllegalParameter;

    var has_tls12_curve = false;
    for (config.named_groups) |g| {
        if (!g.isSupported()) return error.TlsIllegalParameter;
        if (g.isTls12Curve()) has_tls12_curve = true;
    }
    if (offer_tls12 and !has_tls12_curve) return error.TlsIllegalParameter;

    const offer_sni = config.host.len > 0 and !hs_stream.isIpLiteral(config.host);
    const offer_alpn = config.alpn_protocols.len > 0;

    var client_random: [32]u8 = undefined;
    var legacy_session_id: [32]u8 = undefined;
    rt.rng.bytes(&client_random);
    rt.rng.bytes(&legacy_session_id);

    var kx: crypto.ClientKeyExchange = .{};
    defer kx.deinit();

    var transcript = crypto.Transcript.init();

    var sent_groups: [4]wire.NamedGroup = undefined;
    var sent_group_count: usize = 0;
    if (offer_tls13) {
        // Offer first group plus X25519 when PQ hybrid is first so classical TLS 1.3 servers avoid HRR.
        const g0 = config.named_groups[0];
        sent_groups[sent_group_count] = g0;
        sent_group_count += 1;
        if (g0 == .x25519_ml_kem768) {
            for (config.named_groups[1..]) |g| {
                if (g == .x25519) {
                    sent_groups[sent_group_count] = .x25519;
                    sent_group_count += 1;
                    break;
                }
            }
        }
    }

    try sendClientHello(
        stream,
        &transcript,
        &kx,
        rt.rng,
        config,
        &client_random,
        &legacy_session_id,
        offer_tls13,
        offer_tls12,
        offer_sni,
        sent_groups[0..sent_group_count],
        null,
    );

    var did_hrr = false;
    var hrr_suite: ?wire.CipherSuite = null;
    var parsed_sh: ParsedServerHello = undefined;

    while (true) {
        const msg = try stream.nextMessage();
        if (msg.hs_type != .server_hello) return error.TlsUnexpectedMessage;

        const sh = try parseServerHello(msg.body, offer_sni, offer_alpn, offer_tls12);

        if (mem.eql(u8, &sh.server_random, &wire.hello_retry_request_random)) {
            if (!offer_tls13 or did_hrr) return error.TlsUnexpectedMessage;
            if (sh.legacy_version != .tls_1_2 or sh.supported_version != .tls_1_3) return error.TlsIllegalParameter;
            if (!mem.eql(u8, sh.session_id, &legacy_session_id)) return error.TlsIllegalParameter;
            if (!containsSuite(config.cipher_suites, sh.cipher_suite) or sh.cipher_suite.protocolVersion() != .tls_1_3) {
                return error.TlsIllegalParameter;
            }
            const req_group = sh.hrr_selected_group orelse return error.TlsMissingExtension;
            if (!containsGroup(config.named_groups, req_group) or !req_group.isSupported()) {
                return error.TlsIllegalParameter;
            }
            // RFC 8446 §4.1.4: server MUST NOT request a group we already sent in CH1 unless cookie is set.
            if (containsGroup(sent_groups[0..sent_group_count], req_group) and sh.cookie == null) {
                return error.TlsIllegalParameter;
            }

            const algo = sh.cipher_suite.hashAlgo().?;
            transcript.replaceWithMessageHash(algo);
            transcript.update(msg.raw);

            did_hrr = true;
            hrr_suite = sh.cipher_suite;
            stream.allow_tls13_ccs = true;

            // RFC 8446 §D.4: middlebox dummy CCS before CH2.
            try stream.writeChangeCipherSpec();

            sent_groups[0] = req_group;
            sent_group_count = 1;
            try sendClientHello(
                stream,
                &transcript,
                &kx,
                rt.rng,
                config,
                &client_random,
                &legacy_session_id,
                offer_tls13,
                offer_tls12,
                offer_sni,
                sent_groups[0..1],
                sh.cookie,
            );
            continue;
        }

        const negotiated_version: wire.Version = if (sh.supported_version) |sv| blk: {
            if (sv != .tls_1_3 or !offer_tls13) return error.TlsUnsupportedVersion;
            if (sh.legacy_version != .tls_1_2) return error.TlsIllegalParameter;
            break :blk .tls_1_3;
        } else blk: {
            if (did_hrr or !offer_tls12) return error.TlsUnsupportedVersion;
            if (sh.legacy_version != .tls_1_2) return error.TlsUnsupportedVersion;
            // RFC 8446 §4.1.3 downgrade sentinel check.
            if (offer_tls13) {
                const tail = sh.server_random[24..32];
                if (mem.eql(u8, tail, &wire.downgrade_tls12_sentinel) or
                    mem.eql(u8, tail, &wire.downgrade_tls11_sentinel))
                {
                    return error.TlsIllegalParameter;
                }
            }
            break :blk .tls_1_2;
        };

        if (!containsSuite(config.cipher_suites, sh.cipher_suite)) return error.TlsIllegalParameter;
        if (sh.cipher_suite.protocolVersion() != negotiated_version) return error.TlsIllegalParameter;
        if (hrr_suite) |expected| {
            if (sh.cipher_suite != expected) return error.TlsIllegalParameter;
        }

        parsed_sh = sh;
        parsed_sh.negotiated_version = negotiated_version;

        // Keep both hashes active in TLS 1.2 in case an ECDSA client cert uses a different hash than the suite.
        if (negotiated_version == .tls_1_3) {
            transcript.select(sh.cipher_suite.hashAlgo().?);
        }
        transcript.update(msg.raw);
        break;
    }

    return switch (parsed_sh.negotiated_version) {
        .tls_1_3 => completeTls13(
            stream,
            &transcript,
            &kx,
            config,
            &client_random,
            &legacy_session_id,
            sent_groups[0..sent_group_count],
            parsed_sh,
            offer_sni,
            did_hrr,
            rt.rng,
            rt.now_sec,
        ),
        .tls_1_2 => completeTls12(
            stream,
            &transcript,
            &kx,
            config,
            &client_random,
            parsed_sh,
            rt.rng,
            rt.now_sec,
        ),
        else => unreachable,
    };
}

fn completeTls13(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    kx: *const crypto.ClientKeyExchange,
    config: ClientConfig,
    client_random: *const [32]u8,
    legacy_session_id: *const [32]u8,
    sent_groups: []const wire.NamedGroup,
    sh: ParsedServerHello,
    offer_sni: bool,
    did_hrr: bool,
    rng: std.Random,
    now_sec: i64,
) !conn_mod.Connection {
    if (!mem.eql(u8, sh.session_id, legacy_session_id)) return error.TlsIllegalParameter;

    const srv_ks = sh.key_share orelse return error.TlsMissingExtension;
    if (!containsGroup(sent_groups, srv_ks.group)) return error.TlsIllegalParameter;

    var shared = try kx.deriveShared(srv_ks.group, srv_ks.data);
    defer shared.zero();

    const suite = sh.cipher_suite;
    const algo = suite.hashAlgo().?;

    var ks = crypto.KeySchedule.init(algo);
    defer ks.deinit();

    var hs_secrets = ks.deriveHandshakeTraffic(shared.slice(), transcript.peek(algo));
    defer hs_secrets.deinit();

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_random, hs_secrets.client.slice());
        kl.writeSecret("SERVER_HANDSHAKE_TRAFFIC_SECRET", client_random, hs_secrets.server.slice());
    }

    stream.allow_tls13_ccs = true;
    try stream.setReadCipher(crypto.TrafficCipher.fromTls13Secret(suite, hs_secrets.server));
    stream.setWriteCipher(crypto.TrafficCipher.fromTls13Secret(suite, hs_secrets.client));

    const State = enum {
        encrypted_extensions,
        cert_or_cert_req,
        certificate,
        certificate_verify,
        finished,
    };
    var state: State = .encrypted_extensions;
    var selected_alpn: ?[]const u8 = null;
    var alpn_buf: [255]u8 = undefined;
    var cert_requested = false;
    var client_cert_compatible = false;
    var peer_key: cert.PeerPublicKey = undefined;

    while (true) {
        const msg = try stream.nextMessage();
        switch (state) {
            .encrypted_extensions => {
                if (msg.hs_type != .encrypted_extensions) return error.TlsUnexpectedMessage;
                transcript.update(msg.raw);
                if (try parseEncryptedExtensions(msg.body, offer_sni, config.alpn_protocols)) |proto| {
                    @memcpy(alpn_buf[0..proto.len], proto);
                    selected_alpn = alpn_buf[0..proto.len];
                }
                state = .cert_or_cert_req;
            },
            .cert_or_cert_req => switch (msg.hs_type) {
                .certificate_request => {
                    transcript.update(msg.raw);
                    client_cert_compatible = try parseTls13CertificateRequest(msg.body, config.auth);
                    cert_requested = true;
                    state = .certificate;
                },
                .certificate => {
                    transcript.update(msg.raw);
                    peer_key = (try cert.verifyCertificateMessage(
                        .tls_1_3,
                        msg.body,
                        config.host,
                        config.verification,
                        now_sec,
                        false,
                    )).?;
                    state = .certificate_verify;
                },
                else => return error.TlsUnexpectedMessage,
            },
            .certificate => {
                if (msg.hs_type != .certificate) return error.TlsUnexpectedMessage;
                transcript.update(msg.raw);
                peer_key = (try cert.verifyCertificateMessage(
                    .tls_1_3,
                    msg.body,
                    config.host,
                    config.verification,
                    now_sec,
                    false,
                )).?;
                state = .certificate_verify;
            },
            .certificate_verify => {
                try hs_stream.verifyTls13CertificateVerify(msg, &peer_key, transcript, algo, .server);
                state = .finished;
            },
            .finished => {
                const expected = crypto.KeySchedule.finishedVerifyData(
                    algo,
                    hs_secrets.server.slice(),
                    transcript.peek(algo),
                );
                try hs_stream.verifyFinished(msg, expected.slice(), transcript);
                break;
            },
        }
    }

    // RFC 8446 §7.1: application traffic secrets derive from Transcript(CH..ServerFinished)
    // BEFORE client Certificate / CertificateVerify / Finished.
    var app_secrets = ks.deriveAppTraffic(transcript.peek(algo));
    defer app_secrets.deinit();

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_TRAFFIC_SECRET_0", client_random, app_secrets.client.slice());
        kl.writeSecret("SERVER_TRAFFIC_SECRET_0", client_random, app_secrets.server.slice());
    }

    // RFC 8446 §D.4: emit middlebox dummy CCS once (skip if already sent before CH2 on HRR).
    if (!did_hrr) {
        try stream.writeChangeCipherSpec();
    }

    if (cert_requested) {
        if (client_cert_compatible and config.auth != null) {
            const pair = config.auth.?;
            try hs_stream.sendCertificate(stream, transcript, .tls_1_3, pair);
            try hs_stream.sendTls13CertificateVerify(stream, transcript, pair.key, algo, .client, rng);
        } else {
            const empty_cert: [8]u8 = .{ @backingInt(wire.HandshakeType.certificate), 0, 0, 4, 0, 0, 0, 0 };
            transcript.update(&empty_cert);
            try stream.writeHandshake(&empty_cert);
        }
    }

    const verify_data = crypto.KeySchedule.finishedVerifyData(
        algo,
        hs_secrets.client.slice(),
        transcript.peek(algo),
    );
    try hs_stream.sendFinished(stream, null, verify_data.slice());
    try stream.flush();
    try stream.expectAligned();

    var info: conn_mod.HandshakeInfo = .{
        .version = .tls_1_3,
        .cipher_suite = suite,
        .named_group = srv_ks.group,
        .peer_authenticated = config.verification != .insecure_skip_verify,
        .hello_retry_request = did_hrr,
    };
    info.setAlpn(selected_alpn);

    return conn_mod.Connection.init(
        stream.input,
        stream.output,
        crypto.TrafficCipher.fromTls13Secret(suite, app_secrets.server),
        crypto.TrafficCipher.fromTls13Secret(suite, app_secrets.client),
        info,
        .client,
        config.strict_close_notify,
    );
}

fn completeTls12(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    kx: *crypto.ClientKeyExchange,
    config: ClientConfig,
    client_random: *const [32]u8,
    sh: ParsedServerHello,
    rng: std.Random,
    now_sec: i64,
) !conn_mod.Connection {
    const suite = sh.cipher_suite;
    const algo = suite.hashAlgo().?;

    var selected_alpn: ?[]const u8 = null;
    var alpn_buf: [255]u8 = undefined;
    if (sh.alpn) |proto| {
        if (!containsAlpn(config.alpn_protocols, proto)) return error.TlsIllegalParameter;
        @memcpy(alpn_buf[0..proto.len], proto);
        selected_alpn = alpn_buf[0..proto.len];
    }

    const State = enum {
        certificate,
        server_key_exchange,
        cert_req_or_done,
        server_hello_done,
    };
    var state: State = .certificate;
    var peer_key: cert.PeerPublicKey = undefined;
    var negotiated_group: wire.NamedGroup = undefined;
    var shared_secret: crypto.SharedSecret = .{};
    defer shared_secret.zero();
    var client_pub: crypto.KeyShareBuf = .{};
    var cert_requested = false;
    var client_cert_compatible = false;

    while (true) {
        const msg = try stream.nextMessage();
        switch (state) {
            .certificate => {
                if (msg.hs_type != .certificate) return error.TlsUnexpectedMessage;
                transcript.update(msg.raw);
                peer_key = (try cert.verifyCertificateMessage(
                    .tls_1_2,
                    msg.body,
                    config.host,
                    config.verification,
                    now_sec,
                    false,
                )).?;
                // Verify certificate public key type matches negotiated TLS 1.2 suite (RFC 8422 permits Ed25519 under ECDSA suites).
                if (suite.isTls12Ecdsa() and peer_key.algo != .X9_62_id_ecPublicKey and peer_key.algo != .curveEd25519) {
                    return error.TlsBadSignatureScheme;
                }
                if (suite.isTls12Rsa() and peer_key.algo != .rsaEncryption and peer_key.algo != .rsassa_pss) {
                    return error.TlsBadSignatureScheme;
                }
                state = .server_key_exchange;
            },
            .server_key_exchange => {
                if (msg.hs_type != .server_key_exchange) return error.TlsUnexpectedMessage;
                transcript.update(msg.raw);

                var dec = wire.Decoder.init(msg.body);
                const curve_type = try dec.readByte();
                if (curve_type != 3) return error.TlsIllegalParameter; // named_curve
                const group = try dec.readEnum(wire.NamedGroup);
                if (!group.isTls12Curve() or !containsGroup(config.named_groups, group)) {
                    return error.TlsIllegalParameter;
                }
                const srv_pub = try dec.readVec(u8);
                const params_end = dec.pos;
                const sig_scheme = try dec.readEnum(wire.SignatureScheme);
                const sig = try dec.readVec(u16);
                try dec.expectEmpty();

                if (suite.isTls12Ecdsa() and !sig_scheme.isEcdsa() and sig_scheme != .ed25519) return error.TlsBadSignatureScheme;
                if (suite.isTls12Rsa() and !sig_scheme.isRsa()) return error.TlsBadSignatureScheme;

                // Verify ServerKeyExchange signature over client_random || server_random || ec_params.
                var signed_buf: [32 + 32 + 128]u8 = undefined;
                if (params_end > 128) return error.TlsDecodeError;
                signed_buf[0..32].* = client_random.*;
                signed_buf[32..64].* = sh.server_random;
                @memcpy(signed_buf[64..][0..params_end], msg.body[0..params_end]);
                try peer_key.verifySignature(.tls_1_2, sig_scheme, sig, signed_buf[0 .. 64 + params_end]);

                negotiated_group = group;
                client_pub = try kx.publicKey(group, rng);
                shared_secret = try kx.deriveShared(group, srv_pub);
                state = .cert_req_or_done;
            },
            .cert_req_or_done => switch (msg.hs_type) {
                .certificate_request => {
                    transcript.update(msg.raw);
                    client_cert_compatible = try parseTls12CertificateRequest(msg.body, config.auth);
                    cert_requested = true;
                    state = .server_hello_done;
                },
                .server_hello_done => {
                    if (msg.body.len != 0) return error.TlsDecodeError;
                    transcript.update(msg.raw);
                    break;
                },
                else => return error.TlsUnexpectedMessage,
            },
            .server_hello_done => {
                if (msg.hs_type != .server_hello_done) return error.TlsUnexpectedMessage;
                if (msg.body.len != 0) return error.TlsDecodeError;
                transcript.update(msg.raw);
                break;
            },
        }
    }

    var sent_client_cert = false;
    if (cert_requested) {
        if (client_cert_compatible and config.auth != null) {
            try hs_stream.sendCertificate(stream, transcript, .tls_1_2, config.auth.?);
            sent_client_cert = true;
        } else {
            const empty_cert: [7]u8 = .{ @backingInt(wire.HandshakeType.certificate), 0, 0, 3, 0, 0, 0 };
            transcript.update(&empty_cert);
            try stream.writeHandshake(&empty_cert);
        }
    }

    {
        var cke_buf: [128]u8 = undefined;
        var enc = wire.Encoder.init(&cke_buf);
        const m = try enc.beginHandshake(.client_key_exchange);
        try enc.writeVec(u8, client_pub.slice());
        try enc.endHandshake(m);
        transcript.update(enc.written());
        try stream.writeHandshake(enc.written());
    }

    var master_secret = if (sh.extended_master_secret)
        crypto.tls12ExtendedMasterSecret(algo, shared_secret.slice(), transcript.peek(algo))
    else
        crypto.tls12MasterSecret(algo, shared_secret.slice(), client_random, &sh.server_random);
    defer std.crypto.secureZero(u8, &master_secret);

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_RANDOM", client_random, &master_secret);
    }

    if (sent_client_cert) {
        const key = config.auth.?.key;
        const cert_hash_algo: wire.HashAlgo = switch (key) {
            .ecdsa_p256 => .sha256,
            .ecdsa_p384 => .sha384,
            .ed25519 => return error.TlsBadSignatureScheme,
        };
        const digest = transcript.peek(cert_hash_algo);
        const sig = try key.signPrehashed(digest.slice(), rng);

        var cv_buf: [128]u8 = undefined;
        var enc = wire.Encoder.init(&cv_buf);
        const m = try enc.beginHandshake(.certificate_verify);
        try enc.writeEnum(key.signatureScheme());
        try enc.writeVec(u16, sig.slice());
        try enc.endHandshake(m);
        transcript.update(enc.written());
        try stream.writeHandshake(enc.written());
    }

    try stream.writeChangeCipherSpec();
    const ciphers = crypto.TrafficCipher.fromTls12Master(
        suite,
        &master_secret,
        client_random,
        &sh.server_random,
    );
    stream.setWriteCipher(ciphers.client_write);

    const cli_vd = crypto.tls12VerifyData(algo, &master_secret, .client, transcript.peek(algo));
    try hs_stream.sendFinished(stream, transcript, &cli_vd);
    try stream.flush();

    try stream.expectTls12ChangeCipherSpec();
    try stream.setReadCipher(ciphers.server_write);

    const srv_fin = try stream.nextMessage();
    const expected_srv = crypto.tls12VerifyData(algo, &master_secret, .server, transcript.peek(algo));
    try hs_stream.verifyFinished(srv_fin, &expected_srv, null);
    try stream.expectAligned();

    var info: conn_mod.HandshakeInfo = .{
        .version = .tls_1_2,
        .cipher_suite = suite,
        .named_group = negotiated_group,
        .peer_authenticated = config.verification != .insecure_skip_verify,
        .extended_master_secret = sh.extended_master_secret,
    };
    info.setAlpn(selected_alpn);

    var conn = conn_mod.Connection.init(
        stream.input,
        stream.output,
        stream.read_cipher.?,
        stream.write_cipher.?,
        info,
        .client,
        config.strict_close_notify,
    );
    // TLS 1.2 Finished messages consumed seq 0 under application keys; keep seq continuous.
    conn.read_seq = stream.read_seq;
    conn.write_seq = stream.write_seq;
    // Transfer cipher ownership so `stream.deinit()` does not zeroize the moved keys.
    stream.read_cipher = null;
    stream.write_cipher = null;
    return conn;
}

fn sendClientHello(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    kx: *crypto.ClientKeyExchange,
    rng: std.Random,
    config: ClientConfig,
    client_random: *const [32]u8,
    legacy_session_id: *const [32]u8,
    offer_tls13: bool,
    offer_tls12: bool,
    offer_sni: bool,
    key_share_groups: []const wire.NamedGroup,
    cookie: ?[]const u8,
) !void {
    var buf: [4096]u8 = undefined;
    var enc = wire.Encoder.init(&buf);

    const hs_mark = try enc.beginHandshake(.client_hello);
    try enc.writeEnum(wire.Version.tls_1_2);
    try enc.writeSlice(client_random);
    try enc.writeVec(u8, legacy_session_id);

    const cs_mark = try enc.beginVec(u16);
    for (config.cipher_suites) |cs| try enc.writeEnum(cs);
    try enc.endVec(u16, cs_mark);

    try enc.writeVec(u8, &.{0}); // legacy compression: null

    const exts_mark = try enc.beginVec(u16);

    if (offer_sni) {
        const ext = try enc.beginExtension(.server_name);
        const list = try enc.beginVec(u16);
        try enc.writeByte(0x00); // host_name
        try enc.writeVec(u16, config.host);
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }

    {
        const ext = try enc.beginExtension(.supported_versions);
        const list = try enc.beginVec(u8);
        if (offer_tls13) try enc.writeEnum(wire.Version.tls_1_3);
        if (offer_tls12) try enc.writeEnum(wire.Version.tls_1_2);
        try enc.endVec(u8, list);
        try enc.endExtension(ext);
    }

    {
        const ext = try enc.beginExtension(.supported_groups);
        const list = try enc.beginVec(u16);
        for (config.named_groups) |g| try enc.writeEnum(g);
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }

    {
        const ext = try enc.beginExtension(.signature_algorithms);
        const list = try enc.beginVec(u16);
        for (wire.SignatureScheme.supported_verify) |s| try enc.writeEnum(s);
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }

    if (config.alpn_protocols.len > 0) {
        const ext = try enc.beginExtension(.alpn);
        const list = try enc.beginVec(u16);
        for (config.alpn_protocols) |p| {
            if (p.len == 0 or p.len > 255) return error.TlsIllegalParameter;
            try enc.writeVec(u8, p);
        }
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }

    if (offer_tls13) {
        const psk_ext = try enc.beginExtension(.psk_key_exchange_modes);
        try enc.writeVec(u8, &.{1}); // psk_dhe_ke
        try enc.endExtension(psk_ext);

        const ks_ext = try enc.beginExtension(.key_share);
        const ks_list = try enc.beginVec(u16);
        for (key_share_groups) |group| {
            const pub_key = try kx.publicKey(group, rng);
            try enc.writeEnum(group);
            try enc.writeVec(u16, pub_key.slice());
        }
        try enc.endVec(u16, ks_list);
        try enc.endExtension(ks_ext);

        if (cookie) |c| {
            const c_ext = try enc.beginExtension(.cookie);
            try enc.writeVec(u16, c);
            try enc.endExtension(c_ext);
        }
    }

    if (offer_tls12) {
        const epf = try enc.beginExtension(.ec_point_formats);
        try enc.writeVec(u8, &.{0}); // uncompressed
        try enc.endExtension(epf);

        const ems = try enc.beginExtension(.extended_master_secret);
        try enc.endExtension(ems);

        const ri = try enc.beginExtension(.renegotiation_info);
        try enc.writeByte(0); // empty renegotiated_connection (RFC 5746)
        try enc.endExtension(ri);
    }

    try enc.endVec(u16, exts_mark);
    try enc.endHandshake(hs_mark);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
    try stream.flush();
}

const ParsedServerHello = struct {
    legacy_version: wire.Version,
    negotiated_version: wire.Version = .tls_1_2,
    server_random: [32]u8,
    session_id: []const u8,
    cipher_suite: wire.CipherSuite,
    supported_version: ?wire.Version = null,
    key_share: ?struct { group: wire.NamedGroup, data: []const u8 } = null,
    hrr_selected_group: ?wire.NamedGroup = null,
    cookie: ?[]const u8 = null,
    extended_master_secret: bool = false,
    alpn: ?[]const u8 = null,
};

fn parseServerHello(
    body: []const u8,
    offer_sni: bool,
    offer_alpn: bool,
    offer_tls12: bool,
) !ParsedServerHello {
    var dec = wire.Decoder.init(body);
    const legacy_version = try dec.readEnum(wire.Version);
    const server_random = try dec.readArray(32);
    const session_id = try dec.readVec(u8);
    if (session_id.len > 32) return error.TlsDecodeError;
    const cipher_suite = try dec.readEnum(wire.CipherSuite);
    const compression = try dec.readByte();
    if (compression != 0) return error.TlsIllegalParameter;

    var out: ParsedServerHello = .{
        .legacy_version = legacy_version,
        .server_random = server_random,
        .session_id = session_id,
        .cipher_suite = cipher_suite,
    };

    const is_hrr = mem.eql(u8, &server_random, &wire.hello_retry_request_random);
    var seen_ext: wire.ExtensionSet = .{};
    var has_tls12_only_ext = false;

    if (!dec.isEmpty()) {
        var exts = try dec.subDecoder(u16);
        try dec.expectEmpty();

        while (!exts.isEmpty()) {
            const ext_type = try exts.readEnum(wire.ExtensionType);
            try seen_ext.add(ext_type);
            var ext_dec = try exts.subDecoder(u16);
            switch (ext_type) {
                .supported_versions => {
                    out.supported_version = try ext_dec.readEnum(wire.Version);
                    try ext_dec.expectEmpty();
                },
                .key_share => {
                    const group = try ext_dec.readEnum(wire.NamedGroup);
                    if (is_hrr) {
                        out.hrr_selected_group = group;
                    } else {
                        const data = try ext_dec.readVec(u16);
                        out.key_share = .{ .group = group, .data = data };
                    }
                    try ext_dec.expectEmpty();
                },
                .cookie => {
                    if (!is_hrr) return error.TlsUnsupportedExtension;
                    out.cookie = try ext_dec.readVec(u16);
                    try ext_dec.expectEmpty();
                },
                .extended_master_secret => {
                    if (!offer_tls12) return error.TlsUnsupportedExtension;
                    try ext_dec.expectEmpty();
                    out.extended_master_secret = true;
                    has_tls12_only_ext = true;
                },
                .renegotiation_info => {
                    if (!offer_tls12) return error.TlsUnsupportedExtension;
                    const info_len = try ext_dec.readByte();
                    if (info_len != 0) return error.TlsIllegalParameter;
                    try ext_dec.expectEmpty();
                    has_tls12_only_ext = true;
                },
                .alpn => {
                    if (!offer_alpn) return error.TlsUnsupportedExtension;
                    out.alpn = try hs_stream.parseAlpnSingle(&ext_dec);
                    has_tls12_only_ext = true;
                },
                .ec_point_formats => {
                    if (!offer_tls12) return error.TlsUnsupportedExtension;
                    const fmts = try ext_dec.readVec(u8);
                    if (fmts.len == 0) return error.TlsDecodeError;
                    try ext_dec.expectEmpty();
                    has_tls12_only_ext = true;
                },
                .server_name => {
                    if (!offer_sni) return error.TlsUnsupportedExtension;
                    try ext_dec.expectEmpty();
                    has_tls12_only_ext = true;
                },
                else => return error.TlsUnsupportedExtension,
            }
        }
    }

    // RFC 8446 §4.1.3: TLS 1.3 ServerHello must not carry TLS 1.2-only extensions.
    if (out.supported_version == .tls_1_3 and has_tls12_only_ext) {
        return error.TlsUnsupportedExtension;
    }
    return out;
}

fn parseEncryptedExtensions(
    body: []const u8,
    offer_sni: bool,
    offered_alpn: []const []const u8,
) !?[]const u8 {
    var dec = wire.Decoder.init(body);
    var exts = try dec.subDecoder(u16);
    try dec.expectEmpty();

    var seen_ext: wire.ExtensionSet = .{};
    var selected_alpn: ?[]const u8 = null;
    while (!exts.isEmpty()) {
        const ext_type = try exts.readEnum(wire.ExtensionType);
        try seen_ext.add(ext_type);
        var ext_dec = try exts.subDecoder(u16);
        switch (ext_type) {
            .server_name => {
                if (!offer_sni) return error.TlsUnsupportedExtension;
                try ext_dec.expectEmpty();
            },
            .supported_groups => {
                const raw = try ext_dec.readVec(u16);
                try ext_dec.expectEmpty();
                if ((raw.len % 2) != 0) return error.TlsDecodeError;
            },
            .alpn => {
                if (offered_alpn.len == 0) return error.TlsUnsupportedExtension;
                const proto = try hs_stream.parseAlpnSingle(&ext_dec);
                if (!containsAlpn(offered_alpn, proto)) return error.TlsIllegalParameter;
                selected_alpn = proto;
            },
            .key_share, .supported_versions, .pre_shared_key, .cookie, .psk_key_exchange_modes => {
                return error.TlsIllegalParameter;
            },
            else => return error.TlsUnsupportedExtension,
        }
    }
    return selected_alpn;
}

fn parseTls13CertificateRequest(body: []const u8, auth: ?*const cert.CertKeyPair) !bool {
    var dec = wire.Decoder.init(body);
    const ctx_len = try dec.readByte();
    if (ctx_len != 0) return error.TlsIllegalParameter;

    var exts = try dec.subDecoder(u16);
    try dec.expectEmpty();

    var seen_ext: wire.ExtensionSet = .{};
    var has_sig_algs = false;
    var compatible = false;
    const wanted_scheme = if (auth) |a| a.key.signatureScheme() else null;

    while (!exts.isEmpty()) {
        const ext_type = try exts.readEnum(wire.ExtensionType);
        try seen_ext.add(ext_type);
        var ext_dec = try exts.subDecoder(u16);
        switch (ext_type) {
            .signature_algorithms => {
                has_sig_algs = true;
                var list = try ext_dec.subDecoder(u16);
                try ext_dec.expectEmpty();
                if (list.isEmpty() or (list.remaining() % 2) != 0) return error.TlsDecodeError;
                while (!list.isEmpty()) {
                    const s = try list.readEnum(wire.SignatureScheme);
                    if (wanted_scheme != null and s == wanted_scheme.?) compatible = true;
                }
            },
            else => {},
        }
    }
    if (!has_sig_algs) return error.TlsMissingExtension;
    return compatible;
}

fn parseTls12CertificateRequest(body: []const u8, auth: ?*const cert.CertKeyPair) !bool {
    var dec = wire.Decoder.init(body);
    const cert_types = try dec.readVec(u8);
    var sig_algs = try dec.subDecoder(u16);
    if ((sig_algs.remaining() % 2) != 0) return error.TlsDecodeError;
    _ = try dec.readVec(u16); // certificate_authorities
    try dec.expectEmpty();

    const pair = auth orelse return false;
    // TLS 1.2 client auth supports ECDSA (type 64 = ecdsa_sign).
    const wanted = pair.key.signatureScheme();
    if (!wanted.isEcdsa()) return false;
    if (mem.findScalar(u8, cert_types, 64) == null) return false;

    while (!sig_algs.isEmpty()) {
        const s = try sig_algs.readEnum(wire.SignatureScheme);
        if (s == wanted) return true;
    }
    return false;
}

fn containsSuite(list: []const wire.CipherSuite, target: wire.CipherSuite) bool {
    for (list) |item| if (item == target) return true;
    return false;
}

fn containsGroup(list: []const wire.NamedGroup, target: wire.NamedGroup) bool {
    for (list) |item| if (item == target) return true;
    return false;
}

fn containsAlpn(list: []const []const u8, target: []const u8) bool {
    for (list) |item| if (mem.eql(u8, item, target)) return true;
    return false;
}

test "parseServerHello rejects duplicate, unsolicited, and TLS 1.2-in-1.3 extensions" {
    // Duplicate supported_versions extension -> TlsIllegalParameter.
    var buf: [128]u8 = undefined;
    {
        var enc = wire.Encoder.init(&buf);
        try enc.writeEnum(wire.Version.tls_1_2);
        try enc.writeSlice(&@as([32]u8, @splat(1)));
        try enc.writeByte(0);
        try enc.writeEnum(wire.CipherSuite.TLS_AES_128_GCM_SHA256);
        try enc.writeByte(0);
        const exts = try enc.beginVec(u16);
        for (0..2) |_| {
            const sv = try enc.beginExtension(.supported_versions);
            try enc.writeEnum(wire.Version.tls_1_3);
            try enc.endExtension(sv);
        }
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsIllegalParameter, parseServerHello(enc.written(), true, false, true));
    }

    // TLS 1.3 ServerHello carrying ALPN (only allowed in EncryptedExtensions) -> TlsUnsupportedExtension.
    {
        var enc = wire.Encoder.init(&buf);
        try enc.writeEnum(wire.Version.tls_1_2);
        try enc.writeSlice(&@as([32]u8, @splat(2)));
        try enc.writeByte(0);
        try enc.writeEnum(wire.CipherSuite.TLS_AES_128_GCM_SHA256);
        try enc.writeByte(0);
        const exts = try enc.beginVec(u16);
        const sv = try enc.beginExtension(.supported_versions);
        try enc.writeEnum(wire.Version.tls_1_3);
        try enc.endExtension(sv);
        const alpn = try enc.beginExtension(.alpn);
        const list = try enc.beginVec(u16);
        try enc.writeVec(u8, "h2");
        try enc.endVec(u16, list);
        try enc.endExtension(alpn);
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsUnsupportedExtension, parseServerHello(enc.written(), true, true, true));
    }
}

test "parseEncryptedExtensions and parseTls13CertificateRequest enforce RFC 8446 rules" {
    var buf: [128]u8 = undefined;

    // Unoffered server_name in EncryptedExtensions -> TlsUnsupportedExtension.
    {
        var enc = wire.Encoder.init(&buf);
        const exts = try enc.beginVec(u16);
        const sn = try enc.beginExtension(.server_name);
        try enc.endExtension(sn);
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsUnsupportedExtension, parseEncryptedExtensions(enc.written(), false, &.{}));
        try std.testing.expectEqual(@as(?[]const u8, null), try parseEncryptedExtensions(enc.written(), true, &.{}));
    }

    // Duplicate ALPN in EncryptedExtensions -> TlsIllegalParameter.
    {
        var enc = wire.Encoder.init(&buf);
        const exts = try enc.beginVec(u16);
        for (0..2) |_| {
            const ext = try enc.beginExtension(.alpn);
            const list = try enc.beginVec(u16);
            try enc.writeVec(u8, "h2");
            try enc.endVec(u16, list);
            try enc.endExtension(ext);
        }
        try enc.endVec(u16, exts);
        try std.testing.expectError(error.TlsIllegalParameter, parseEncryptedExtensions(enc.written(), false, &.{"h2"}));
    }

    // CertificateRequest without signature_algorithms -> TlsMissingExtension.
    {
        var enc = wire.Encoder.init(&buf);
        try enc.writeByte(0); // empty ctx
        try enc.writeInt(u16, 0); // empty extensions
        try std.testing.expectError(error.TlsMissingExtension, parseTls13CertificateRequest(enc.written(), null));
    }
}
