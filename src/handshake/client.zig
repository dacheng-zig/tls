//! Explicit state-machine TLS 1.3 and modern TLS 1.2 (ECDHE + AEAD + EMS) client handshake.
//!
//! Supported features:
//! - TLS 1.3 (RFC 8446): X25519MLKEM768, X25519, P-256, P-384; HelloRetryRequest;
//!   SNI; ALPN; CertificateRequest (empty cert response or ECDSA/Ed25519 mTLS);
//!   RFC 8446 §4.1.3 downgrade sentinel protection.
//! - Modern TLS 1.2 (RFC 5246 + RFC 7627): ECDHE + AES-GCM / ChaCha20-Poly1305 only;
//!   Extended Master Secret; CertificateRequest (empty cert or ECDSA mTLS);
//!   RSA (2048/3072/4096 PKCS#1 v1.5 & PSS), ECDSA (P-256/P-384), Ed25519 server verify.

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
    /// Target host name for SNI (skipped automatically if IP literal) and identity verification.
    host: []const u8 = "",
    /// Server certificate verification policy (explicit choice required; no insecure default).
    verification: cert.Verification,
    /// Optional client certificate + ECDSA/Ed25519 private key for mTLS (`CertificateRequest`).
    auth: ?*const cert.CertKeyPair = null,
    /// Allowed cipher suites in preference order.
    cipher_suites: []const wire.CipherSuite = wire.CipherSuite.default_all,
    /// Supported key exchange groups in preference order.
    named_groups: []const wire.NamedGroup = wire.NamedGroup.default_client,
    /// Optional ALPN protocol list (e.g., `&.{ "h2", "http/1.1" }`).
    alpn_protocols: []const []const u8 = &.{},
    /// Optional PRNG/CSPRNG; if omitted, `io` is used for OS CSPRNG.
    rng: ?std.Random = null,
    /// Optional wall-clock timestamp; if omitted, `io` is used to read the realtime clock.
    now: ?Io.Timestamp = null,
    /// Optional `std.Io` used for default CSPRNG and realtime clock when `rng`/`now` are omitted.
    io: ?Io = null,
    /// Require peer `close_notify` before EOF (false matches MySQL/HTTP real-world behavior).
    strict_close_notify: bool = false,
    /// Optional NSS Key Log writer for Wireshark diagnostics.
    key_log: ?KeyLog = null,
    /// Populated when the handshake fails due to a peer TLS Alert.
    alert_out: ?*wire.Alert = null,
};

pub fn handshake(
    input: *Io.Reader,
    output: *Io.Writer,
    config: ClientConfig,
) !conn_mod.Connection {
    var stream = HandshakeStream.init(input, output);
    defer stream.deinit();

    return handshakeInner(&stream, config) catch |err| {
        if (config.alert_out) |out| out.* = stream.peer_alert orelse wire.Alert.fatal(.internal_error);
        if (stream.peer_alert == null) {
            if (wire.alertForError(err)) |desc| stream.sendFatalAlert(desc);
        }
        return err;
    };
}

fn handshakeInner(stream: *HandshakeStream, config: ClientConfig) !conn_mod.Connection {
    var rng_source: std.Random.IoSource = undefined;
    const rng: std.Random = if (config.rng) |r| r else blk: {
        const io = config.io orelse return error.TlsMissingIo;
        rng_source = .{ .io = io };
        break :blk rng_source.interface();
    };
    const now: Io.Timestamp = if (config.now) |ts| ts else blk: {
        const io = config.io orelse return error.TlsMissingIo;
        break :blk Io.Timestamp.now(io, .real);
    };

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

    var client_random: [32]u8 = undefined;
    var legacy_session_id: [32]u8 = undefined;
    rng.bytes(&client_random);
    rng.bytes(&legacy_session_id);

    var kx: crypto.ClientKeyExchange = .{};
    defer kx.deinit();

    var transcript = crypto.Transcript.init();

    // Build and send ClientHello1.
    var sent_groups: [4]wire.NamedGroup = undefined;
    var sent_group_count: usize = 0;
    if (offer_tls13) {
        // Offer first configured group, plus X25519 as classical fallback when PQ hybrid is first
        // so both PQ-capable and classical TLS 1.3 servers complete in 1-RTT without HRR.
        const g0 = config.named_groups[0];
        if (!g0.isSupported()) return error.TlsIllegalParameter;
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
        rng,
        config,
        &client_random,
        &legacy_session_id,
        offer_tls13,
        offer_tls12,
        sent_groups[0..sent_group_count],
        null,
    );

    // Wait for ServerHello (or HelloRetryRequest).
    var did_hrr = false;
    var hrr_suite: ?wire.CipherSuite = null;
    var parsed_sh: ParsedServerHello = undefined;

    while (true) {
        const msg = try stream.nextMessage();
        if (msg.hs_type != .server_hello) return error.TlsUnexpectedMessage;

        const sh = try parseServerHello(msg.body);

        // Check HelloRetryRequest (RFC 8446 §4.1.3).
        if (mem.eql(u8, &sh.server_random, &wire.hello_retry_request_random)) {
            if (!offer_tls13 or did_hrr) return error.TlsUnexpectedMessage;
            if (sh.supported_version != .tls_1_3) return error.TlsIllegalParameter;
            if (!mem.eql(u8, sh.session_id, &legacy_session_id)) return error.TlsIllegalParameter;
            if (!containsSuite(config.cipher_suites, sh.cipher_suite) or sh.cipher_suite.protocolVersion() != .tls_1_3) {
                return error.TlsIllegalParameter;
            }
            const req_group = sh.hrr_selected_group orelse return error.TlsMissingExtension;
            if (!containsGroup(config.named_groups, req_group) or !req_group.isSupported()) {
                return error.TlsIllegalParameter;
            }
            // RFC 8446 §4.1.4: server MUST NOT request a group we already sent in CH1.
            if (containsGroup(sent_groups[0..sent_group_count], req_group) and sh.cookie == null) {
                return error.TlsIllegalParameter;
            }

            const algo = sh.cipher_suite.hashAlgo().?;
            transcript.replaceWithMessageHash(algo);
            transcript.update(msg.raw);

            did_hrr = true;
            hrr_suite = sh.cipher_suite;
            stream.allow_tls13_ccs = true;

            // RFC 8446 §D.4: send middlebox dummy CCS before CH2.
            try stream.writeChangeCipherSpec();

            sent_groups[0] = req_group;
            sent_group_count = 1;
            try sendClientHello(
                stream,
                &transcript,
                &kx,
                rng,
                config,
                &client_random,
                &legacy_session_id,
                offer_tls13,
                offer_tls12,
                sent_groups[0..1],
                sh.cookie,
            );
            continue;
        }

        // Regular ServerHello.
        const negotiated_version: wire.Version = if (sh.supported_version) |sv| blk: {
            if (sv != .tls_1_3 or !offer_tls13) return error.TlsUnsupportedVersion;
            break :blk .tls_1_3;
        } else blk: {
            if (did_hrr or !offer_tls12) return error.TlsUnsupportedVersion;
            if (sh.legacy_version != .tls_1_2) return error.TlsUnsupportedVersion;
            // RFC 8446 §4.1.3 downgrade protection check.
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

        // For TLS 1.2 with ECDSA client cert, keep both hashes active in case client cert curve
        // uses a different hash than the negotiated cipher suite.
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
            did_hrr,
            rng,
            now.toSeconds(),
        ),
        .tls_1_2 => completeTls12(
            stream,
            &transcript,
            &kx,
            config,
            &client_random,
            parsed_sh,
            rng,
            now.toSeconds(),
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

    const hello_hash = transcript.peek(algo);
    var hs_secrets = ks.deriveHandshakeTraffic(shared.slice(), hello_hash);
    defer hs_secrets.deinit();

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_random, hs_secrets.client.slice());
        kl.writeSecret("SERVER_HANDSHAKE_TRAFFIC_SECRET", client_random, hs_secrets.server.slice());
    }

    stream.allow_tls13_ccs = true;
    try stream.setReadCipher(crypto.TrafficCipher.fromTls13Secret(suite, hs_secrets.server));
    stream.setWriteCipher(crypto.TrafficCipher.fromTls13Secret(suite, hs_secrets.client));

    // Explicit TLS 1.3 server flight state machine.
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
                if (try parseEncryptedExtensions(msg.body, config.alpn_protocols)) |proto| {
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
                if (msg.hs_type != .certificate_verify) return error.TlsUnexpectedMessage;
                var dec = wire.Decoder.init(msg.body);
                const sig_scheme = try dec.readEnum(wire.SignatureScheme);
                const sig = try dec.readVec(u16);
                try dec.expectEmpty();

                const cv_content = crypto.CertVerifyContent.build(.server, transcript.peek(algo));
                try peer_key.verifySignature(.tls_1_3, sig_scheme, sig, cv_content.slice());
                transcript.update(msg.raw);
                state = .finished;
            },
            .finished => {
                if (msg.hs_type != .finished) return error.TlsUnexpectedMessage;
                const expected = crypto.KeySchedule.finishedVerifyData(
                    algo,
                    hs_secrets.server.slice(),
                    transcript.peek(algo),
                );
                if (msg.body.len != expected.len) return error.TlsDecodeError;
                if (!crypto.timingSafeEql(expected.slice(), msg.body)) {
                    return error.TlsDecryptError;
                }
                transcript.update(msg.raw);
                break;
            },
        }
    }

    // RFC 8446 §7.1: application traffic secrets derive from Transcript(CH..ServerFinished)
    // BEFORE client Certificate / CertificateVerify / Finished.
    const server_finished_hash = transcript.peek(algo);
    var app_secrets = ks.deriveAppTraffic(server_finished_hash);
    defer app_secrets.deinit();

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_TRAFFIC_SECRET_0", client_random, app_secrets.client.slice());
        kl.writeSecret("SERVER_TRAFFIC_SECRET_0", client_random, app_secrets.server.slice());
    }

    // RFC 8446 §D.4: emit middlebox dummy CCS once (skip if already sent before CH2 on HRR).
    if (!did_hrr) {
        try stream.writeChangeCipherSpec();
    }

    // Client auth flight if requested by server.
    if (cert_requested) {
        if (client_cert_compatible and config.auth != null) {
            const pair = config.auth.?;
            try sendTls13Certificate(stream, transcript, pair);
            try sendTls13CertificateVerify(stream, transcript, pair.key, algo, .client, rng);
        } else {
            // Empty TLS 1.3 Certificate message: type=11, len=4, ctx_len=0, list_len=0.
            const empty_cert: [8]u8 = .{
                @backingInt(wire.HandshakeType.certificate),
                0,
                0,
                4,
                0,
                0,
                0,
                0,
            };
            transcript.update(&empty_cert);
            try stream.writeHandshake(&empty_cert);
        }
    }

    // Client Finished.
    {
        const verify_data = crypto.KeySchedule.finishedVerifyData(
            algo,
            hs_secrets.client.slice(),
            transcript.peek(algo),
        );
        var fin_buf: [4 + wire.HashAlgo.max_digest_len]u8 = undefined;
        var enc = wire.Encoder.init(&fin_buf);
        const m = try enc.beginHandshake(.finished);
        try enc.writeSlice(verify_data.slice());
        try enc.endHandshake(m);
        try stream.writeHandshake(enc.written());
    }
    try stream.flush();

    // Ensure no unconsumed trailing handshake bytes before switching to app keys.
    try stream.expectAligned();

    const info: conn_mod.HandshakeInfo = .{
        .version = .tls_1_3,
        .cipher_suite = suite,
        .named_group = srv_ks.group,
        .alpn_protocol = selected_alpn,
        .peer_authenticated = config.verification != .insecure_skip_verify,
        .hello_retry_request = did_hrr,
    };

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
                // Verify certificate public key type matches negotiated TLS 1.2 suite.
                if (suite.isTls12Ecdsa() and peer_key.algo != .X9_62_id_ecPublicKey) {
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

                // Enforce signature scheme matches negotiated suite auth type.
                if (suite.isTls12Ecdsa() and !sig_scheme.isEcdsa()) return error.TlsBadSignatureScheme;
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

    // Client flight: [Certificate], ClientKeyExchange, [CertificateVerify], CCS, Finished.
    var sent_client_cert = false;
    if (cert_requested) {
        if (client_cert_compatible and config.auth != null) {
            try sendTls12Certificate(stream, transcript, config.auth.?);
            sent_client_cert = true;
        } else {
            // Empty TLS 1.2 Certificate: type=11, len=3, list_len=0.
            const empty_cert: [7]u8 = .{
                @backingInt(wire.HandshakeType.certificate),
                0,
                0,
                3,
                0,
                0,
                0,
            };
            transcript.update(&empty_cert);
            try stream.writeHandshake(&empty_cert);
        }
    }

    // ClientKeyExchange.
    {
        var cke_buf: [128]u8 = undefined;
        var enc = wire.Encoder.init(&cke_buf);
        const m = try enc.beginHandshake(.client_key_exchange);
        try enc.writeVec(u8, client_pub.slice());
        try enc.endHandshake(m);
        transcript.update(enc.written());
        try stream.writeHandshake(enc.written());
    }

    // Derive master secret (RFC 7627 Extended Master Secret if negotiated).
    var master_secret = if (sh.extended_master_secret)
        crypto.tls12ExtendedMasterSecret(algo, shared_secret.slice(), transcript.peek(algo))
    else
        crypto.tls12MasterSecret(algo, shared_secret.slice(), client_random, &sh.server_random);
    defer std.crypto.secureZero(u8, &master_secret);

    if (config.key_log) |kl| {
        kl.writeSecret("CLIENT_RANDOM", client_random, &master_secret);
    }

    // Client CertificateVerify (if non-empty ECDSA client cert was sent).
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

    // ChangeCipherSpec + encrypted Client Finished.
    try stream.writeChangeCipherSpec();
    const ciphers = crypto.TrafficCipher.fromTls12Master(
        suite,
        &master_secret,
        client_random,
        &sh.server_random,
    );
    stream.setWriteCipher(ciphers.client_write);

    {
        const verify_data = crypto.tls12VerifyData(algo, &master_secret, .client, transcript.peek(algo));
        var fin_buf: [16]u8 = undefined;
        var enc = wire.Encoder.init(&fin_buf);
        const m = try enc.beginHandshake(.finished);
        try enc.writeSlice(&verify_data);
        try enc.endHandshake(m);
        transcript.update(enc.written());
        try stream.writeHandshake(enc.written());
    }
    try stream.flush();

    // Expect Server ChangeCipherSpec + encrypted Server Finished.
    try stream.expectTls12ChangeCipherSpec();
    try stream.setReadCipher(ciphers.server_write);

    const srv_fin = try stream.nextMessage();
    if (srv_fin.hs_type != .finished) return error.TlsUnexpectedMessage;
    const expected_srv = crypto.tls12VerifyData(algo, &master_secret, .server, transcript.peek(algo));
    if (srv_fin.body.len != expected_srv.len) return error.TlsDecodeError;
    if (!crypto.timingSafeEql(&expected_srv, srv_fin.body)) {
        return error.TlsDecryptError;
    }
    try stream.expectAligned();

    const info: conn_mod.HandshakeInfo = .{
        .version = .tls_1_2,
        .cipher_suite = suite,
        .named_group = negotiated_group,
        .alpn_protocol = selected_alpn,
        .peer_authenticated = config.verification != .insecure_skip_verify,
        .extended_master_secret = sh.extended_master_secret,
    };

    var conn = conn_mod.Connection.init(
        stream.input,
        stream.output,
        stream.read_cipher.?,
        stream.write_cipher.?,
        info,
        .client,
        config.strict_close_notify,
    );
    // TLS 1.2 Finished messages consumed seq 0 under application keys; keep seq continuous!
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
    key_share_groups: []const wire.NamedGroup,
    cookie: ?[]const u8,
) !void {
    var buf: [4096]u8 = undefined;
    var enc = wire.Encoder.init(&buf);

    const hs_mark = try enc.beginHandshake(.client_hello);
    try enc.writeEnum(wire.Version.tls_1_2);
    try enc.writeSlice(client_random);
    try enc.writeVec(u8, legacy_session_id);

    // Cipher suites
    const cs_mark = try enc.beginVec(u16);
    for (config.cipher_suites) |cs| try enc.writeEnum(cs);
    try enc.endVec(u16, cs_mark);

    // Legacy compression methods: null (0)
    try enc.writeVec(u8, &.{0});

    // Extensions
    const exts_mark = try enc.beginVec(u16);

    // SNI (RFC 6066 §3: omit for empty host or raw IP literals).
    if (config.host.len > 0 and !hs_stream.isIpLiteral(config.host)) {
        const ext = try enc.beginExtension(.server_name);
        const list = try enc.beginVec(u16);
        try enc.writeByte(0x00); // host_name
        try enc.writeVec(u16, config.host);
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }

    // supported_versions (RFC 8446 §4.2.1)
    {
        const ext = try enc.beginExtension(.supported_versions);
        const list = try enc.beginVec(u8);
        if (offer_tls13) try enc.writeEnum(wire.Version.tls_1_3);
        if (offer_tls12) try enc.writeEnum(wire.Version.tls_1_2);
        try enc.endVec(u8, list);
        try enc.endExtension(ext);
    }

    // supported_groups
    {
        const ext = try enc.beginExtension(.supported_groups);
        const list = try enc.beginVec(u16);
        for (config.named_groups) |g| try enc.writeEnum(g);
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }

    // signature_algorithms
    {
        const ext = try enc.beginExtension(.signature_algorithms);
        const list = try enc.beginVec(u16);
        for (wire.SignatureScheme.supported_verify) |s| try enc.writeEnum(s);
        try enc.endVec(u16, list);
        try enc.endExtension(ext);
    }

    // ALPN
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
        // psk_key_exchange_modes: psk_dhe_ke (1)
        const psk_ext = try enc.beginExtension(.psk_key_exchange_modes);
        try enc.writeVec(u8, &.{1});
        try enc.endExtension(psk_ext);

        // key_share
        const ks_ext = try enc.beginExtension(.key_share);
        const ks_list = try enc.beginVec(u16);
        for (key_share_groups) |group| {
            const pub_key = try kx.publicKey(group, rng);
            try enc.writeEnum(group);
            try enc.writeVec(u16, pub_key.slice());
        }
        try enc.endVec(u16, ks_list);
        try enc.endExtension(ks_ext);

        // cookie (present only on HelloRetryRequest retry)
        if (cookie) |c| {
            const c_ext = try enc.beginExtension(.cookie);
            try enc.writeVec(u16, c);
            try enc.endExtension(c_ext);
        }
    }

    if (offer_tls12) {
        // ec_point_formats: uncompressed (0)
        const epf = try enc.beginExtension(.ec_point_formats);
        try enc.writeVec(u8, &.{0});
        try enc.endExtension(epf);

        // extended_master_secret (RFC 7627)
        const ems = try enc.beginExtension(.extended_master_secret);
        try enc.endExtension(ems);

        // renegotiation_info (RFC 5746): empty renegotiated_connection
        const ri = try enc.beginExtension(.renegotiation_info);
        try enc.writeByte(0);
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

fn parseServerHello(body: []const u8) !ParsedServerHello {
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

    if (!dec.isEmpty()) {
        var exts = try dec.subDecoder(u16);
        try dec.expectEmpty();

        while (!exts.isEmpty()) {
            const ext_type = try exts.readEnum(wire.ExtensionType);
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
                    out.cookie = try ext_dec.readVec(u16);
                    try ext_dec.expectEmpty();
                },
                .extended_master_secret => {
                    try ext_dec.expectEmpty();
                    out.extended_master_secret = true;
                },
                .renegotiation_info => {
                    const info_len = try ext_dec.readByte();
                    if (info_len != 0) return error.TlsIllegalParameter;
                    try ext_dec.expectEmpty();
                },
                .alpn => {
                    var list = try ext_dec.subDecoder(u16);
                    try ext_dec.expectEmpty();
                    out.alpn = try list.readVec(u8);
                    try list.expectEmpty();
                },
                .ec_point_formats, .server_name => {},
                else => {},
            }
        }
    }
    return out;
}

fn parseEncryptedExtensions(body: []const u8, offered_alpn: []const []const u8) !?[]const u8 {
    var dec = wire.Decoder.init(body);
    var exts = try dec.subDecoder(u16);
    try dec.expectEmpty();

    var selected_alpn: ?[]const u8 = null;
    while (!exts.isEmpty()) {
        const ext_type = try exts.readEnum(wire.ExtensionType);
        var ext_dec = try exts.subDecoder(u16);
        switch (ext_type) {
            .server_name => try ext_dec.expectEmpty(),
            .supported_groups => {},
            .alpn => {
                var list = try ext_dec.subDecoder(u16);
                try ext_dec.expectEmpty();
                const proto = try list.readVec(u8);
                try list.expectEmpty();
                if (!containsAlpn(offered_alpn, proto)) return error.TlsIllegalParameter;
                selected_alpn = proto;
            },
            // Extensions forbidden in EncryptedExtensions (RFC 8446 §4.2).
            .key_share, .supported_versions, .pre_shared_key, .cookie, .psk_key_exchange_modes => {
                return error.TlsIllegalParameter;
            },
            else => {},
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

    var has_sig_algs = false;
    var compatible = false;
    const wanted_scheme = if (auth) |a| a.key.signatureScheme() else null;

    while (!exts.isEmpty()) {
        const ext_type = try exts.readEnum(wire.ExtensionType);
        var ext_dec = try exts.subDecoder(u16);
        switch (ext_type) {
            .signature_algorithms => {
                has_sig_algs = true;
                var list = try ext_dec.subDecoder(u16);
                try ext_dec.expectEmpty();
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

pub fn sendTls13Certificate(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    pair: *const cert.CertKeyPair,
) !void {
    var buf: [32 * 1024]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.certificate);
    try enc.writeByte(0); // certificate_request_context (empty)
    const list = try enc.beginVec(u24);
    for (0..pair.certCount()) |i| {
        try enc.writeVec(u24, pair.certAt(i));
        try enc.writeInt(u16, 0); // empty certificate extensions
    }
    try enc.endVec(u24, list);
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
}

fn sendTls12Certificate(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    pair: *const cert.CertKeyPair,
) !void {
    var buf: [32 * 1024]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.certificate);
    const list = try enc.beginVec(u24);
    for (0..pair.certCount()) |i| {
        try enc.writeVec(u24, pair.certAt(i));
    }
    try enc.endVec(u24, list);
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
}

pub fn sendTls13CertificateVerify(
    stream: *HandshakeStream,
    transcript: *crypto.Transcript,
    key: cert.PrivateKey,
    algo: wire.HashAlgo,
    side: crypto.Side,
    rng: std.Random,
) !void {
    const content = crypto.CertVerifyContent.build(side, transcript.peek(algo));
    const sig = try key.sign(content.slice(), rng);

    var buf: [128]u8 = undefined;
    var enc = wire.Encoder.init(&buf);
    const hs = try enc.beginHandshake(.certificate_verify);
    try enc.writeEnum(key.signatureScheme());
    try enc.writeVec(u16, sig.slice());
    try enc.endHandshake(hs);

    transcript.update(enc.written());
    try stream.writeHandshake(enc.written());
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
