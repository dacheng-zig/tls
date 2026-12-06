//! Official IETF RFC 8448 §3 (Simple 1-RTT TLS 1.3 Handshake) test vectors.
//!
//! Independently verifies Transcript, X25519 key exchange, HKDF-Expand-Label,
//! KeySchedule (early -> handshake -> master -> traffic secrets), Finished MAC,
//! TrafficCipher key/IV derivation, and AEAD record encryption/decryption
//! byte-for-byte against RFC 8448.

const std = @import("std");
const tls = @import("tls");
const wire = tls.wire;
const crypto = tls.crypto;

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    return comptime blk: {
        var out: [s.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, s) catch @compileError("invalid hex");
        break :blk out;
    };
}

test "RFC 8448 §3 full TLS 1.3 key schedule, Finished MAC, and record encryption" {
    // ClientHello (196 bytes) and ServerHello (90 bytes) from RFC 8448 §3.
    const client_hello = hex(
        "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef" ++
            "6283024dece7000006130113031302010000910000000b000900000673657276" ++
            "6572ff01000100000a00140012001d0017001800190100010101020103010400" ++
            "230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e" ++
            "51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603" ++
            "020308040805080604010501060102010402050206020202002d00020101001c" ++
            "00024001",
    );
    const server_hello = hex(
        "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155" ++
            "772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdb" ++
            "f7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304",
    );

    // 1. Verify X25519 ECDHE shared secret.
    const cli_priv = hex("49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005");
    const srv_pub = hex("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f");
    const expected_shared = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    const actual_shared = try std.crypto.dh.X25519.scalarmult(cli_priv, srv_pub);
    try std.testing.expectEqualSlices(u8, &expected_shared, &actual_shared);

    // 2. Verify Transcript-Hash(ClientHello || ServerHello).
    var transcript = crypto.Transcript.init();
    transcript.update(&client_hello);
    transcript.update(&server_hello);
    const hello_hash = transcript.peek(.sha256);
    const expected_hello_hash = hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
    try std.testing.expectEqualSlices(u8, &expected_hello_hash, hello_hash.slice());

    // 3. Verify Early Secret -> Handshake Secret -> Handshake Traffic Secrets.
    var ks = crypto.KeySchedule.init(.sha256);
    defer ks.deinit();
    const expected_early = hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
    try std.testing.expectEqualSlices(u8, &expected_early, ks.secret.slice());

    var hs_secrets = ks.deriveHandshakeTraffic(&actual_shared, hello_hash);
    defer hs_secrets.deinit();
    const expected_hs_secret = hex("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac");
    const expected_c_hs = hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
    const expected_s_hs = hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
    try std.testing.expectEqualSlices(u8, &expected_hs_secret, ks.secret.slice());
    try std.testing.expectEqualSlices(u8, &expected_c_hs, hs_secrets.client.slice());
    try std.testing.expectEqualSlices(u8, &expected_s_hs, hs_secrets.server.slice());

    // 4. Verify Server Handshake write TrafficCipher key & IV.
    var s_hs_cipher = crypto.TrafficCipher.fromTls13Secret(.TLS_AES_128_GCM_SHA256, hs_secrets.server);
    defer s_hs_cipher.deinit();
    const expected_s_hs_key = hex("3fce516009c21727d0f2e4e86ee403bc");
    const expected_s_hs_iv = hex("5d313eb2671276ee13000b30");
    try std.testing.expectEqualSlices(u8, &expected_s_hs_key, &s_hs_cipher.tls13_aes128_gcm.key);
    try std.testing.expectEqualSlices(u8, &expected_s_hs_iv, &s_hs_cipher.tls13_aes128_gcm.iv);

    // 5. Verify Server Finished key.
    var s_fin_key = crypto.KeySchedule.finishedKey(.sha256, hs_secrets.server.slice());
    defer s_fin_key.zero();
    const expected_s_fin_key = hex("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8");
    try std.testing.expectEqualSlices(u8, &expected_s_fin_key, s_fin_key.slice());

    // 6. Verify Master Secret and Application Traffic Secrets using RFC 8448's CH..ServerFinished hash.
    const sf_hash = crypto.HashBuf.fromSlice(&hex("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13"));
    var app_secrets = ks.deriveAppTraffic(sf_hash);
    defer app_secrets.deinit();

    const expected_master = hex("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919");
    const expected_c_ap = hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
    const expected_s_ap = hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643");
    try std.testing.expectEqualSlices(u8, &expected_master, ks.secret.slice());
    try std.testing.expectEqualSlices(u8, &expected_c_ap, app_secrets.client.slice());
    try std.testing.expectEqualSlices(u8, &expected_s_ap, app_secrets.server.slice());

    // 7. Verify Client Finished MAC and exact encrypted 58-byte TLS 1.3 Finished record!
    const cli_fin_vd = crypto.KeySchedule.finishedVerifyData(.sha256, hs_secrets.client.slice(), sf_hash);
    const expected_cli_fin = hex("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
    try std.testing.expectEqualSlices(u8, &expected_cli_fin, cli_fin_vd.slice());

    var c_hs_cipher = crypto.TrafficCipher.fromTls13Secret(.TLS_AES_128_GCM_SHA256, hs_secrets.client);
    defer c_hs_cipher.deinit();

    var fin_msg: [36]u8 = undefined;
    fin_msg[0..4].* = .{ 0x14, 0x00, 0x00, 0x20 };
    fin_msg[4..36].* = cli_fin_vd.buf[0..32].*;

    var rec_buf: [58]u8 = undefined;
    const total = c_hs_cipher.encryptRecord(0, .handshake, &fin_msg, &rec_buf);
    try std.testing.expectEqual(@as(usize, 58), total);

    const expected_fin_record = hex(
        "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc" ++
            "44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546",
    );
    try std.testing.expectEqualSlices(u8, &expected_fin_record, &rec_buf);

    // Decrypt the official RFC 8448 record in place and confirm exact recovery.
    const hdr = wire.RecordHeader.parse(rec_buf[0..5].*);
    const dec = try c_hs_cipher.decryptRecordInPlace(0, hdr, rec_buf[0..5].*, rec_buf[5..]);
    try std.testing.expectEqual(wire.ContentType.handshake, dec.content_type);
    try std.testing.expectEqualSlices(u8, &fin_msg, dec.plaintext);

    // 8. Verify Client Application Traffic write key & IV.
    var c_ap_cipher = crypto.TrafficCipher.fromTls13Secret(.TLS_AES_128_GCM_SHA256, app_secrets.client);
    defer c_ap_cipher.deinit();
    const expected_c_ap_key = hex("17422dda596ed5d9acd890e3c63f5051");
    const expected_c_ap_iv = hex("5b78923dee08579033e523d9");
    try std.testing.expectEqualSlices(u8, &expected_c_ap_key, &c_ap_cipher.tls13_aes128_gcm.key);
    try std.testing.expectEqualSlices(u8, &expected_c_ap_iv, &c_ap_cipher.tls13_aes128_gcm.iv);
}
