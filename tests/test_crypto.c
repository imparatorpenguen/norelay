#include "crypto.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len) {
    int rc = crypto_hex_decode(hex, out, len);
    if (rc != 0) {
        fprintf(stderr, "hex_to_bytes failed for %s\n", hex);
        exit(1);
    }
}

static void assert_eq(const char *name, const uint8_t *got, const uint8_t *exp, size_t len) {
    if (memcmp(got, exp, len) != 0) {
        char got_hex[512];
        char exp_hex[512];
        size_t show = len < 200 ? len : 200;
        crypto_hex_encode(got, show, got_hex);
        crypto_hex_encode(exp, show, exp_hex);
        fprintf(stderr, "FAIL: %s\n  got: %s\n  exp: %s\n", name, got_hex, exp_hex);
        exit(1);
    }
    printf("PASS: %s\n", name);
}

static void test_sha256_vectors(void) {
    uint8_t digest[32], expected[32];

    /* FIPS 180-4 / NIST empty string */
    sha256((const uint8_t *)"", 0, digest);
    hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", expected, 32);
    assert_eq("SHA-256 empty", digest, expected, 32);

    /* "abc" */
    sha256((const uint8_t *)"abc", 3, digest);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", expected, 32);
    assert_eq("SHA-256 abc", digest, expected, 32);

    /* 448-bit message ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") */
    const char *m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256((const uint8_t *)m2, strlen(m2), digest);
    hex_to_bytes("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", expected, 32);
    assert_eq("SHA-256 2-block", digest, expected, 32);

    /* Streaming test (1,000,000 'a' characters) */
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    uint8_t chunk[1000];
    memset(chunk, 'a', sizeof(chunk));
    for (int i = 0; i < 1000; i++) {
        sha256_update(&ctx, chunk, sizeof(chunk));
    }
    sha256_final(&ctx, digest);
    hex_to_bytes("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", expected, 32);
    assert_eq("SHA-256 1M 'a' streaming", digest, expected, 32);
}

static void test_hmac_sha256_vectors(void) {
    uint8_t mac[32], expected[32];

    /* RFC 4231 Test Case 1 */
    uint8_t key1[20];
    memset(key1, 0x0b, 20);
    const char *data1 = "Hi There";
    hmac_sha256(key1, sizeof(key1), (const uint8_t *)data1, strlen(data1), mac);
    hex_to_bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", expected, 32);
    assert_eq("HMAC-SHA256 RFC4231 TC1", mac, expected, 32);

    /* RFC 4231 Test Case 2 */
    const char *key2 = "Jefe";
    const char *data2 = "what do ya want for nothing?";
    hmac_sha256((const uint8_t *)key2, strlen(key2),
                (const uint8_t *)data2, strlen(data2), mac);
    hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", expected, 32);
    assert_eq("HMAC-SHA256 RFC4231 TC2", mac, expected, 32);

    /* RFC 4231 Test Case 6 (key > 64 bytes: 131 bytes of 0xaa) */
    uint8_t key6[131];
    memset(key6, 0xaa, sizeof(key6));
    const char *data6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_sha256(key6, sizeof(key6), (const uint8_t *)data6, strlen(data6), mac);
    hex_to_bytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", expected, 32);
    assert_eq("HMAC-SHA256 RFC4231 TC6 (long key)", mac, expected, 32);
}

static void test_hkdf_sha256_vectors(void) {
    /* RFC 5869 Test Case 1 */
    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
    uint8_t exp_prk[32], exp_okm[42];

    memset(ikm, 0x0b, 22);
    hex_to_bytes("000102030405060708090a0b0c", salt, 13);
    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9", info, 10);
    hex_to_bytes("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", exp_prk, 32);
    hex_to_bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                 exp_okm, 42);

    hkdf_sha256_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk);
    assert_eq("HKDF-SHA256 RFC5869 TC1 PRK", prk, exp_prk, 32);

    int rc = hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), okm, sizeof(okm));
    assert(rc == 0);
    assert_eq("HKDF-SHA256 RFC5869 TC1 OKM", okm, exp_okm, 42);

    /* RFC 5869 Test Case 3 (zero-length salt & info) */
    uint8_t exp_okm3[42];
    hex_to_bytes("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
                 exp_okm3, 42);
    rc = hkdf_sha256(NULL, 0, ikm, sizeof(ikm), NULL, 0, okm, sizeof(okm));
    assert(rc == 0);
    assert_eq("HKDF-SHA256 RFC5869 TC3 (empty salt/info)", okm, exp_okm3, 42);
}

static void test_rfc8439_chacha20(void) {
    /* RFC 8439 Section 2.4.2 */
    uint8_t key[32], nonce[12];
    hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    hex_to_bytes("000000000000004a00000000", nonce, 12);

    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t len = strlen(pt);
    assert(len == 114);

    uint8_t ct[114], exp_ct[114], dec[114];
    hex_to_bytes(
        "6e2e359a2568f98041ba0728dd0d6981"
        "e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b357"
        "1639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e"
        "52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42"
        "874d",
        exp_ct, 114);

    chacha20_xor(key, nonce, 1, (const uint8_t *)pt, ct, len);
    assert_eq("ChaCha20 RFC8439 Sec 2.4.2", ct, exp_ct, len);

    chacha20_xor(key, nonce, 1, ct, dec, len);
    assert_eq("ChaCha20 roundtrip decrypt", dec, (const uint8_t *)pt, len);
}

static void test_rfc8439_poly1305(void) {
    /* RFC 8439 Section 2.5.2 */
    uint8_t key[32], tag[16], exp_tag[16];
    hex_to_bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key, 32);
    const char *msg = "Cryptographic Forum Research Group";
    hex_to_bytes("a8061dc1305136c6c22b8baf0c0127a9", exp_tag, 16);

    poly1305_mac(key, (const uint8_t *)msg, strlen(msg), tag);
    assert_eq("Poly1305 RFC8439 Sec 2.5.2", tag, exp_tag, 16);
}

static void test_rfc8439_aead(void) {
    /* RFC 8439 Section 2.8.2 */
    uint8_t key[32], nonce[12], aad[12];
    hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, 32);
    hex_to_bytes("070000004041424344454647", nonce, 12);
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", aad, 12);

    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t pt_len = strlen(pt);
    assert(pt_len == 114);

    uint8_t ct[114], dec[114], tag[16];
    uint8_t exp_ct[114], exp_tag[16];
    hex_to_bytes(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116",
        exp_ct, 114);
    hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", exp_tag, 16);

    chacha20_poly1305_encrypt(key, nonce, aad, sizeof(aad),
                              (const uint8_t *)pt, pt_len, ct, tag);
    assert_eq("AEAD RFC8439 Sec 2.8.2 ciphertext", ct, exp_ct, pt_len);
    assert_eq("AEAD RFC8439 Sec 2.8.2 tag", tag, exp_tag, 16);

    int rc = chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec);
    assert(rc == 0);
    assert_eq("AEAD RFC8439 Sec 2.8.2 decrypt", dec, (const uint8_t *)pt, pt_len);

    /* Tamper tests */
    ct[0] ^= 0x01;
    assert(chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec) != 0);
    ct[0] ^= 0x01;

    aad[0] ^= 0x80;
    assert(chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec) != 0);
    aad[0] ^= 0x80;

    tag[15] ^= 0x01;
    assert(chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec) != 0);
    printf("PASS: AEAD tamper detection\n");
}

static void test_session_keys_and_replay(void) {
    uint8_t psk[32], n_a[24], n_b[24];
    memset(psk, 0x42, sizeof(psk));
    memset(n_a, 0x11, sizeof(n_a));
    memset(n_b, 0x22, sizeof(n_b));

    uint8_t tx_a[32], rx_a[32], tx_b[32], rx_b[32];
    bool init_a = false, init_b = false;

    assert(crypto_derive_session_keys(psk, n_a, n_b, tx_a, rx_a, &init_a) == 0);
    assert(crypto_derive_session_keys(psk, n_b, n_a, tx_b, rx_b, &init_b) == 0);
    assert(init_a == true && init_b == false);
    assert_eq("Session key A.tx == B.rx", tx_a, rx_b, 32);
    assert_eq("Session key A.rx == B.tx", rx_a, tx_b, 32);
    assert(memcmp(tx_a, rx_a, 32) != 0);

    replay_window_t w;
    replay_window_init(&w);
    assert(!replay_window_check(&w, 0));
    assert(replay_window_check(&w, 1));
    replay_window_accept(&w, 1);
    assert(!replay_window_check(&w, 1));

    assert(replay_window_check(&w, 10));
    replay_window_accept(&w, 10);
    assert(replay_window_check(&w, 5));
    replay_window_accept(&w, 5);
    assert(!replay_window_check(&w, 5));

    /* Advance beyond 64 */
    assert(replay_window_check(&w, 80));
    replay_window_accept(&w, 80);
    assert(!replay_window_check(&w, 16)); /* 80 - 16 = 64 -> too old */
    assert(replay_window_check(&w, 17));  /* 80 - 17 = 63 -> still inside window */
    replay_window_accept(&w, 17);
    assert(!replay_window_check(&w, 17));
    printf("PASS: Session key symmetry & 64-bit replay window\n");
}

int main(void) {
    test_sha256_vectors();
    test_hmac_sha256_vectors();
    test_hkdf_sha256_vectors();
    test_rfc8439_chacha20();
    test_rfc8439_poly1305();
    test_rfc8439_aead();
    test_session_keys_and_replay();
    printf("All crypto tests PASSED.\n");
    return 0;
}
