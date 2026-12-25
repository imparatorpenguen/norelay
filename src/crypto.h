#ifndef NORELAY_CRYPTO_H
#define NORELAY_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CRYPTO_KEY_LEN       32
#define CRYPTO_SHA256_LEN    32
#define CRYPTO_NONCE_LEN     24
#define CRYPTO_AEAD_NONCE_LEN 12
#define CRYPTO_TAG_LEN       16

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buf_len;
} sha256_ctx_t;

typedef struct {
    uint64_t max_nonce;
    uint64_t bitmap;
} replay_window_t;

/* Memory & constant-time utilities */
void secure_zero(void *ptr, size_t len);
int  ct_memcmp(const void *a, const void *b, size_t len);

/* Cryptographically secure random bytes (/dev/urandom) */
int  crypto_random_bytes(uint8_t *buf, size_t len);

/* Hex encoding/decoding */
void crypto_hex_encode(const uint8_t *in, size_t in_len, char *out);
int  crypto_hex_decode(const char *hex, uint8_t *out, size_t out_len);

/* PSK file helpers */
int  crypto_gen_psk_file(const char *path);
int  crypto_load_psk_file(const char *path, uint8_t psk[CRYPTO_KEY_LEN]);

/* SHA-256 */
void sha256_init(sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx_t *ctx, uint8_t out[CRYPTO_SHA256_LEN]);
void sha256(const uint8_t *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN]);
int  sha256_file(const char *path, uint8_t out[CRYPTO_SHA256_LEN], uint64_t *out_size);

/* HMAC-SHA256 */
void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t out[CRYPTO_SHA256_LEN]);
void hmac_sha256_parts(const uint8_t *key, size_t key_len,
                       const uint8_t *d1, size_t l1,
                       const uint8_t *d2, size_t l2,
                       uint8_t out[CRYPTO_SHA256_LEN]);

/* HKDF-SHA256 (RFC 5869) */
void hkdf_sha256_extract(const uint8_t *salt, size_t salt_len,
                         const uint8_t *ikm, size_t ikm_len,
                         uint8_t prk[CRYPTO_SHA256_LEN]);
int  hkdf_sha256_expand(const uint8_t prk[CRYPTO_SHA256_LEN],
                        const uint8_t *info, size_t info_len,
                        uint8_t *okm, size_t okm_len);
int  hkdf_sha256(const uint8_t *salt, size_t salt_len,
                 const uint8_t *ikm, size_t ikm_len,
                 const uint8_t *info, size_t info_len,
                 uint8_t *okm, size_t okm_len);

/* ChaCha20 & Poly1305 & AEAD (RFC 8439) */
void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                  uint32_t counter, const uint8_t *in, uint8_t *out, size_t len);
void poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len,
                  uint8_t tag[16]);

void chacha20_poly1305_encrypt(const uint8_t key[32],
                               const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]);
int  chacha20_poly1305_decrypt(const uint8_t key[32],
                               const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[16], uint8_t *pt);

/* Build 12-byte AEAD nonce = 4 zero bytes || big-endian pkt_nonce */
void crypto_make_aead_nonce(uint64_t pkt_nonce, uint8_t out[CRYPTO_AEAD_NONCE_LEN]);

/* Deterministic session key derivation from PSK + both 24-byte nonces */
int  crypto_derive_session_keys(const uint8_t psk[CRYPTO_KEY_LEN],
                                const uint8_t local_nonce[CRYPTO_NONCE_LEN],
                                const uint8_t peer_nonce[CRYPTO_NONCE_LEN],
                                uint8_t tx_key[CRYPTO_KEY_LEN],
                                uint8_t rx_key[CRYPTO_KEY_LEN],
                                bool *is_initiator);

/* 64-bit sliding replay window */
void replay_window_init(replay_window_t *w);
bool replay_window_check(const replay_window_t *w, uint64_t nonce);
void replay_window_accept(replay_window_t *w, uint64_t nonce);

#endif /* NORELAY_CRYPTO_H */
