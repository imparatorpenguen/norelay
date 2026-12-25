#define _POSIX_C_SOURCE 200809L

#include "crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------- Endianness & Bit Helpers ---------------- */

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t rotl32(uint32_t x, unsigned int n) {
    return (x << n) | (x >> (32U - n));
}

static inline uint32_t load32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void store64_be(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

/* ---------------- Memory & Random Utilities ---------------- */

void secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

int ct_memcmp(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff != 0 ? 1 : 0;
}

int crypto_random_bytes(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

/* ---------------- Hex & PSK File Helpers ---------------- */

void crypto_hex_encode(const uint8_t *in, size_t in_len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < in_len; i++) {
        out[2 * i]     = digits[(in[i] >> 4) & 0x0f];
        out[2 * i + 1] = digits[in[i] & 0x0f];
    }
    out[2 * in_len] = '\0';
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int crypto_hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int crypto_gen_psk_file(const char *path) {
    uint8_t key[CRYPTO_KEY_LEN];
    char hex[CRYPTO_KEY_LEN * 2 + 2];

    if (crypto_random_bytes(key, sizeof(key)) != 0) {
        return -1;
    }
    crypto_hex_encode(key, sizeof(key), hex);
    hex[CRYPTO_KEY_LEN * 2] = '\n';
    hex[CRYPTO_KEY_LEN * 2 + 1] = '\0';

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        secure_zero(key, sizeof(key));
        secure_zero(hex, sizeof(hex));
        return -1;
    }
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        secure_zero(key, sizeof(key));
        secure_zero(hex, sizeof(hex));
        return -1;
    }

    size_t to_write = CRYPTO_KEY_LEN * 2 + 1;
    size_t written = 0;
    while (written < to_write) {
        ssize_t n = write(fd, hex + written, to_write - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            secure_zero(key, sizeof(key));
            secure_zero(hex, sizeof(hex));
            return -1;
        }
        written += (size_t)n;
    }

    close(fd);
    secure_zero(key, sizeof(key));
    secure_zero(hex, sizeof(hex));
    return 0;
}

int crypto_load_psk_file(const char *path, uint8_t psk[CRYPTO_KEY_LEN]) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    char buf[128];
    size_t total = 0;
    while (total < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            secure_zero(buf, sizeof(buf));
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';

    /* Trim leading/trailing whitespace */
    size_t start = 0;
    while (start < total && (buf[start] == ' ' || buf[start] == '\t' ||
                             buf[start] == '\r' || buf[start] == '\n')) {
        start++;
    }
    size_t end = total;
    while (end > start && (buf[end - 1] == ' ' || buf[end - 1] == '\t' ||
                           buf[end - 1] == '\r' || buf[end - 1] == '\n')) {
        end--;
    }

    if (end - start != CRYPTO_KEY_LEN * 2) {
        secure_zero(buf, sizeof(buf));
        return -1;
    }

    int rc = crypto_hex_decode(buf + start, psk, CRYPTO_KEY_LEN);
    secure_zero(buf, sizeof(buf));
    return rc;
}

/* ---------------- SHA-256 (FIPS 180-4) ---------------- */

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = load32_be(block + i * 4);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19)  ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void sha256_init(sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitlen = 0;
    ctx->buf_len = 0;
}

void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0) return;
    ctx->bitlen += (uint64_t)len * 8U;

    size_t offset = 0;
    if (ctx->buf_len > 0) {
        size_t take = 64 - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }

    while (offset + 64 <= len) {
        sha256_transform(ctx, data + offset);
        offset += 64;
    }

    if (offset < len) {
        size_t rem = len - offset;
        memcpy(ctx->buf, data + offset, rem);
        ctx->buf_len = rem;
    }
}

void sha256_final(sha256_ctx_t *ctx, uint8_t out[CRYPTO_SHA256_LEN]) {
    size_t i = ctx->buf_len;
    ctx->buf[i++] = 0x80;

    if (i > 56) {
        memset(ctx->buf + i, 0, 64 - i);
        sha256_transform(ctx, ctx->buf);
        i = 0;
    }
    memset(ctx->buf + i, 0, 56 - i);
    store64_be(ctx->buf + 56, ctx->bitlen);
    sha256_transform(ctx, ctx->buf);

    for (int j = 0; j < 8; j++) {
        store32_be(out + j * 4, ctx->state[j]);
    }
    secure_zero(ctx, sizeof(*ctx));
}

void sha256(const uint8_t *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

int sha256_file(const char *path, uint8_t out[CRYPTO_SHA256_LEN], uint64_t *out_size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    sha256_ctx_t ctx;
    sha256_init(&ctx);
    uint8_t buf[16384];
    uint64_t total = 0;

    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        sha256_update(&ctx, buf, (size_t)n);
        total += (uint64_t)n;
    }

    close(fd);
    sha256_final(&ctx, out);
    if (out_size) {
        *out_size = total;
    }
    return 0;
}

/* ---------------- HMAC-SHA256 (RFC 2104) ---------------- */

void hmac_sha256_parts(const uint8_t *key, size_t key_len,
                       const uint8_t *d1, size_t l1,
                       const uint8_t *d2, size_t l2,
                       uint8_t out[CRYPTO_SHA256_LEN]) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[CRYPTO_SHA256_LEN];

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        sha256(key, key_len, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
    }

    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64);
    if (d1 && l1 > 0) sha256_update(&ctx, d1, l1);
    if (d2 && l2 > 0) sha256_update(&ctx, d2, l2);
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64);
    sha256_update(&ctx, inner, CRYPTO_SHA256_LEN);
    sha256_final(&ctx, out);

    secure_zero(k_block, sizeof(k_block));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    secure_zero(inner, sizeof(inner));
}

void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t out[CRYPTO_SHA256_LEN]) {
    hmac_sha256_parts(key, key_len, data, data_len, NULL, 0, out);
}

/* ---------------- HKDF-SHA256 (RFC 5869) ---------------- */

void hkdf_sha256_extract(const uint8_t *salt, size_t salt_len,
                         const uint8_t *ikm, size_t ikm_len,
                         uint8_t prk[CRYPTO_SHA256_LEN]) {
    static const uint8_t zeros[CRYPTO_SHA256_LEN] = {0};
    if (!salt || salt_len == 0) {
        hmac_sha256(zeros, sizeof(zeros), ikm, ikm_len, prk);
    } else {
        hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    }
}

int hkdf_sha256_expand(const uint8_t prk[CRYPTO_SHA256_LEN],
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len) {
    if (okm_len > 255U * CRYPTO_SHA256_LEN) {
        return -1;
    }
    if (okm_len == 0) {
        return 0;
    }

    uint8_t t[CRYPTO_SHA256_LEN];
    size_t t_len = 0;
    size_t pos = 0;
    uint8_t counter = 1;

    while (pos < okm_len) {
        uint8_t k_block[64];
        uint8_t ipad[64];
        uint8_t opad[64];
        uint8_t inner[CRYPTO_SHA256_LEN];

        memset(k_block, 0, sizeof(k_block));
        memcpy(k_block, prk, CRYPTO_SHA256_LEN);
        for (size_t i = 0; i < 64; i++) {
            ipad[i] = (uint8_t)(k_block[i] ^ 0x36U);
            opad[i] = (uint8_t)(k_block[i] ^ 0x5cU);
        }

        sha256_ctx_t ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, ipad, 64);
        if (t_len > 0) sha256_update(&ctx, t, t_len);
        if (info && info_len > 0) sha256_update(&ctx, info, info_len);
        sha256_update(&ctx, &counter, 1);
        sha256_final(&ctx, inner);

        sha256_init(&ctx);
        sha256_update(&ctx, opad, 64);
        sha256_update(&ctx, inner, CRYPTO_SHA256_LEN);
        sha256_final(&ctx, t);
        t_len = CRYPTO_SHA256_LEN;

        size_t copy = okm_len - pos;
        if (copy > CRYPTO_SHA256_LEN) copy = CRYPTO_SHA256_LEN;
        memcpy(okm + pos, t, copy);
        pos += copy;
        counter++;

        secure_zero(k_block, sizeof(k_block));
        secure_zero(ipad, sizeof(ipad));
        secure_zero(opad, sizeof(opad));
        secure_zero(inner, sizeof(inner));
    }

    secure_zero(t, sizeof(t));
    return 0;
}

int hkdf_sha256(const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len) {
    uint8_t prk[CRYPTO_SHA256_LEN];
    hkdf_sha256_extract(salt, salt_len, ikm, ikm_len, prk);
    int rc = hkdf_sha256_expand(prk, info, info_len, okm, okm_len);
    secure_zero(prk, sizeof(prk));
    return rc;
}

/* ---------------- ChaCha20 (RFC 8439) ---------------- */

#define CHACHA_QR(a, b, c, d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

static void chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                           uint32_t counter, uint8_t out[64]) {
    uint32_t state[16];
    uint32_t x[16];

    state[0]  = 0x61707865U;
    state[1]  = 0x3320646eU;
    state[2]  = 0x79622d32U;
    state[3]  = 0x6b206574U;
    state[4]  = load32_le(key + 0);
    state[5]  = load32_le(key + 4);
    state[6]  = load32_le(key + 8);
    state[7]  = load32_le(key + 12);
    state[8]  = load32_le(key + 16);
    state[9]  = load32_le(key + 20);
    state[10] = load32_le(key + 24);
    state[11] = load32_le(key + 28);
    state[12] = counter;
    state[13] = load32_le(nonce + 0);
    state[14] = load32_le(nonce + 4);
    state[15] = load32_le(nonce + 8);

    memcpy(x, state, sizeof(state));

    for (int i = 0; i < 10; i++) {
        /* Column rounds */
        CHACHA_QR(x[0], x[4], x[8],  x[12]);
        CHACHA_QR(x[1], x[5], x[9],  x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        /* Diagonal rounds */
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8],  x[13]);
        CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }

    for (int i = 0; i < 16; i++) {
        store32_le(out + i * 4, x[i] + state[i]);
    }

    secure_zero(state, sizeof(state));
    secure_zero(x, sizeof(x));
}

void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                  uint32_t counter, const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t block[64];
    size_t offset = 0;

    while (offset < len) {
        chacha20_block(key, nonce, counter++, block);
        size_t chunk = len - offset;
        if (chunk > 64) chunk = 64;
        for (size_t i = 0; i < chunk; i++) {
            out[offset + i] = (uint8_t)(in[offset + i] ^ block[i]);
        }
        offset += chunk;
    }

    secure_zero(block, sizeof(block));
}

/* ---------------- Poly1305 (RFC 8439, 5x26-bit limbs) ---------------- */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buf[16];
    size_t   buf_len;
} poly1305_ctx_t;

static void poly1305_init(poly1305_ctx_t *st, const uint8_t key[32]) {
    /* r &= 0x0ffffffc0ffffffc0ffffffc0fffffff */
    st->r[0] = (load32_le(key + 0)       ) & 0x3ffffffU;
    st->r[1] = (load32_le(key + 3)  >> 2 ) & 0x3ffff03U;
    st->r[2] = (load32_le(key + 6)  >> 4 ) & 0x3ffc0ffU;
    st->r[3] = (load32_le(key + 9)  >> 6 ) & 0x3f03fffU;
    st->r[4] = (load32_le(key + 12) >> 8 ) & 0x00fffffU;

    st->h[0] = 0;
    st->h[1] = 0;
    st->h[2] = 0;
    st->h[3] = 0;
    st->h[4] = 0;

    st->pad[0] = load32_le(key + 16);
    st->pad[1] = load32_le(key + 20);
    st->pad[2] = load32_le(key + 24);
    st->pad[3] = load32_le(key + 28);

    st->buf_len = 0;
}

static void poly1305_blocks(poly1305_ctx_t *st, const uint8_t *m, size_t bytes, int is_final) {
    const uint32_t hibit = is_final ? 0U : (1U << 24);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16) {
        h0 += (load32_le(m + 0)       ) & 0x3ffffffU;
        h1 += (load32_le(m + 3)  >> 2 ) & 0x3ffffffU;
        h2 += (load32_le(m + 6)  >> 4 ) & 0x3ffffffU;
        h3 += (load32_le(m + 9)  >> 6 ) & 0x3ffffffU;
        h4 += (load32_le(m + 12) >> 8 ) | hibit;

        uint64_t d0 = ((uint64_t)h0 * r0) + ((uint64_t)h1 * s4) + ((uint64_t)h2 * s3) + ((uint64_t)h3 * s2) + ((uint64_t)h4 * s1);
        uint64_t d1 = ((uint64_t)h0 * r1) + ((uint64_t)h1 * r0) + ((uint64_t)h2 * s4) + ((uint64_t)h3 * s3) + ((uint64_t)h4 * s2);
        uint64_t d2 = ((uint64_t)h0 * r2) + ((uint64_t)h1 * r1) + ((uint64_t)h2 * r0) + ((uint64_t)h3 * s4) + ((uint64_t)h4 * s3);
        uint64_t d3 = ((uint64_t)h0 * r3) + ((uint64_t)h1 * r2) + ((uint64_t)h2 * r1) + ((uint64_t)h3 * r0) + ((uint64_t)h4 * s4);
        uint64_t d4 = ((uint64_t)h0 * r4) + ((uint64_t)h1 * r3) + ((uint64_t)h2 * r2) + ((uint64_t)h3 * r1) + ((uint64_t)h4 * r0);

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffU;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffU;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffU;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffU;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffU;
        h0 += c * 5U; c = h0 >> 26; h0 &= 0x3ffffffU;
        h1 += c;

        m += 16;
        bytes -= 16;
    }

    st->h[0] = h0;
    st->h[1] = h1;
    st->h[2] = h2;
    st->h[3] = h3;
    st->h[4] = h4;
}

static void poly1305_update(poly1305_ctx_t *st, const uint8_t *m, size_t bytes) {
    if (bytes == 0) return;

    if (st->buf_len > 0) {
        size_t want = 16 - st->buf_len;
        if (want > bytes) want = bytes;
        memcpy(st->buf + st->buf_len, m, want);
        st->buf_len += want;
        m += want;
        bytes -= want;
        if (st->buf_len == 16) {
            poly1305_blocks(st, st->buf, 16, 0);
            st->buf_len = 0;
        }
    }

    if (bytes >= 16) {
        size_t full = bytes & ~(size_t)15;
        poly1305_blocks(st, m, full, 0);
        m += full;
        bytes -= full;
    }

    if (bytes > 0) {
        memcpy(st->buf, m, bytes);
        st->buf_len = bytes;
    }
}

static void poly1305_finish(poly1305_ctx_t *st, uint8_t mac[16]) {
    if (st->buf_len > 0) {
        st->buf[st->buf_len] = 1;
        for (size_t i = st->buf_len + 1; i < 16; i++) {
            st->buf[i] = 0;
        }
        poly1305_blocks(st, st->buf, 16, 1);
    }

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;

    c = h1 >> 26; h1 &= 0x3ffffffU;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffU;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffU;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffU;
    h0 += c * 5U; c = h0 >> 26; h0 &= 0x3ffffffU;
    h1 += c;

    /* Compute h + -p */
    uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x3ffffffU;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffU;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffU;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffU;
    uint32_t g4 = h4 + c - (1U << 26);

    /* Select h if h < p, or g if h >= p */
    uint32_t mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* h = h % (2^128) */
    h0 = ((h0      ) | (h1 << 26)) & 0xffffffffU;
    h1 = ((h1 >>  6) | (h2 << 20)) & 0xffffffffU;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffU;
    h3 = ((h3 >> 18) | (h4 <<  8)) & 0xffffffffU;

    /* mac = (h + pad) % (2^128) */
    uint64_t f;
    f = (uint64_t)h0 + st->pad[0];                h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32);    h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32);    h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32);    h3 = (uint32_t)f;

    store32_le(mac + 0,  h0);
    store32_le(mac + 4,  h1);
    store32_le(mac + 8,  h2);
    store32_le(mac + 12, h3);

    secure_zero(st, sizeof(*st));
}

void poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len,
                  uint8_t tag[16]) {
    poly1305_ctx_t st;
    poly1305_init(&st, key);
    poly1305_update(&st, msg, len);
    poly1305_finish(&st, tag);
}

/* ---------------- ChaCha20-Poly1305 AEAD (RFC 8439) ---------------- */

static void aead_compute_tag(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len,
                             uint8_t tag[16]) {
    static const uint8_t zeros[16] = {0};
    uint8_t otk[64];
    uint8_t lens[16];

    chacha20_block(key, nonce, 0, otk);

    poly1305_ctx_t st;
    poly1305_init(&st, otk);

    if (aad && aad_len > 0) {
        poly1305_update(&st, aad, aad_len);
        size_t pad = (16 - (aad_len % 16)) % 16;
        if (pad > 0) poly1305_update(&st, zeros, pad);
    }

    if (ct && ct_len > 0) {
        poly1305_update(&st, ct, ct_len);
        size_t pad = (16 - (ct_len % 16)) % 16;
        if (pad > 0) poly1305_update(&st, zeros, pad);
    }

    store64_le(lens + 0, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly1305_update(&st, lens, 16);

    poly1305_finish(&st, tag);
    secure_zero(otk, sizeof(otk));
}

void chacha20_poly1305_encrypt(const uint8_t key[32],
                               const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]) {
    if (pt_len > 0) {
        chacha20_xor(key, nonce, 1, pt, ct, pt_len);
    }
    aead_compute_tag(key, nonce, aad, aad_len, ct, pt_len, tag);
}

int chacha20_poly1305_decrypt(const uint8_t key[32],
                              const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *ct, size_t ct_len,
                              const uint8_t tag[16], uint8_t *pt) {
    uint8_t expected[16];
    aead_compute_tag(key, nonce, aad, aad_len, ct, ct_len, expected);
    int diff = ct_memcmp(expected, tag, 16);
    secure_zero(expected, sizeof(expected));
    if (diff != 0) {
        return -1;
    }
    if (ct_len > 0) {
        chacha20_xor(key, nonce, 1, ct, pt, ct_len);
    }
    return 0;
}

/* ---------------- Session Key Derivation & Nonce ---------------- */

void crypto_make_aead_nonce(uint64_t pkt_nonce, uint8_t out[CRYPTO_AEAD_NONCE_LEN]) {
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    out[3] = 0;
    store64_be(out + 4, pkt_nonce);
}

int crypto_derive_session_keys(const uint8_t psk[CRYPTO_KEY_LEN],
                               const uint8_t local_nonce[CRYPTO_NONCE_LEN],
                               const uint8_t peer_nonce[CRYPTO_NONCE_LEN],
                               uint8_t tx_key[CRYPTO_KEY_LEN],
                               uint8_t rx_key[CRYPTO_KEY_LEN],
                               bool *is_initiator) {
    int cmp = memcmp(local_nonce, peer_nonce, CRYPTO_NONCE_LEN);
    if (cmp == 0) {
        return -1;
    }

    uint8_t salt[CRYPTO_NONCE_LEN * 2];
    bool initiator = (cmp < 0);
    if (initiator) {
        memcpy(salt, local_nonce, CRYPTO_NONCE_LEN);
        memcpy(salt + CRYPTO_NONCE_LEN, peer_nonce, CRYPTO_NONCE_LEN);
    } else {
        memcpy(salt, peer_nonce, CRYPTO_NONCE_LEN);
        memcpy(salt + CRYPTO_NONCE_LEN, local_nonce, CRYPTO_NONCE_LEN);
    }

    static const uint8_t info[] = "norelay-v1";
    uint8_t okm[CRYPTO_KEY_LEN * 2];
    int rc = hkdf_sha256(salt, sizeof(salt),
                         psk, CRYPTO_KEY_LEN,
                         info, sizeof(info) - 1,
                         okm, sizeof(okm));
    if (rc == 0) {
        if (initiator) {
            memcpy(tx_key, okm, CRYPTO_KEY_LEN);
            memcpy(rx_key, okm + CRYPTO_KEY_LEN, CRYPTO_KEY_LEN);
        } else {
            memcpy(tx_key, okm + CRYPTO_KEY_LEN, CRYPTO_KEY_LEN);
            memcpy(rx_key, okm, CRYPTO_KEY_LEN);
        }
        if (is_initiator) {
            *is_initiator = initiator;
        }
    }

    secure_zero(salt, sizeof(salt));
    secure_zero(okm, sizeof(okm));
    return rc;
}

/* ---------------- 64-bit Sliding Replay Window ---------------- */

void replay_window_init(replay_window_t *w) {
    w->max_nonce = 0;
    w->bitmap = 0;
}

bool replay_window_check(const replay_window_t *w, uint64_t nonce) {
    if (nonce == 0) {
        return false;
    }
    if (nonce > w->max_nonce) {
        return true;
    }
    uint64_t diff = w->max_nonce - nonce;
    if (diff >= 64) {
        return false;
    }
    return ((w->bitmap >> diff) & 1ULL) == 0;
}

void replay_window_accept(replay_window_t *w, uint64_t nonce) {
    if (nonce == 0) {
        return;
    }
    if (nonce > w->max_nonce) {
        uint64_t shift = nonce - w->max_nonce;
        if (shift >= 64) {
            w->bitmap = 1ULL;
        } else {
            w->bitmap = (w->bitmap << shift) | 1ULL;
        }
        w->max_nonce = nonce;
    } else {
        uint64_t diff = w->max_nonce - nonce;
        if (diff < 64) {
            w->bitmap |= (1ULL << diff);
        }
    }
}
