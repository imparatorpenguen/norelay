#include "proto.h"

#include <string.h>

uint16_t proto_get_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

uint32_t proto_get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

uint64_t proto_get_u64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           ((uint64_t)p[7]);
}

void proto_put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

void proto_put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

void proto_put_u64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

void proto_pack_hdr(const proto_hdr_t *hdr, uint8_t out[PROTO_HDR_LEN]) {
    proto_put_u16(out + 0, hdr->magic);
    out[2] = hdr->version;
    out[3] = hdr->type;
    proto_put_u16(out + 4, hdr->flags);
    proto_put_u16(out + 6, hdr->len);
    proto_put_u64(out + 8, hdr->pkt_nonce);
    proto_put_u32(out + 16, hdr->seq);
}

int proto_unpack_hdr(const uint8_t in[PROTO_HDR_LEN], proto_hdr_t *hdr) {
    hdr->magic     = proto_get_u16(in + 0);
    hdr->version   = in[2];
    hdr->type      = in[3];
    hdr->flags     = proto_get_u16(in + 4);
    hdr->len       = proto_get_u16(in + 6);
    hdr->pkt_nonce = proto_get_u64(in + 8);
    hdr->seq       = proto_get_u32(in + 16);

    if (hdr->magic != PROTO_MAGIC || hdr->version != PROTO_VERSION) {
        return -1;
    }
    if (hdr->type < PKT_HANDSHAKE_INIT || hdr->type > PKT_BYE) {
        return -1;
    }
    if (hdr->len > PROTO_MAX_PAYLOAD) {
        return -1;
    }
    return 0;
}

int proto_encode_handshake(uint8_t type, uint16_t flags,
                           const uint8_t local_nonce[CRYPTO_NONCE_LEN],
                           const uint8_t peer_nonce[CRYPTO_NONCE_LEN],
                           const uint8_t psk[CRYPTO_KEY_LEN],
                           uint8_t out[PROTO_HS_PKT_LEN],
                           size_t *out_len) {
    if (type != PKT_HANDSHAKE_INIT && type != PKT_HANDSHAKE_RESP) {
        return -1;
    }

    proto_hdr_t hdr;
    hdr.magic     = PROTO_MAGIC;
    hdr.version   = PROTO_VERSION;
    hdr.type      = type;
    hdr.flags     = flags;
    hdr.len       = PROTO_HS_PAYLOAD;
    hdr.pkt_nonce = 0;
    hdr.seq       = 0;

    proto_pack_hdr(&hdr, out);
    memcpy(out + PROTO_HDR_LEN, local_nonce, CRYPTO_NONCE_LEN);
    if (peer_nonce) {
        memcpy(out + PROTO_HDR_LEN + CRYPTO_NONCE_LEN, peer_nonce, CRYPTO_NONCE_LEN);
    } else {
        memset(out + PROTO_HDR_LEN + CRYPTO_NONCE_LEN, 0, CRYPTO_NONCE_LEN);
    }

    hmac_sha256(psk, CRYPTO_KEY_LEN,
                out, PROTO_HDR_LEN + PROTO_HS_PAYLOAD,
                out + PROTO_HDR_LEN + PROTO_HS_PAYLOAD);

    *out_len = PROTO_HS_PKT_LEN;
    return 0;
}

int proto_decode_handshake(const uint8_t *pkt, size_t pkt_len,
                           const uint8_t psk[CRYPTO_KEY_LEN],
                           proto_hdr_t *hdr,
                           uint8_t remote_nonce[CRYPTO_NONCE_LEN],
                           uint8_t echoed_nonce[CRYPTO_NONCE_LEN]) {
    if (pkt_len != PROTO_HS_PKT_LEN) {
        return -1;
    }
    if (proto_unpack_hdr(pkt, hdr) != 0) {
        return -1;
    }
    if ((hdr->type != PKT_HANDSHAKE_INIT && hdr->type != PKT_HANDSHAKE_RESP) ||
        hdr->len != PROTO_HS_PAYLOAD) {
        return -1;
    }

    uint8_t expected[PROTO_HMAC_LEN];
    hmac_sha256(psk, CRYPTO_KEY_LEN,
                pkt, PROTO_HDR_LEN + PROTO_HS_PAYLOAD,
                expected);
    int diff = ct_memcmp(expected, pkt + PROTO_HDR_LEN + PROTO_HS_PAYLOAD, PROTO_HMAC_LEN);
    secure_zero(expected, sizeof(expected));
    if (diff != 0) {
        return -1;
    }

    memcpy(remote_nonce, pkt + PROTO_HDR_LEN, CRYPTO_NONCE_LEN);
    memcpy(echoed_nonce, pkt + PROTO_HDR_LEN + CRYPTO_NONCE_LEN, CRYPTO_NONCE_LEN);
    return 0;
}

int proto_encrypt_packet(const proto_hdr_t *hdr,
                         const uint8_t *payload,
                         const uint8_t tx_key[CRYPTO_KEY_LEN],
                         uint8_t *out, size_t *out_len) {
    if (hdr->len > PROTO_MAX_PAYLOAD || hdr->pkt_nonce == 0) {
        return -1;
    }

    proto_pack_hdr(hdr, out);

    uint8_t aead_nonce[CRYPTO_AEAD_NONCE_LEN];
    crypto_make_aead_nonce(hdr->pkt_nonce, aead_nonce);

    chacha20_poly1305_encrypt(tx_key, aead_nonce,
                              out, PROTO_HDR_LEN,
                              payload, hdr->len,
                              out + PROTO_HDR_LEN,
                              out + PROTO_HDR_LEN + hdr->len);

    *out_len = PROTO_HDR_LEN + hdr->len + PROTO_TAG_LEN;
    return 0;
}

int proto_decrypt_packet(const uint8_t *pkt, size_t pkt_len,
                         const uint8_t rx_key[CRYPTO_KEY_LEN],
                         replay_window_t *rw,
                         proto_hdr_t *hdr,
                         uint8_t *payload_out) {
    if (pkt_len < PROTO_HDR_LEN + PROTO_TAG_LEN) {
        return -1;
    }
    if (proto_unpack_hdr(pkt, hdr) != 0) {
        return -1;
    }
    if (hdr->type == PKT_HANDSHAKE_INIT || hdr->type == PKT_HANDSHAKE_RESP) {
        return -1;
    }
    if (pkt_len != PROTO_HDR_LEN + (size_t)hdr->len + PROTO_TAG_LEN) {
        return -1;
    }
    if (rw && !replay_window_check(rw, hdr->pkt_nonce)) {
        return -1;
    }

    uint8_t aead_nonce[CRYPTO_AEAD_NONCE_LEN];
    crypto_make_aead_nonce(hdr->pkt_nonce, aead_nonce);

    int rc = chacha20_poly1305_decrypt(rx_key, aead_nonce,
                                       pkt, PROTO_HDR_LEN,
                                       pkt + PROTO_HDR_LEN, hdr->len,
                                       pkt + PROTO_HDR_LEN + hdr->len,
                                       payload_out);
    if (rc != 0) {
        return -1;
    }

    if (rw) {
        replay_window_accept(rw, hdr->pkt_nonce);
    }
    return 0;
}
