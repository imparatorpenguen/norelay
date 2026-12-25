#ifndef NORELAY_PROTO_H
#define NORELAY_PROTO_H

#include "crypto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PROTO_MAGIC       0x4E52U /* "NR" */
#define PROTO_VERSION     1U
#define PROTO_HDR_LEN     20U
#define PROTO_MAX_PAYLOAD 1200U
#define PROTO_TAG_LEN     16U
#define PROTO_HMAC_LEN    32U
#define PROTO_HS_PAYLOAD  48U     /* 24B local_nonce + 24B peer_nonce */
#define PROTO_HS_PKT_LEN  (PROTO_HDR_LEN + PROTO_HS_PAYLOAD + PROTO_HMAC_LEN)
#define PROTO_MAX_PACKET  (PROTO_HDR_LEN + PROTO_MAX_PAYLOAD + PROTO_TAG_LEN)

typedef enum {
    PKT_HANDSHAKE_INIT = 1,
    PKT_HANDSHAKE_RESP = 2,
    PKT_KEEPALIVE      = 3,
    PKT_MSG            = 4,
    PKT_MSG_ACK        = 5,
    PKT_FILE_OFFER     = 6,
    PKT_FILE_ACCEPT    = 7,
    PKT_FILE_REJECT    = 8,
    PKT_FILE_CHUNK     = 9,
    PKT_FILE_ACK       = 10,
    PKT_FILE_DONE      = 11,
    PKT_BYE            = 12
} pkt_type_t;

typedef struct {
    uint16_t magic;
    uint8_t  version;
    uint8_t  type;
    uint16_t flags;
    uint16_t len;
    uint64_t pkt_nonce;
    uint32_t seq;
} proto_hdr_t;

/* Header pack/unpack (network byte order) */
void proto_pack_hdr(const proto_hdr_t *hdr, uint8_t out[PROTO_HDR_LEN]);
int  proto_unpack_hdr(const uint8_t in[PROTO_HDR_LEN], proto_hdr_t *hdr);

/* Handshake packets (HMAC-SHA256 authenticated with PSK) */
int  proto_encode_handshake(uint8_t type, uint16_t flags,
                            const uint8_t local_nonce[CRYPTO_NONCE_LEN],
                            const uint8_t peer_nonce[CRYPTO_NONCE_LEN],
                            const uint8_t psk[CRYPTO_KEY_LEN],
                            uint8_t out[PROTO_HS_PKT_LEN],
                            size_t *out_len);

int  proto_decode_handshake(const uint8_t *pkt, size_t pkt_len,
                            const uint8_t psk[CRYPTO_KEY_LEN],
                            proto_hdr_t *hdr,
                            uint8_t remote_nonce[CRYPTO_NONCE_LEN],
                            uint8_t echoed_nonce[CRYPTO_NONCE_LEN]);

/* Encrypted packets (ChaCha20-Poly1305 with 20-byte header as AAD) */
int  proto_encrypt_packet(const proto_hdr_t *hdr,
                          const uint8_t *payload,
                          const uint8_t tx_key[CRYPTO_KEY_LEN],
                          uint8_t *out, size_t *out_len);

int  proto_decrypt_packet(const uint8_t *pkt, size_t pkt_len,
                          const uint8_t rx_key[CRYPTO_KEY_LEN],
                          replay_window_t *rw,
                          proto_hdr_t *hdr,
                          uint8_t *payload_out);

/* Big-endian helper codecs for structured payloads */
uint16_t proto_get_u16(const uint8_t *p);
uint32_t proto_get_u32(const uint8_t *p);
uint64_t proto_get_u64(const uint8_t *p);
void     proto_put_u16(uint8_t *p, uint16_t v);
void     proto_put_u32(uint8_t *p, uint32_t v);
void     proto_put_u64(uint8_t *p, uint64_t v);

#endif /* NORELAY_PROTO_H */
