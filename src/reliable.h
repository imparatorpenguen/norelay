#ifndef NORELAY_RELIABLE_H
#define NORELAY_RELIABLE_H

#include "crypto.h"
#include "db.h"
#include "proto.h"
#include "ui.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define REL_MSG_QUEUE_CAP    32
#define REL_MSG_TIMEOUT_MS   600ULL
#define REL_MSG_MAX_RETRIES  5

#define REL_FILE_CHUNK_SIZE  1200U
#define REL_FILE_WINDOW_SIZE 24U
#define REL_FILE_RX_SLOTS    32U
#define REL_FILE_RTO_MS      400ULL
#define REL_FILE_STALL_MS    30000ULL

typedef int (*rel_send_fn)(void *ctx, uint8_t type, uint16_t flags,
                           uint32_t seq, const uint8_t *payload, uint16_t len,
                           bool is_retransmit);

typedef struct {
    bool     active;
    uint32_t seq;
    int64_t  db_id;
    int      retries;
    uint64_t last_sent_ms;
    uint16_t len;
    uint8_t  data[PROTO_MAX_PAYLOAD];
} rel_pending_msg_t;

typedef enum {
    FTX_IDLE = 0,
    FTX_OFFER_SENT,
    FTX_TRANSFERRING,
    FTX_DONE_SENT
} ftx_state_t;

typedef struct {
    bool     occupied;
    bool     acked;
    uint32_t seq;
    uint16_t len;
    uint64_t last_sent_ms;
    uint8_t  data[REL_FILE_CHUNK_SIZE];
} ftx_slot_t;

typedef struct {
    ftx_state_t state;
    uint32_t    transfer_id;
    int         fd;
    char        filename[256];
    uint64_t    file_size;
    uint32_t    total_chunks;
    uint8_t     sha256[CRYPTO_SHA256_LEN];
    char        sha256_hex[CRYPTO_SHA256_LEN * 2 + 1];
    int64_t     db_id;

    uint32_t    base_seq;
    uint32_t    next_seq;
    ftx_slot_t  window[REL_FILE_WINDOW_SIZE];

    int         ctrl_retries;
    uint64_t    last_ctrl_ms;
    uint64_t    start_ms;
    uint64_t    last_progress_ms;
    uint64_t    last_ui_ms;
    int         last_pct_printed;
} file_tx_t;

typedef enum {
    FRX_IDLE = 0,
    FRX_OFFER_PENDING,
    FRX_RECEIVING
} frx_state_t;

typedef struct {
    bool     received;
    uint32_t seq;
    uint16_t len;
    uint8_t  data[REL_FILE_CHUNK_SIZE];
} frx_slot_t;

typedef struct {
    frx_state_t  state;
    uint32_t     transfer_id;
    int          fd;
    char         filename[256];
    char         save_path[768];
    uint64_t     file_size;
    uint32_t     total_chunks;
    uint8_t      expected_sha256[CRYPTO_SHA256_LEN];
    char         expected_sha256_hex[CRYPTO_SHA256_LEN * 2 + 1];
    int64_t      db_id;

    uint32_t     base_seq;
    uint64_t     bytes_received;
    sha256_ctx_t sha_ctx;
    frx_slot_t   slots[REL_FILE_RX_SLOTS];

    bool         ack_pending;
    uint32_t     since_ack_chunks;
    uint64_t     last_ack_ms;
    uint64_t     start_ms;
    uint64_t     last_progress_ms;
    uint64_t     last_ui_ms;
    int          last_pct_printed;

    /* Remember last finished transfer in case FILE_DONE is retransmitted */
    uint32_t     last_done_id;
    uint32_t     last_done_chunks;
    uint8_t      last_done_status;
} file_rx_t;

typedef struct {
    rel_send_fn       send_fn;
    void             *send_ctx;
    char              downloads_dir[384];

    uint32_t          next_msg_seq;
    rel_pending_msg_t out_msgs[REL_MSG_QUEUE_CAP];
    replay_window_t   msg_dedup;

    uint32_t          next_transfer_id;
    file_tx_t         tx;
    file_rx_t         rx;
} reliable_t;

void reliable_init(reliable_t *r, rel_send_fn send_fn, void *send_ctx,
                   const char *downloads_dir);
void reliable_reset_session(reliable_t *r, db_t *db, ui_t *ui);

/* Sanitize incoming filename against path traversal (../, /, etc.) */
void reliable_sanitize_filename(const char *raw, char *out, size_t out_size);

/* Reliable chat messaging */
int  reliable_send_msg(reliable_t *r, const char *text, uint64_t now_ms,
                       db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui);
void reliable_on_msg(reliable_t *r, uint32_t seq, const uint8_t *payload, uint16_t len,
                     db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui);
void reliable_on_msg_ack(reliable_t *r, uint32_t seq, db_t *db);

/* File transfer user actions */
int  reliable_file_send(reliable_t *r, const char *filepath, uint64_t now_ms,
                        db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui);
int  reliable_file_accept(reliable_t *r, uint64_t now_ms,
                          db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui);
int  reliable_file_reject(reliable_t *r, db_t *db, int64_t conn_id,
                          const char *peer_addr, ui_t *ui);

/* File transfer incoming packet handlers */
void reliable_on_file_offer(reliable_t *r, uint32_t transfer_id,
                            const uint8_t *payload, uint16_t len, ui_t *ui);
void reliable_on_file_accept(reliable_t *r, uint32_t transfer_id,
                             uint64_t now_ms, db_t *db, ui_t *ui);
void reliable_on_file_reject(reliable_t *r, uint32_t transfer_id,
                             db_t *db, ui_t *ui);
void reliable_on_file_chunk(reliable_t *r, uint16_t flags, uint32_t chunk_seq,
                            const uint8_t *payload, uint16_t len,
                            uint64_t now_ms, db_t *db, ui_t *ui);
void reliable_on_file_ack(reliable_t *r, uint16_t flags, uint32_t base_seq,
                          const uint8_t *payload, uint16_t len,
                          uint64_t now_ms, db_t *db, ui_t *ui);
void reliable_on_file_done(reliable_t *r, uint32_t transfer_id,
                           const uint8_t *payload, uint16_t len,
                           db_t *db, ui_t *ui);

/* Periodic tick & suggested poll timeout */
void reliable_tick(reliable_t *r, uint64_t now_ms, db_t *db, ui_t *ui);
int  reliable_poll_timeout_ms(const reliable_t *r, uint64_t now_ms);

#endif /* NORELAY_RELIABLE_H */
