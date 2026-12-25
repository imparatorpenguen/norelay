#define _POSIX_C_SOURCE 200809L

#include "reliable.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_ACK_STATUS_PROGRESS 0U
#define FILE_ACK_STATUS_OK       1U
#define FILE_ACK_STATUS_HASH_ERR 2U

static int write_full(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int ensure_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0) {
        return S_ISDIR(st.st_mode) ? 0 : -1;
    }
    if (mkdir(path, 0755) == 0) {
        return 0;
    }
    return (errno == EEXIST) ? 0 : -1;
}

void reliable_sanitize_filename(const char *raw, char *out, size_t out_size) {
    if (!raw || raw[0] == '\0' || out_size < 2) {
        snprintf(out, out_size, "unnamed.bin");
        return;
    }

    /* Extract basename after last '/' or '\\' */
    const char *base = raw;
    for (const char *p = raw; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            base = p + 1;
        }
    }

    size_t w = 0;
    size_t max_w = out_size - 1;
    if (max_w > 200) max_w = 200;

    for (const char *p = base; *p != '\0' && w < max_w; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7F || c == '/' || c == '\\') {
            continue;
        }
        /* Prevent ".." sequences */
        if (c == '.' && w > 0 && out[w - 1] == '.') {
            continue;
        }
        out[w++] = (char)c;
    }
    out[w] = '\0';

    /* Strip leading dots */
    size_t lead = 0;
    while (out[lead] == '.') {
        lead++;
    }
    if (lead > 0) {
        memmove(out, out + lead, strlen(out + lead) + 1);
    }

    if (out[0] == '\0' || strcmp(out, ".") == 0 || strcmp(out, "..") == 0) {
        snprintf(out, out_size, "unnamed.bin");
    }
}

void reliable_init(reliable_t *r, rel_send_fn send_fn, void *send_ctx,
                   const char *downloads_dir) {
    memset(r, 0, sizeof(*r));
    r->send_fn = send_fn;
    r->send_ctx = send_ctx;
    snprintf(r->downloads_dir, sizeof(r->downloads_dir), "%s",
             (downloads_dir && downloads_dir[0]) ? downloads_dir : "./downloads");
    r->next_msg_seq = 1;
    r->next_transfer_id = 1;
    r->tx.fd = -1;
    r->rx.fd = -1;
    replay_window_init(&r->msg_dedup);
}

static void tx_close_and_reset(file_tx_t *tx, ui_t *ui) {
    if (tx->fd >= 0) {
        close(tx->fd);
        tx->fd = -1;
    }
    memset(tx, 0, sizeof(*tx));
    tx->fd = -1;
    if (ui) {
        ui_set_progress(ui, NULL);
    }
}

static void rx_close_and_reset(file_rx_t *rx, ui_t *ui) {
    uint32_t done_id = rx->last_done_id;
    uint32_t done_chunks = rx->last_done_chunks;
    uint8_t  done_status = rx->last_done_status;
    if (rx->fd >= 0) {
        close(rx->fd);
        rx->fd = -1;
    }
    memset(rx, 0, sizeof(*rx));
    rx->fd = -1;
    rx->last_done_id = done_id;
    rx->last_done_chunks = done_chunks;
    rx->last_done_status = done_status;
    if (ui) {
        ui_set_progress(ui, NULL);
    }
}

void reliable_reset_session(reliable_t *r, db_t *db, ui_t *ui) {
    for (int i = 0; i < REL_MSG_QUEUE_CAP; i++) {
        r->out_msgs[i].active = false;
    }
    r->next_msg_seq = 1;
    replay_window_init(&r->msg_dedup);

    if (r->tx.state != FTX_IDLE) {
        if (db && r->tx.db_id > 0) {
            db_file_update(db, r->tx.db_id, NULL, "aborted");
        }
        tx_close_and_reset(&r->tx, ui);
    }
    if (r->rx.state != FRX_IDLE) {
        if (db && r->rx.db_id > 0) {
            db_file_update(db, r->rx.db_id, NULL, "aborted");
        }
        rx_close_and_reset(&r->rx, ui);
    }
    r->rx.last_done_id = 0;
}

/* ---------------- Reliable Messaging ---------------- */

int reliable_send_msg(reliable_t *r, const char *text, uint64_t now_ms,
                      db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui) {
    size_t len = strlen(text);
    if (len == 0) {
        return 0;
    }
    if (len > PROTO_MAX_PAYLOAD) {
        len = PROTO_MAX_PAYLOAD;
    }

    int slot = -1;
    for (int i = 0; i < REL_MSG_QUEUE_CAP; i++) {
        if (!r->out_msgs[i].active) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        ui_printf(ui, "[WARN] Outgoing message queue full; wait for ACKs.");
        return -1;
    }

    uint32_t seq = r->next_msg_seq++;
    if (r->next_msg_seq == 0) r->next_msg_seq = 1;

    rel_pending_msg_t *m = &r->out_msgs[slot];
    m->active       = true;
    m->seq          = seq;
    m->retries      = 0;
    m->last_sent_ms = now_ms;
    m->len          = (uint16_t)len;
    memcpy(m->data, text, len);
    m->db_id        = 0;

    if (db) {
        char copy[PROTO_MAX_PAYLOAD + 1];
        memcpy(copy, text, len);
        copy[len] = '\0';
        db_message_insert(db, conn_id, "out", peer_addr, copy, 0, &m->db_id);
    }

    r->send_fn(r->send_ctx, PKT_MSG, 0, seq, m->data, m->len, false);
    ui_printf(ui, "[you] %.*s", (int)len, text);
    return 0;
}

void reliable_on_msg(reliable_t *r, uint32_t seq, const uint8_t *payload, uint16_t len,
                     db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui) {
    /* Always ACK immediately, even for duplicates */
    r->send_fn(r->send_ctx, PKT_MSG_ACK, 0, seq, NULL, 0, false);

    if (!replay_window_check(&r->msg_dedup, (uint64_t)seq)) {
        return;
    }
    replay_window_accept(&r->msg_dedup, (uint64_t)seq);

    char msg[PROTO_MAX_PAYLOAD + 1];
    memcpy(msg, payload, len);
    msg[len] = '\0';

    if (db) {
        db_message_insert(db, conn_id, "in", peer_addr, msg, 1, NULL);
    }
    ui_printf(ui, "[peer] %s", msg);
}

void reliable_on_msg_ack(reliable_t *r, uint32_t seq, db_t *db) {
    for (int i = 0; i < REL_MSG_QUEUE_CAP; i++) {
        if (r->out_msgs[i].active && r->out_msgs[i].seq == seq) {
            if (db && r->out_msgs[i].db_id > 0) {
                db_message_mark_delivered(db, r->out_msgs[i].db_id);
            }
            r->out_msgs[i].active = false;
            return;
        }
    }
}

/* ---------------- File Transfer Helpers ---------------- */

static void send_file_offer_pkt(reliable_t *r, bool is_retransmit) {
    uint8_t buf[PROTO_MAX_PAYLOAD];
    size_t name_len = strlen(r->tx.filename);
    if (name_len > 255) name_len = 255;

    proto_put_u64(buf + 0, r->tx.file_size);
    proto_put_u32(buf + 8, r->tx.total_chunks);
    memcpy(buf + 12, r->tx.sha256, CRYPTO_SHA256_LEN);
    proto_put_u16(buf + 44, (uint16_t)name_len);
    memcpy(buf + 46, r->tx.filename, name_len);

    r->send_fn(r->send_ctx, PKT_FILE_OFFER, 0, r->tx.transfer_id,
               buf, (uint16_t)(46 + name_len), is_retransmit);
}

static void send_file_done_pkt(reliable_t *r, bool is_retransmit) {
    r->send_fn(r->send_ctx, PKT_FILE_DONE, 0, r->tx.transfer_id,
               r->tx.sha256, CRYPTO_SHA256_LEN, is_retransmit);
}

static void send_file_ack_pkt(reliable_t *r, uint32_t transfer_id,
                              uint32_t base_seq, uint32_t sack_mask,
                              uint8_t status) {
    uint8_t buf[9];
    proto_put_u32(buf + 0, base_seq);
    proto_put_u32(buf + 4, sack_mask);
    buf[8] = status;
    r->send_fn(r->send_ctx, PKT_FILE_ACK, (uint16_t)(transfer_id & 0xFFFFU),
               base_seq, buf, 9, false);
}

static uint32_t rx_build_sack_mask(const file_rx_t *rx) {
    uint32_t mask = 0;
    for (uint32_t i = 0; i < 32; i++) {
        uint32_t target = rx->base_seq + 1U + i;
        if (target >= rx->total_chunks) {
            break;
        }
        const frx_slot_t *s = &rx->slots[target % REL_FILE_RX_SLOTS];
        if (s->received && s->seq == target) {
            mask |= (1U << i);
        }
    }
    return mask;
}

static void update_progress_ui(ui_t *ui, const char *dir, const char *filename,
                               uint64_t done_bytes, uint64_t total_bytes,
                               uint64_t start_ms, uint64_t now_ms,
                               uint64_t *last_ui_ms, int *last_pct_printed) {
    int pct = (total_bytes == 0) ? 100 : (int)((done_bytes * 100ULL) / total_bytes);
    if (pct > 100) pct = 100;

    if (ui->is_tty) {
        if (now_ms - *last_ui_ms < 150ULL && pct < 100) {
            return;
        }
        *last_ui_ms = now_ms;
        uint64_t elapsed = (now_ms > start_ms) ? (now_ms - start_ms) : 1ULL;
        double kbps = ((double)done_bytes / 1024.0) / ((double)elapsed / 1000.0);
        char prog[128];
        if (kbps >= 1024.0) {
            snprintf(prog, sizeof(prog), "%s %.24s %3d%% %.1f MB/s",
                     dir, filename, pct, kbps / 1024.0);
        } else {
            snprintf(prog, sizeof(prog), "%s %.24s %3d%% %.0f KB/s",
                     dir, filename, pct, kbps);
        }
        ui_set_progress(ui, prog);
    } else {
        int milestone = (pct / 25) * 25;
        if (milestone >= 25 && milestone > *last_pct_printed && milestone < 100) {
            *last_pct_printed = milestone;
            ui_printf(ui, "[FILE] %s %s: %d%% (%llu/%llu bytes)",
                      dir, filename, pct,
                      (unsigned long long)done_bytes,
                      (unsigned long long)total_bytes);
        }
    }
}

static int tx_fill_window(reliable_t *r, uint64_t now_ms, int max_burst) {
    file_tx_t *tx = &r->tx;
    int sent = 0;

    while (sent < max_burst &&
           tx->next_seq < tx->total_chunks &&
           (tx->next_seq - tx->base_seq) < REL_FILE_WINDOW_SIZE) {
        uint32_t seq = tx->next_seq;
        ftx_slot_t *slot = &tx->window[seq % REL_FILE_WINDOW_SIZE];

        uint64_t offset = (uint64_t)seq * REL_FILE_CHUNK_SIZE;
        uint64_t rem = tx->file_size - offset;
        size_t want = rem > REL_FILE_CHUNK_SIZE ? REL_FILE_CHUNK_SIZE : (size_t)rem;

        size_t got = 0;
        while (got < want) {
            ssize_t n = pread(tx->fd, slot->data + got, want - got, (off_t)(offset + got));
            if (n < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (n == 0) break;
            got += (size_t)n;
        }
        if (got != want) {
            return -1;
        }

        slot->occupied     = true;
        slot->acked        = false;
        slot->seq          = seq;
        slot->len          = (uint16_t)got;
        slot->last_sent_ms = now_ms;

        r->send_fn(r->send_ctx, PKT_FILE_CHUNK,
                   (uint16_t)(tx->transfer_id & 0xFFFFU),
                   seq, slot->data, slot->len, false);

        tx->next_seq++;
        sent++;
    }
    return sent;
}

/* ---------------- File Transfer User Commands ---------------- */

int reliable_file_send(reliable_t *r, const char *filepath, uint64_t now_ms,
                       db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui) {
    if (r->tx.state != FTX_IDLE) {
        ui_printf(ui, "[FILE] Another outgoing file transfer is already active.");
        return -1;
    }

    uint8_t digest[CRYPTO_SHA256_LEN];
    uint64_t fsize = 0;
    if (sha256_file(filepath, digest, &fsize) != 0) {
        ui_printf(ui, "[FILE] Cannot read file: %s", filepath);
        return -1;
    }

    int fd = open(filepath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ui_printf(ui, "[FILE] Cannot open file: %s", filepath);
        return -1;
    }

    file_tx_t *tx = &r->tx;
    memset(tx, 0, sizeof(*tx));
    tx->fd = fd;
    tx->state = FTX_OFFER_SENT;
    tx->transfer_id = r->next_transfer_id++;
    if (r->next_transfer_id == 0) r->next_transfer_id = 1;

    reliable_sanitize_filename(filepath, tx->filename, sizeof(tx->filename));
    tx->file_size = fsize;
    tx->total_chunks = (fsize == 0)
        ? 0U
        : (uint32_t)((fsize + REL_FILE_CHUNK_SIZE - 1ULL) / REL_FILE_CHUNK_SIZE);
    memcpy(tx->sha256, digest, CRYPTO_SHA256_LEN);
    crypto_hex_encode(digest, CRYPTO_SHA256_LEN, tx->sha256_hex);

    tx->last_ctrl_ms     = now_ms;
    tx->last_progress_ms = now_ms;
    tx->start_ms         = now_ms;

    if (db) {
        db_file_insert(db, conn_id, "out", peer_addr, tx->filename,
                       tx->file_size, tx->sha256_hex, "offering", &tx->db_id);
    }

    send_file_offer_pkt(r, false);
    ui_printf(ui, "[FILE] Offered \"%s\" (%llu bytes, sha256=%s). Waiting for peer...",
              tx->filename, (unsigned long long)tx->file_size, tx->sha256_hex);
    return 0;
}

int reliable_file_accept(reliable_t *r, uint64_t now_ms,
                         db_t *db, int64_t conn_id, const char *peer_addr, ui_t *ui) {
    file_rx_t *rx = &r->rx;
    if (rx->state != FRX_OFFER_PENDING) {
        ui_printf(ui, "[FILE] No pending incoming file offer.");
        return -1;
    }

    if (ensure_dir(r->downloads_dir) != 0) {
        ui_printf(ui, "[FILE] Failed to create downloads directory: %s", r->downloads_dir);
        return -1;
    }

    snprintf(rx->save_path, sizeof(rx->save_path), "%s/%s",
             r->downloads_dir, rx->filename);
    int fd = open(rx->save_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        ui_printf(ui, "[FILE] Cannot create output file: %s", rx->save_path);
        return -1;
    }

    rx->fd = fd;
    rx->state = FRX_RECEIVING;
    rx->base_seq = 0;
    rx->bytes_received = 0;
    rx->start_ms = now_ms;
    rx->last_progress_ms = now_ms;
    rx->last_ui_ms = now_ms;
    rx->last_pct_printed = 0;
    rx->ack_pending = false;
    rx->since_ack_chunks = 0;
    memset(rx->slots, 0, sizeof(rx->slots));
    sha256_init(&rx->sha_ctx);

    if (db) {
        db_file_insert(db, conn_id, "in", peer_addr, rx->filename,
                       rx->file_size, rx->expected_sha256_hex, "receiving", &rx->db_id);
    }

    r->send_fn(r->send_ctx, PKT_FILE_ACCEPT, 0, rx->transfer_id, NULL, 0, false);
    ui_printf(ui, "[FILE] Accepted \"%s\" -> %s", rx->filename, rx->save_path);
    return 0;
}

int reliable_file_reject(reliable_t *r, db_t *db, int64_t conn_id,
                         const char *peer_addr, ui_t *ui) {
    file_rx_t *rx = &r->rx;
    if (rx->state != FRX_OFFER_PENDING) {
        ui_printf(ui, "[FILE] No pending incoming file offer.");
        return -1;
    }

    uint32_t tid = rx->transfer_id;
    char fname[256];
    snprintf(fname, sizeof(fname), "%s", rx->filename);

    if (db) {
        db_file_insert(db, conn_id, "in", peer_addr, rx->filename,
                       rx->file_size, rx->expected_sha256_hex, "rejected", NULL);
    }

    r->send_fn(r->send_ctx, PKT_FILE_REJECT, 0, tid, NULL, 0, false);
    rx_close_and_reset(rx, ui);
    ui_printf(ui, "[FILE] Rejected \"%s\".", fname);
    return 0;
}

/* ---------------- Incoming File Packet Handlers ---------------- */

void reliable_on_file_offer(reliable_t *r, uint32_t transfer_id,
                            const uint8_t *payload, uint16_t len, ui_t *ui) {
    if (len < 46) {
        return;
    }
    uint64_t fsize  = proto_get_u64(payload + 0);
    uint32_t chunks = proto_get_u32(payload + 8);
    uint16_t nlen   = proto_get_u16(payload + 44);
    if (46U + nlen > len) {
        return;
    }

    /* Duplicate offer while already receiving chunk 0 -> re-send ACCEPT */
    if (r->rx.state == FRX_RECEIVING && r->rx.transfer_id == transfer_id) {
        if (r->rx.base_seq == 0) {
            r->send_fn(r->send_ctx, PKT_FILE_ACCEPT, 0, transfer_id, NULL, 0, true);
        }
        return;
    }
    if (r->rx.state == FRX_OFFER_PENDING && r->rx.transfer_id == transfer_id) {
        return;
    }
    if (r->rx.state != FRX_IDLE) {
        r->send_fn(r->send_ctx, PKT_FILE_REJECT, 0, transfer_id, NULL, 0, false);
        return;
    }

    char raw_name[300];
    size_t copy = nlen < sizeof(raw_name) - 1 ? nlen : sizeof(raw_name) - 1;
    memcpy(raw_name, payload + 46, copy);
    raw_name[copy] = '\0';

    file_rx_t *rx = &r->rx;
    rx->state = FRX_OFFER_PENDING;
    rx->transfer_id = transfer_id;
    rx->file_size = fsize;
    rx->total_chunks = chunks;
    memcpy(rx->expected_sha256, payload + 12, CRYPTO_SHA256_LEN);
    crypto_hex_encode(rx->expected_sha256, CRYPTO_SHA256_LEN, rx->expected_sha256_hex);
    reliable_sanitize_filename(raw_name, rx->filename, sizeof(rx->filename));

    ui_printf(ui, "[FILE] Incoming offer: \"%s\" (%llu bytes). Type /accept or /reject",
              rx->filename, (unsigned long long)rx->file_size);
}

void reliable_on_file_accept(reliable_t *r, uint32_t transfer_id,
                             uint64_t now_ms, db_t *db, ui_t *ui) {
    file_tx_t *tx = &r->tx;
    if (tx->state != FTX_OFFER_SENT || tx->transfer_id != transfer_id) {
        return;
    }

    tx->start_ms         = now_ms;
    tx->last_progress_ms = now_ms;
    tx->last_ui_ms       = now_ms;
    tx->last_pct_printed = 0;

    if (db && tx->db_id > 0) {
        db_file_update(db, tx->db_id, NULL, "sending");
    }

    if (tx->total_chunks == 0) {
        tx->state = FTX_DONE_SENT;
        tx->ctrl_retries = 0;
        tx->last_ctrl_ms = now_ms;
        send_file_done_pkt(r, false);
        return;
    }

    tx->state = FTX_TRANSFERRING;
    ui_printf(ui, "[FILE] Peer accepted \"%s\". Sending %u chunks...",
              tx->filename, tx->total_chunks);
    tx_fill_window(r, now_ms, 8);
}

void reliable_on_file_reject(reliable_t *r, uint32_t transfer_id,
                             db_t *db, ui_t *ui) {
    file_tx_t *tx = &r->tx;
    if (tx->state == FTX_IDLE || tx->transfer_id != transfer_id) {
        return;
    }
    char fname[256];
    snprintf(fname, sizeof(fname), "%s", tx->filename);
    if (db && tx->db_id > 0) {
        db_file_update(db, tx->db_id, NULL, "rejected");
    }
    tx_close_and_reset(tx, ui);
    ui_printf(ui, "[FILE] Peer rejected \"%s\".", fname);
}

void reliable_on_file_chunk(reliable_t *r, uint16_t flags, uint32_t chunk_seq,
                            const uint8_t *payload, uint16_t len,
                            uint64_t now_ms, db_t *db, ui_t *ui) {
    file_rx_t *rx = &r->rx;
    if (rx->state != FRX_RECEIVING) {
        return;
    }
    if (flags != (uint16_t)(rx->transfer_id & 0xFFFFU)) {
        return;
    }
    if (chunk_seq >= rx->total_chunks) {
        return;
    }

    rx->last_progress_ms = now_ms;

    bool out_of_order = (chunk_seq != rx->base_seq);

    if (chunk_seq >= rx->base_seq && chunk_seq < rx->base_seq + REL_FILE_RX_SLOTS) {
        frx_slot_t *s = &rx->slots[chunk_seq % REL_FILE_RX_SLOTS];
        if (!s->received || s->seq != chunk_seq) {
            s->received = true;
            s->seq = chunk_seq;
            s->len = len;
            memcpy(s->data, payload, len);
        }

        /* Flush contiguous in-order chunks to disk and SHA-256 */
        while (rx->base_seq < rx->total_chunks) {
            frx_slot_t *head = &rx->slots[rx->base_seq % REL_FILE_RX_SLOTS];
            if (!head->received || head->seq != rx->base_seq) {
                break;
            }
            if (write_full(rx->fd, head->data, head->len) != 0) {
                ui_printf(ui, "[FILE] Disk write error while receiving \"%s\".", rx->filename);
                if (db && rx->db_id > 0) {
                    db_file_update(db, rx->db_id, NULL, "failed");
                }
                rx_close_and_reset(rx, ui);
                return;
            }
            sha256_update(&rx->sha_ctx, head->data, head->len);
            rx->bytes_received += head->len;
            head->received = false;
            rx->base_seq++;
        }
    }

    rx->since_ack_chunks++;
    rx->ack_pending = true;

    update_progress_ui(ui, "RX", rx->filename, rx->bytes_received, rx->file_size,
                       rx->start_ms, now_ms, &rx->last_ui_ms, &rx->last_pct_printed);

    /* Send ACK immediately on out-of-order, completion, or every 4 chunks */
    if (out_of_order || rx->base_seq == rx->total_chunks || rx->since_ack_chunks >= 4) {
        uint32_t sack = rx_build_sack_mask(rx);
        send_file_ack_pkt(r, rx->transfer_id, rx->base_seq, sack, FILE_ACK_STATUS_PROGRESS);
        rx->ack_pending = false;
        rx->since_ack_chunks = 0;
        rx->last_ack_ms = now_ms;
    }
}

void reliable_on_file_ack(reliable_t *r, uint16_t flags, uint32_t hdr_base_seq,
                          const uint8_t *payload, uint16_t len,
                          uint64_t now_ms, db_t *db, ui_t *ui) {
    file_tx_t *tx = &r->tx;
    if (tx->state != FTX_TRANSFERRING && tx->state != FTX_DONE_SENT) {
        return;
    }
    if (flags != (uint16_t)(tx->transfer_id & 0xFFFFU)) {
        return;
    }
    if (len < 8) {
        return;
    }

    uint32_t base_seq  = proto_get_u32(payload + 0);
    uint32_t sack_mask = proto_get_u32(payload + 4);
    uint8_t  status    = (len >= 9) ? payload[8] : FILE_ACK_STATUS_PROGRESS;
    (void)hdr_base_seq;

    if (base_seq > tx->total_chunks) {
        base_seq = tx->total_chunks;
    }

    if (base_seq > tx->base_seq) {
        for (uint32_t s = tx->base_seq; s < base_seq; s++) {
            ftx_slot_t *slot = &tx->window[s % REL_FILE_WINDOW_SIZE];
            if (slot->occupied && slot->seq == s) {
                slot->occupied = false;
                slot->acked = false;
            }
        }
        tx->base_seq = base_seq;
        tx->last_progress_ms = now_ms;
    }

    /* Mark selectively acknowledged chunks */
    uint32_t highest_sacked = tx->base_seq;
    for (uint32_t i = 0; i < 32; i++) {
        if ((sack_mask & (1U << i)) != 0) {
            uint32_t s = tx->base_seq + 1U + i;
            if (s < tx->next_seq) {
                ftx_slot_t *slot = &tx->window[s % REL_FILE_WINDOW_SIZE];
                if (slot->occupied && slot->seq == s) {
                    slot->acked = true;
                    if (s > highest_sacked) highest_sacked = s;
                }
            }
        }
    }

    /* Fast retransmit missing base_seq if >= 3 later chunks are already SACKed */
    if (tx->state == FTX_TRANSFERRING &&
        highest_sacked >= tx->base_seq + 3U &&
        tx->base_seq < tx->next_seq) {
        ftx_slot_t *missing = &tx->window[tx->base_seq % REL_FILE_WINDOW_SIZE];
        if (missing->occupied && !missing->acked && missing->seq == tx->base_seq &&
            now_ms - missing->last_sent_ms >= 50ULL) {
            missing->last_sent_ms = now_ms;
            r->send_fn(r->send_ctx, PKT_FILE_CHUNK,
                       (uint16_t)(tx->transfer_id & 0xFFFFU),
                       missing->seq, missing->data, missing->len, true);
        }
    }

    uint64_t done_bytes = (uint64_t)tx->base_seq * REL_FILE_CHUNK_SIZE;
    if (done_bytes > tx->file_size) done_bytes = tx->file_size;
    update_progress_ui(ui, "TX", tx->filename, done_bytes, tx->file_size,
                       tx->start_ms, now_ms, &tx->last_ui_ms, &tx->last_pct_printed);

    if (tx->base_seq >= tx->total_chunks) {
        if (status == FILE_ACK_STATUS_OK) {
            char fname[256];
            char hex[65];
            snprintf(fname, sizeof(fname), "%s", tx->filename);
            snprintf(hex, sizeof(hex), "%s", tx->sha256_hex);
            if (db && tx->db_id > 0) {
                db_file_update(db, tx->db_id, NULL, "completed");
            }
            tx_close_and_reset(tx, ui);
            ui_printf(ui, "[FILE] Transfer complete & verified by peer: \"%s\" (sha256=%s)",
                      fname, hex);
            return;
        }
        if (status == FILE_ACK_STATUS_HASH_ERR) {
            char fname[256];
            snprintf(fname, sizeof(fname), "%s", tx->filename);
            if (db && tx->db_id > 0) {
                db_file_update(db, tx->db_id, NULL, "hash_mismatch");
            }
            tx_close_and_reset(tx, ui);
            ui_printf(ui, "[FILE] ERROR: Peer reported SHA-256 mismatch for \"%s\"!", fname);
            return;
        }
        if (tx->state == FTX_TRANSFERRING) {
            tx->state = FTX_DONE_SENT;
            tx->ctrl_retries = 0;
            tx->last_ctrl_ms = now_ms;
            send_file_done_pkt(r, false);
            return;
        }
    }

    if (tx->state == FTX_TRANSFERRING) {
        if (tx_fill_window(r, now_ms, 8) < 0) {
            ui_printf(ui, "[FILE] Disk read error while sending \"%s\".", tx->filename);
            if (db && tx->db_id > 0) {
                db_file_update(db, tx->db_id, NULL, "failed");
            }
            tx_close_and_reset(tx, ui);
        }
    }
}

void reliable_on_file_done(reliable_t *r, uint32_t transfer_id,
                           const uint8_t *payload, uint16_t len,
                           db_t *db, ui_t *ui) {
    file_rx_t *rx = &r->rx;

    /* Duplicate FILE_DONE for already-completed transfer -> re-send final ACK */
    if (rx->state == FRX_IDLE && rx->last_done_id == transfer_id && transfer_id != 0) {
        send_file_ack_pkt(r, transfer_id, rx->last_done_chunks, 0xFFFFFFFFU,
                          rx->last_done_status);
        return;
    }

    if (rx->state != FRX_RECEIVING || rx->transfer_id != transfer_id) {
        return;
    }
    if (rx->base_seq < rx->total_chunks) {
        /* Still missing chunks; send current SACK so sender retransmits */
        uint32_t sack = rx_build_sack_mask(rx);
        send_file_ack_pkt(r, rx->transfer_id, rx->base_seq, sack, FILE_ACK_STATUS_PROGRESS);
        return;
    }

    uint8_t computed[CRYPTO_SHA256_LEN];
    char computed_hex[CRYPTO_SHA256_LEN * 2 + 1];
    sha256_final(&rx->sha_ctx, computed);
    crypto_hex_encode(computed, CRYPTO_SHA256_LEN, computed_hex);

    if (rx->fd >= 0) {
        close(rx->fd);
        rx->fd = -1;
    }

    bool ok = (memcmp(computed, rx->expected_sha256, CRYPTO_SHA256_LEN) == 0);
    if (ok && len >= CRYPTO_SHA256_LEN) {
        ok = (memcmp(computed, payload, CRYPTO_SHA256_LEN) == 0);
    }

    char fname[256];
    char path[768];
    snprintf(fname, sizeof(fname), "%s", rx->filename);
    snprintf(path, sizeof(path), "%s", rx->save_path);
    uint32_t total_chunks = rx->total_chunks;
    int64_t db_id = rx->db_id;

    uint8_t ack_status = ok ? FILE_ACK_STATUS_OK : FILE_ACK_STATUS_HASH_ERR;
    rx->last_done_id     = transfer_id;
    rx->last_done_chunks = total_chunks;
    rx->last_done_status = ack_status;

    if (db && db_id > 0) {
        db_file_update(db, db_id, computed_hex, ok ? "completed" : "hash_mismatch");
    }

    send_file_ack_pkt(r, transfer_id, total_chunks, 0xFFFFFFFFU, ack_status);
    rx_close_and_reset(rx, ui);

    if (ok) {
        ui_printf(ui, "[FILE] Received & SHA-256 verified: \"%s\" -> %s (sha256=%s)",
                  fname, path, computed_hex);
    } else {
        ui_printf(ui, "[FILE] WARNING: SHA-256 MISMATCH for \"%s\" (got %s)!",
                  fname, computed_hex);
    }
}

/* ---------------- Periodic Tick & Poll Timeout ---------------- */

void reliable_tick(reliable_t *r, uint64_t now_ms, db_t *db, ui_t *ui) {
    /* 1. Chat message retransmission (600ms, max 5 retries) */
    for (int i = 0; i < REL_MSG_QUEUE_CAP; i++) {
        rel_pending_msg_t *m = &r->out_msgs[i];
        if (!m->active) continue;
        if (now_ms - m->last_sent_ms >= REL_MSG_TIMEOUT_MS) {
            if (m->retries < REL_MSG_MAX_RETRIES) {
                m->retries++;
                m->last_sent_ms = now_ms;
                r->send_fn(r->send_ctx, PKT_MSG, 0, m->seq, m->data, m->len, true);
            } else {
                ui_printf(ui, "[WARN] Message #%u delivery failed after %d retries.",
                          m->seq, REL_MSG_MAX_RETRIES);
                m->active = false;
            }
        }
    }

    /* 2. Outgoing file transfer timers */
    file_tx_t *tx = &r->tx;
    if (tx->state == FTX_OFFER_SENT) {
        if (now_ms - tx->last_ctrl_ms >= 1000ULL) {
            if (tx->ctrl_retries < 20) {
                tx->ctrl_retries++;
                tx->last_ctrl_ms = now_ms;
                send_file_offer_pkt(r, true);
            } else {
                ui_printf(ui, "[FILE] Offer timed out for \"%s\".", tx->filename);
                if (db && tx->db_id > 0) db_file_update(db, tx->db_id, NULL, "timeout");
                tx_close_and_reset(tx, ui);
            }
        }
    } else if (tx->state == FTX_TRANSFERRING) {
        if (now_ms - tx->last_progress_ms >= REL_FILE_STALL_MS) {
            ui_printf(ui, "[FILE] Transfer stalled for \"%s\". Aborting.", tx->filename);
            if (db && tx->db_id > 0) db_file_update(db, tx->db_id, NULL, "failed");
            tx_close_and_reset(tx, ui);
        } else {
            int retried = 0;
            for (uint32_t s = tx->base_seq; s < tx->next_seq && retried < 8; s++) {
                ftx_slot_t *slot = &tx->window[s % REL_FILE_WINDOW_SIZE];
                if (slot->occupied && !slot->acked && slot->seq == s &&
                    now_ms - slot->last_sent_ms >= REL_FILE_RTO_MS) {
                    slot->last_sent_ms = now_ms;
                    r->send_fn(r->send_ctx, PKT_FILE_CHUNK,
                               (uint16_t)(tx->transfer_id & 0xFFFFU),
                               slot->seq, slot->data, slot->len, true);
                    retried++;
                }
            }
            if (tx_fill_window(r, now_ms, 8) < 0) {
                ui_printf(ui, "[FILE] Disk read error while sending \"%s\".", tx->filename);
                if (db && tx->db_id > 0) db_file_update(db, tx->db_id, NULL, "failed");
                tx_close_and_reset(tx, ui);
            }
        }
    } else if (tx->state == FTX_DONE_SENT) {
        if (now_ms - tx->last_ctrl_ms >= 500ULL) {
            if (tx->ctrl_retries < 15) {
                tx->ctrl_retries++;
                tx->last_ctrl_ms = now_ms;
                send_file_done_pkt(r, true);
            } else {
                ui_printf(ui, "[FILE] No final verification ACK for \"%s\".", tx->filename);
                if (db && tx->db_id > 0) db_file_update(db, tx->db_id, NULL, "timeout");
                tx_close_and_reset(tx, ui);
            }
        }
    }

    /* 3. Incoming file transfer delayed ACK & stall check */
    file_rx_t *rx = &r->rx;
    if (rx->state == FRX_RECEIVING) {
        if (rx->ack_pending && now_ms - rx->last_ack_ms >= 25ULL) {
            uint32_t sack = rx_build_sack_mask(rx);
            send_file_ack_pkt(r, rx->transfer_id, rx->base_seq, sack, FILE_ACK_STATUS_PROGRESS);
            rx->ack_pending = false;
            rx->since_ack_chunks = 0;
            rx->last_ack_ms = now_ms;
        }
        if (now_ms - rx->last_progress_ms >= REL_FILE_STALL_MS) {
            ui_printf(ui, "[FILE] Incoming transfer stalled for \"%s\". Aborting.", rx->filename);
            if (db && rx->db_id > 0) db_file_update(db, rx->db_id, NULL, "failed");
            rx_close_and_reset(rx, ui);
        }
    }
}

int reliable_poll_timeout_ms(const reliable_t *r, uint64_t now_ms) {
    (void)now_ms;
    if (r->tx.state == FTX_TRANSFERRING) {
        if (r->tx.next_seq < r->tx.total_chunks &&
            (r->tx.next_seq - r->tx.base_seq) < REL_FILE_WINDOW_SIZE) {
            return 1;
        }
        return 25;
    }
    if (r->rx.state == FRX_RECEIVING && r->rx.ack_pending) {
        return 10;
    }
    if (r->tx.state != FTX_IDLE || r->rx.state == FRX_RECEIVING) {
        return 50;
    }
    for (int i = 0; i < REL_MSG_QUEUE_CAP; i++) {
        if (r->out_msgs[i].active) {
            return 50;
        }
    }
    return 200;
}
