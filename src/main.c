#define _POSIX_C_SOURCE 200809L

#include "crypto.h"
#include "db.h"
#include "proto.h"
#include "reliable.h"
#include "stun.h"
#include "ui.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define STUN_KEEPALIVE_MS  8000ULL
#define PUNCH_INTERVAL_MS  500ULL
#define KEEPALIVE_MS       15000ULL
#define PEER_TIMEOUT_MS    45000ULL

typedef enum {
    STATE_WAIT_PEER = 0,
    STATE_PUNCHING,
    STATE_CONNECTED
} app_state_t;

typedef struct {
    int                sockfd;
    uint16_t           bound_port;
    bool               no_stun;
    char               key_path[512];
    char               db_path[512];
    char               downloads_dir[384];
    char               initial_peer[128];

    uint8_t            psk[CRYPTO_KEY_LEN];
    uint8_t            local_nonce[CRYPTO_NONCE_LEN];
    uint8_t            peer_nonce[CRYPTO_NONCE_LEN];
    bool               have_peer_nonce;
    uint8_t            tx_key[CRYPTO_KEY_LEN];
    uint8_t            rx_key[CRYPTO_KEY_LEN];
    bool               is_initiator;
    uint64_t           tx_nonce;
    replay_window_t    rx_replay;

    app_state_t        state;
    struct sockaddr_in peer_addr;
    bool               has_peer;
    char               peer_addr_str[64];
    char               local_addr_str[64];

    stun_client_t      stun;
    db_t               db;
    int64_t            conn_id;
    ui_t               ui;
    reliable_t         rel;

    uint64_t           last_stun_ms;
    uint64_t           last_punch_ms;
    uint64_t           last_keepalive_ms;
    uint64_t           last_rx_valid_ms;

    uint64_t           stat_sent;
    uint64_t           stat_recv;
    uint64_t           stat_retrans;
    bool               running;
} app_t;

static volatile sig_atomic_t g_signal_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_signal_stop = 1;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void format_sockaddr(const struct sockaddr_in *sa, char *out, size_t out_size) {
    char ip[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip))) {
        snprintf(out, out_size, "unknown");
        return;
    }
    snprintf(out, out_size, "%s:%u", ip, (unsigned int)ntohs(sa->sin_port));
}

static int parse_ip_port(const char *str, struct sockaddr_in *out) {
    const char *colon = strrchr(str, ':');
    if (!colon || colon == str || colon[1] == '\0') {
        return -1;
    }
    size_t ip_len = (size_t)(colon - str);
    if (ip_len >= INET_ADDRSTRLEN) {
        return -1;
    }
    char ip[INET_ADDRSTRLEN];
    memcpy(ip, str, ip_len);
    ip[ip_len] = '\0';

    char *endp = NULL;
    unsigned long port = strtoul(colon + 1, &endp, 10);
    if (!endp || *endp != '\0' || port == 0 || port > 65535UL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &out->sin_addr) != 1) {
        return -1;
    }
    return 0;
}

static void default_home_path(char *out, size_t out_size, const char *filename) {
    const char *home = getenv("HOME");
    if (home && home[0] != '\0') {
        snprintf(out, out_size, "%s/%s", home, filename);
    } else {
        snprintf(out, out_size, "./%s", filename);
    }
}

static const char *state_name(app_state_t st) {
    switch (st) {
        case STATE_WAIT_PEER: return "WAIT_PEER";
        case STATE_PUNCHING:  return "PUNCHING";
        case STATE_CONNECTED: return "CONNECTED";
    }
    return "UNKNOWN";
}

/* ---------------- Packet Transmission ---------------- */

static int app_send_raw(app_t *app, const uint8_t *buf, size_t len, bool is_retransmit) {
    if (!app->has_peer) {
        return -1;
    }
    ssize_t n = sendto(app->sockfd, buf, len, 0,
                       (const struct sockaddr *)&app->peer_addr, sizeof(app->peer_addr));
    if (n < 0) {
        return -1;
    }
    app->stat_sent++;
    if (is_retransmit) {
        app->stat_retrans++;
    }
    return 0;
}

static int app_send_handshake(app_t *app, uint8_t type, bool is_retransmit) {
    uint8_t pkt[PROTO_HS_PKT_LEN];
    size_t pkt_len = 0;
    uint16_t flags = app->have_peer_nonce ? 1U : 0U;
    const uint8_t *peer_n = app->have_peer_nonce ? app->peer_nonce : NULL;

    if (proto_encode_handshake(type, flags, app->local_nonce, peer_n,
                               app->psk, pkt, &pkt_len) != 0) {
        return -1;
    }
    return app_send_raw(app, pkt, pkt_len, is_retransmit);
}

static int app_send_encrypted(void *ctx, uint8_t type, uint16_t flags,
                              uint32_t seq, const uint8_t *payload, uint16_t len,
                              bool is_retransmit) {
    app_t *app = (app_t *)ctx;
    if (!app->have_peer_nonce) {
        return -1;
    }

    proto_hdr_t hdr;
    hdr.magic     = PROTO_MAGIC;
    hdr.version   = PROTO_VERSION;
    hdr.type      = type;
    hdr.flags     = flags;
    hdr.len       = len;
    hdr.pkt_nonce = ++app->tx_nonce;
    hdr.seq       = seq;

    uint8_t pkt[PROTO_MAX_PACKET];
    size_t pkt_len = 0;
    if (proto_encrypt_packet(&hdr, payload, app->tx_key, pkt, &pkt_len) != 0) {
        return -1;
    }
    return app_send_raw(app, pkt, pkt_len, is_retransmit);
}

/* ---------------- Session State Transitions ---------------- */

static void app_clear_session_keys(app_t *app) {
    secure_zero(app->tx_key, sizeof(app->tx_key));
    secure_zero(app->rx_key, sizeof(app->rx_key));
    secure_zero(app->peer_nonce, sizeof(app->peer_nonce));
    app->have_peer_nonce = false;
    app->tx_nonce = 0;
    replay_window_init(&app->rx_replay);
}

static void app_end_db_connection(app_t *app) {
    if (app->conn_id > 0) {
        db_connection_end(&app->db, app->conn_id);
        app->conn_id = 0;
    }
}

static int app_enter_punching(app_t *app, uint64_t t_now) {
    app_end_db_connection(app);
    reliable_reset_session(&app->rel, &app->db, &app->ui);
    app_clear_session_keys(app);

    if (crypto_random_bytes(app->local_nonce, CRYPTO_NONCE_LEN) != 0) {
        ui_printf(&app->ui, "[ERROR] Failed to generate random session nonce.");
        return -1;
    }

    app->state = STATE_PUNCHING;
    app->last_punch_ms = t_now;
    ui_set_prompt(&app->ui, "punching> ");
    ui_printf(&app->ui, "[PUNCH] Punching peer %s ...", app->peer_addr_str);
    app_send_handshake(app, PKT_HANDSHAKE_INIT, false);
    return 0;
}

static void app_enter_connected(app_t *app, uint64_t t_now) {
    app->state = STATE_CONNECTED;
    app->last_rx_valid_ms = t_now;
    app->last_keepalive_ms = t_now;

    app_end_db_connection(app);
    db_connection_start(&app->db, app->local_addr_str, app->peer_addr_str, &app->conn_id);

    ui_set_prompt(&app->ui, "chat> ");
    ui_printf(&app->ui, "[CONNECTED] Encrypted session with %s (role: %s)",
              app->peer_addr_str, app->is_initiator ? "initiator" : "responder");
}

static void app_maybe_update_peer_port(app_t *app, const struct sockaddr_in *from) {
    if (!app->has_peer) return;
    if (from->sin_addr.s_addr == app->peer_addr.sin_addr.s_addr &&
        from->sin_port != app->peer_addr.sin_port) {
        app->peer_addr.sin_port = from->sin_port;
        format_sockaddr(&app->peer_addr, app->peer_addr_str, sizeof(app->peer_addr_str));
        ui_printf(&app->ui, "[NAT] Peer port shifted; updated target to %s", app->peer_addr_str);
    }
}

/* ---------------- Incoming UDP Packet Handling ---------------- */

static void app_handle_handshake(app_t *app, const uint8_t *buf, size_t len,
                                 const struct sockaddr_in *from, uint64_t t_now) {
    if (app->state == STATE_WAIT_PEER) {
        return;
    }

    proto_hdr_t hdr;
    uint8_t remote_nonce[CRYPTO_NONCE_LEN];
    uint8_t echoed_nonce[CRYPTO_NONCE_LEN];

    if (proto_decode_handshake(buf, len, app->psk, &hdr, remote_nonce, echoed_nonce) != 0) {
        /* Invalid HMAC or wrong PSK: silently drop */
        return;
    }

    /* Require matching peer IP (port may drift due to NAT) */
    if (from->sin_addr.s_addr != app->peer_addr.sin_addr.s_addr) {
        return;
    }

    app->stat_recv++;
    app_maybe_update_peer_port(app, from);

    bool echoed_ours = (ct_memcmp(echoed_nonce, app->local_nonce, CRYPTO_NONCE_LEN) == 0);

    if (app->state == STATE_PUNCHING) {
        if (hdr.type == PKT_HANDSHAKE_INIT) {
            if (!app->have_peer_nonce ||
                memcmp(app->peer_nonce, remote_nonce, CRYPTO_NONCE_LEN) != 0) {
                memcpy(app->peer_nonce, remote_nonce, CRYPTO_NONCE_LEN);
                app->have_peer_nonce = true;
                if (crypto_derive_session_keys(app->psk, app->local_nonce, app->peer_nonce,
                                               app->tx_key, app->rx_key, &app->is_initiator) != 0) {
                    crypto_random_bytes(app->local_nonce, CRYPTO_NONCE_LEN);
                    app->have_peer_nonce = false;
                    return;
                }
                app->tx_nonce = 0;
                replay_window_init(&app->rx_replay);
            }
            app_send_handshake(app, PKT_HANDSHAKE_RESP, false);
            if (echoed_ours) {
                app_enter_connected(app, t_now);
            }
        } else if (hdr.type == PKT_HANDSHAKE_RESP) {
            if (!echoed_ours) {
                return;
            }
            if (!app->have_peer_nonce ||
                memcmp(app->peer_nonce, remote_nonce, CRYPTO_NONCE_LEN) != 0) {
                memcpy(app->peer_nonce, remote_nonce, CRYPTO_NONCE_LEN);
                app->have_peer_nonce = true;
                if (crypto_derive_session_keys(app->psk, app->local_nonce, app->peer_nonce,
                                               app->tx_key, app->rx_key, &app->is_initiator) != 0) {
                    crypto_random_bytes(app->local_nonce, CRYPTO_NONCE_LEN);
                    app->have_peer_nonce = false;
                    return;
                }
                app->tx_nonce = 0;
                replay_window_init(&app->rx_replay);
            }
            app_send_handshake(app, PKT_HANDSHAKE_RESP, false);
            app_enter_connected(app, t_now);
        }
        return;
    }

    /* STATE_CONNECTED */
    if (memcmp(app->peer_nonce, remote_nonce, CRYPTO_NONCE_LEN) == 0) {
        if (hdr.type == PKT_HANDSHAKE_INIT || !echoed_ours) {
            app_send_handshake(app, PKT_HANDSHAKE_RESP, false);
        }
        app->last_rx_valid_ms = t_now;
    } else if (hdr.type == PKT_HANDSHAKE_INIT) {
        /* Peer restarted or re-punched with a new nonce -> establish fresh session */
        reliable_reset_session(&app->rel, &app->db, &app->ui);
        memcpy(app->peer_nonce, remote_nonce, CRYPTO_NONCE_LEN);
        app->have_peer_nonce = true;
        if (crypto_derive_session_keys(app->psk, app->local_nonce, app->peer_nonce,
                                       app->tx_key, app->rx_key, &app->is_initiator) == 0) {
            app->tx_nonce = 0;
            replay_window_init(&app->rx_replay);
            app_send_handshake(app, PKT_HANDSHAKE_RESP, false);
            app_enter_connected(app, t_now);
        }
    }
}

static void app_handle_encrypted(app_t *app, const uint8_t *buf, size_t len,
                                 const struct sockaddr_in *from, uint64_t t_now) {
    if (!app->have_peer_nonce) {
        return;
    }
    if (from->sin_addr.s_addr != app->peer_addr.sin_addr.s_addr) {
        return;
    }

    proto_hdr_t hdr;
    uint8_t payload[PROTO_MAX_PAYLOAD];
    if (proto_decrypt_packet(buf, len, app->rx_key, &app->rx_replay, &hdr, payload) != 0) {
        return;
    }

    app->stat_recv++;
    app_maybe_update_peer_port(app, from);
    app->last_rx_valid_ms = t_now;

    if (app->state == STATE_PUNCHING) {
        app_enter_connected(app, t_now);
    }

    switch (hdr.type) {
        case PKT_KEEPALIVE:
            break;
        case PKT_MSG:
            reliable_on_msg(&app->rel, hdr.seq, payload, hdr.len,
                            &app->db, app->conn_id, app->peer_addr_str, &app->ui);
            break;
        case PKT_MSG_ACK:
            reliable_on_msg_ack(&app->rel, hdr.seq, &app->db);
            break;
        case PKT_FILE_OFFER:
            reliable_on_file_offer(&app->rel, hdr.seq, payload, hdr.len, &app->ui);
            break;
        case PKT_FILE_ACCEPT:
            reliable_on_file_accept(&app->rel, hdr.seq, t_now, &app->db, &app->ui);
            break;
        case PKT_FILE_REJECT:
            reliable_on_file_reject(&app->rel, hdr.seq, &app->db, &app->ui);
            break;
        case PKT_FILE_CHUNK:
            reliable_on_file_chunk(&app->rel, hdr.flags, hdr.seq, payload, hdr.len,
                                   t_now, &app->db, &app->ui);
            break;
        case PKT_FILE_ACK:
            reliable_on_file_ack(&app->rel, hdr.flags, hdr.seq, payload, hdr.len,
                                 t_now, &app->db, &app->ui);
            break;
        case PKT_FILE_DONE:
            reliable_on_file_done(&app->rel, hdr.seq, payload, hdr.len, &app->db, &app->ui);
            break;
        case PKT_BYE:
            ui_printf(&app->ui, "[INFO] Peer %s disconnected (BYE).", app->peer_addr_str);
            app_end_db_connection(app);
            reliable_reset_session(&app->rel, &app->db, &app->ui);
            app_clear_session_keys(app);
            app->state = STATE_WAIT_PEER;
            app->has_peer = false;
            snprintf(app->peer_addr_str, sizeof(app->peer_addr_str), "none");
            ui_set_prompt(&app->ui, "peer ip:port> ");
            break;
        default:
            break;
    }
}

static void app_drain_udp(app_t *app, uint64_t t_now) {
    uint8_t buf[2048];
    for (int i = 0; i < 64; i++) {
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(app->sockfd, buf, sizeof(buf), 0,
                             (struct sockaddr *)&from, &from_len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                break;
            }
            break;
        }
        if (n == 0) continue;

        size_t ulen = (size_t)n;

        /* Multiplex STUN responses on the same UDP socket */
        if (stun_is_response(buf, ulen)) {
            bool changed = false;
            if (stun_handle_response(&app->stun, buf, ulen, &changed) == 0) {
                stun_format_mapped(&app->stun, app->local_addr_str, sizeof(app->local_addr_str));
                if (changed) {
                    ui_printf(&app->ui, "[STUN] External address updated: %s", app->local_addr_str);
                }
            }
            continue;
        }

        if (ulen < PROTO_HDR_LEN) {
            continue;
        }
        uint16_t magic = proto_get_u16(buf);
        if (magic != PROTO_MAGIC) {
            continue;
        }

        uint8_t type = buf[3];
        if (type == PKT_HANDSHAKE_INIT || type == PKT_HANDSHAKE_RESP) {
            app_handle_handshake(app, buf, ulen, &from, t_now);
        } else {
            app_handle_encrypted(app, buf, ulen, &from, t_now);
        }
    }
}

/* ---------------- Database Listing Callbacks ---------------- */

static void on_history_row(const char *ts, const char *dir, const char *peer,
                           const char *content, int delivered, void *ud) {
    ui_t *ui = (ui_t *)ud;
    const char *arrow = (strcmp(dir, "out") == 0) ? "->" : "<-";
    const char *mark  = (strcmp(dir, "out") == 0) ? (delivered ? " [ok]" : " [pending]") : "";
    ui_printf(ui, "  %s %s %s: %s%s", ts, arrow, peer, content, mark);
}

static void on_file_row(const char *ts, const char *dir, const char *peer,
                        const char *filename, int64_t fsize, const char *sha256_hex,
                        const char *status, void *ud) {
    ui_t *ui = (ui_t *)ud;
    const char *arrow = (strcmp(dir, "out") == 0) ? "->" : "<-";
    ui_printf(ui, "  %s %s %s | %s (%lld B) [%s] sha256=%.16s...",
              ts, arrow, peer, filename, (long long)fsize, status,
              (sha256_hex && sha256_hex[0]) ? sha256_hex : "none");
}

/* ---------------- User Input Command Processing ---------------- */

static void app_handle_line(app_t *app, const char *line, uint64_t t_now) {
    while (*line == ' ' || *line == '\t') line++;
    if (*line == '\0') {
        return;
    }

    if (strcmp(line, "/quit") == 0) {
        if (app->state == STATE_CONNECTED) {
            app_send_encrypted(app, PKT_BYE, 0, 0, NULL, 0, false);
        }
        app->running = false;
        return;
    }

    if (strcmp(line, "/help") == 0) {
        ui_print_help(&app->ui);
        return;
    }

    if (strcmp(line, "/status") == 0) {
        ui_printf(&app->ui, "Status:");
        ui_printf(&app->ui, "  State:         %s", state_name(app->state));
        ui_printf(&app->ui, "  Local addr:    %s (udp port %u)", app->local_addr_str, (unsigned int)app->bound_port);
        ui_printf(&app->ui, "  Peer addr:     %s", app->has_peer ? app->peer_addr_str : "none");
        ui_printf(&app->ui, "  Packets:       sent=%llu recv=%llu retrans=%llu",
                  (unsigned long long)app->stat_sent,
                  (unsigned long long)app->stat_recv,
                  (unsigned long long)app->stat_retrans);
        return;
    }

    if (strncmp(line, "/history", 8) == 0 && (line[8] == '\0' || line[8] == ' ')) {
        int limit = 20;
        if (line[8] == ' ') {
            int parsed = atoi(line + 9);
            if (parsed > 0) limit = parsed;
        }
        ui_printf(&app->ui, "Message history (last %d):", limit);
        int cnt = db_list_history(&app->db, limit, on_history_row, &app->ui);
        if (cnt <= 0) {
            ui_printf(&app->ui, "  (empty)");
        }
        return;
    }

    if (strncmp(line, "/files", 6) == 0 && (line[6] == '\0' || line[6] == ' ')) {
        int limit = 20;
        if (line[6] == ' ') {
            int parsed = atoi(line + 7);
            if (parsed > 0) limit = parsed;
        }
        ui_printf(&app->ui, "File transfers (last %d):", limit);
        int cnt = db_list_files(&app->db, limit, on_file_row, &app->ui);
        if (cnt <= 0) {
            ui_printf(&app->ui, "  (empty)");
        }
        return;
    }

    if (strncmp(line, "/send ", 6) == 0) {
        if (app->state != STATE_CONNECTED) {
            ui_printf(&app->ui, "[WARN] Not connected to a peer.");
            return;
        }
        const char *path = line + 6;
        while (*path == ' ') path++;
        if (*path == '\0') {
            ui_printf(&app->ui, "Usage: /send <filepath>");
            return;
        }
        reliable_file_send(&app->rel, path, t_now, &app->db, app->conn_id,
                           app->peer_addr_str, &app->ui);
        return;
    }

    if (strcmp(line, "/accept") == 0) {
        if (app->state != STATE_CONNECTED) {
            ui_printf(&app->ui, "[WARN] Not connected to a peer.");
            return;
        }
        reliable_file_accept(&app->rel, t_now, &app->db, app->conn_id,
                             app->peer_addr_str, &app->ui);
        return;
    }

    if (strcmp(line, "/reject") == 0) {
        if (app->state != STATE_CONNECTED) {
            ui_printf(&app->ui, "[WARN] Not connected to a peer.");
            return;
        }
        reliable_file_reject(&app->rel, &app->db, app->conn_id,
                             app->peer_addr_str, &app->ui);
        return;
    }

    if (line[0] == '/') {
        ui_printf(&app->ui, "[WARN] Unknown command: %s (type /help)", line);
        return;
    }

    /* Non-command line: either peer address in WAIT_PEER or chat message in CONNECTED */
    if (app->state == STATE_WAIT_PEER) {
        struct sockaddr_in sa;
        if (parse_ip_port(line, &sa) != 0) {
            ui_printf(&app->ui, "[WARN] Enter peer address as IP:PORT (e.g. 203.0.113.5:54321)");
            return;
        }
        app->peer_addr = sa;
        app->has_peer = true;
        format_sockaddr(&sa, app->peer_addr_str, sizeof(app->peer_addr_str));
        app_enter_punching(app, t_now);
        return;
    }

    if (app->state == STATE_PUNCHING) {
        ui_printf(&app->ui, "[WARN] Still connecting to %s; please wait...", app->peer_addr_str);
        return;
    }

    reliable_send_msg(&app->rel, line, t_now, &app->db, app->conn_id,
                      app->peer_addr_str, &app->ui);
}

/* ---------------- Periodic Timers ---------------- */

static void app_tick(app_t *app, uint64_t t_now) {
    if (app->state == STATE_WAIT_PEER) {
        if (!app->no_stun && app->stun.has_server &&
            t_now - app->last_stun_ms >= STUN_KEEPALIVE_MS) {
            stun_send_keepalive(&app->stun, app->sockfd);
            app->last_stun_ms = t_now;
        }
    } else if (app->state == STATE_PUNCHING) {
        if (t_now - app->last_punch_ms >= PUNCH_INTERVAL_MS) {
            uint8_t hs_type = app->have_peer_nonce ? PKT_HANDSHAKE_RESP : PKT_HANDSHAKE_INIT;
            app_send_handshake(app, hs_type, true);
            app->last_punch_ms = t_now;
        }
    } else if (app->state == STATE_CONNECTED) {
        if (t_now - app->last_rx_valid_ms >= PEER_TIMEOUT_MS) {
            ui_printf(&app->ui, "[WARN] Peer %s timed out (45s). Re-initiating handshake...",
                      app->peer_addr_str);
            app_enter_punching(app, t_now);
            return;
        }
        if (t_now - app->last_keepalive_ms >= KEEPALIVE_MS) {
            app_send_encrypted(app, PKT_KEEPALIVE, 0, 0, NULL, 0, false);
            app->last_keepalive_ms = t_now;
        }
        reliable_tick(&app->rel, t_now, &app->db, &app->ui);
    }
}

/* ---------------- CLI & Entrypoint ---------------- */

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "Options:\n"
        "  --gen-key            Generate a 32-byte PSK (0600) and exit\n"
        "  --key <path>         Path to PSK file (default: ~/.norelay.key)\n"
        "  --db <path>          Path to SQLite DB (default: ~/.norelay.db)\n"
        "  --downloads <dir>    Directory for received files (default: ./downloads)\n"
        "  --bind-port <port>   Local UDP bind port (default: 0 / ephemeral)\n"
        "  --peer <ip:port>     Peer IP:PORT to connect immediately\n"
        "  --no-stun            Disable STUN discovery (for local/LAN tests)\n"
        "  -h, --help           Show this help\n",
        prog);
}

int main(int argc, char **argv) {
    app_t app;
    memset(&app, 0, sizeof(app));
    app.sockfd = -1;
    app.running = true;

    default_home_path(app.key_path, sizeof(app.key_path), ".norelay.key");
    default_home_path(app.db_path, sizeof(app.db_path), ".norelay.db");
    snprintf(app.downloads_dir, sizeof(app.downloads_dir), "./downloads");
    snprintf(app.peer_addr_str, sizeof(app.peer_addr_str), "none");

    bool do_gen_key = false;
    uint16_t bind_port = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gen-key") == 0) {
            do_gen_key = true;
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            snprintf(app.key_path, sizeof(app.key_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            snprintf(app.db_path, sizeof(app.db_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--downloads") == 0 && i + 1 < argc) {
            snprintf(app.downloads_dir, sizeof(app.downloads_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--bind-port") == 0 && i + 1 < argc) {
            unsigned long p = strtoul(argv[++i], NULL, 10);
            if (p > 65535UL) {
                fprintf(stderr, "Invalid --bind-port value.\n");
                return 1;
            }
            bind_port = (uint16_t)p;
        } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
            snprintf(app.initial_peer, sizeof(app.initial_peer), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--no-stun") == 0) {
            app.no_stun = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (do_gen_key) {
        if (crypto_gen_psk_file(app.key_path) != 0) {
            fprintf(stderr, "Failed to generate PSK at %s: %s\n", app.key_path, strerror(errno));
            return 1;
        }
        printf("Generated 256-bit PSK at %s (mode 0600).\n", app.key_path);
        return 0;
    }

    if (crypto_load_psk_file(app.key_path, app.psk) != 0) {
        fprintf(stderr, "Failed to load PSK from %s. Run '%s --gen-key' first.\n",
                app.key_path, argv[0]);
        return 1;
    }

    if (db_open(&app.db, app.db_path) != 0) {
        fprintf(stderr, "Failed to open SQLite database at %s.\n", app.db_path);
        secure_zero(app.psk, sizeof(app.psk));
        return 1;
    }

    /* Create and bind single IPv4 UDP socket */
    app.sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (app.sockfd < 0) {
        perror("socket");
        db_close(&app.db);
        secure_zero(app.psk, sizeof(app.psk));
        return 1;
    }

    int rcvbuf = 512 * 1024;
    int sndbuf = 512 * 1024;
    (void)setsockopt(app.sockfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    (void)setsockopt(app.sockfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(bind_port);

    if (bind(app.sockfd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        perror("bind");
        close(app.sockfd);
        db_close(&app.db);
        secure_zero(app.psk, sizeof(app.psk));
        return 1;
    }

    struct sockaddr_in actual_addr;
    socklen_t actual_len = sizeof(actual_addr);
    if (getsockname(app.sockfd, (struct sockaddr *)&actual_addr, &actual_len) == 0) {
        app.bound_port = ntohs(actual_addr.sin_port);
    }

    /* Install signal handlers */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    /* STUN discovery before enabling raw terminal / non-blocking socket */
    stun_init(&app.stun);
    if (!app.no_stun) {
        if (stun_discover(&app.stun, app.sockfd) == 0) {
            stun_format_mapped(&app.stun, app.local_addr_str, sizeof(app.local_addr_str));
        } else {
            snprintf(app.local_addr_str, sizeof(app.local_addr_str),
                     "0.0.0.0:%u", (unsigned int)app.bound_port);
        }
    } else {
        snprintf(app.local_addr_str, sizeof(app.local_addr_str),
                 "127.0.0.1:%u", (unsigned int)app.bound_port);
    }

    /* Set UDP socket non-blocking for main poll() loop */
    int fl = fcntl(app.sockfd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(app.sockfd, F_SETFL, fl | O_NONBLOCK);
    }

    ui_init(&app.ui);
    reliable_init(&app.rel, app_send_encrypted, &app, app.downloads_dir);

    uint64_t t_start = now_ms();
    app.last_stun_ms = t_start;

    ui_printf(&app.ui, "=== NoRelay P2P Encrypted Terminal Chat & File Transfer ===");
    if (!app.no_stun && app.stun.has_mapped) {
        ui_printf(&app.ui, "External address (via %s): %s", app.stun.server_name, app.local_addr_str);
    } else if (!app.no_stun) {
        ui_printf(&app.ui, "[WARN] STUN discovery failed; local UDP port: %u", (unsigned int)app.bound_port);
    } else {
        ui_printf(&app.ui, "Local address (STUN disabled): %s", app.local_addr_str);
    }

    if (app.initial_peer[0] != '\0') {
        if (parse_ip_port(app.initial_peer, &app.peer_addr) != 0) {
            ui_printf(&app.ui, "[ERROR] Invalid --peer address: %s", app.initial_peer);
            app.running = false;
        } else {
            app.has_peer = true;
            format_sockaddr(&app.peer_addr, app.peer_addr_str, sizeof(app.peer_addr_str));
            app_enter_punching(&app, t_start);
        }
    } else {
        app.state = STATE_WAIT_PEER;
        ui_set_prompt(&app.ui, "peer ip:port> ");
        ui_printf(&app.ui, "Enter peer IP:PORT to connect (or /help for commands):");
    }

    /* Main single-threaded poll() event loop */
    while (app.running && !g_signal_stop) {
        struct pollfd pfds[2];
        nfds_t nfds = 0;

        pfds[nfds].fd = app.sockfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        int stdin_idx = -1;
        if (!app.ui.stdin_eof) {
            stdin_idx = (int)nfds;
            pfds[nfds].fd = STDIN_FILENO;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        uint64_t t_now = now_ms();
        int timeout_ms = 200;
        if (app.state == STATE_CONNECTED) {
            timeout_ms = reliable_poll_timeout_ms(&app.rel, t_now);
        } else if (app.state == STATE_PUNCHING) {
            timeout_ms = 100;
        }

        int prc = poll(pfds, nfds, timeout_ms);
        t_now = now_ms();

        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (prc > 0) {
            if (pfds[0].revents & POLLIN) {
                app_drain_udp(&app, t_now);
            }
            if (stdin_idx >= 0 && (pfds[stdin_idx].revents & (POLLIN | POLLHUP))) {
                char line[UI_INPUT_MAX];
                int r = ui_handle_stdin(&app.ui, line, sizeof(line));
                if (r == 1) {
                    app_handle_line(&app, line, t_now);
                }
            }
        }

        if (app.running && !g_signal_stop) {
            app_tick(&app, t_now);
        }
    }

    /* Clean shutdown */
    if (g_signal_stop && app.state == STATE_CONNECTED) {
        app_send_encrypted(&app, PKT_BYE, 0, 0, NULL, 0, false);
    }

    app_end_db_connection(&app);
    reliable_reset_session(&app.rel, &app.db, &app.ui);
    app_clear_session_keys(&app);
    secure_zero(app.psk, sizeof(app.psk));
    secure_zero(app.local_nonce, sizeof(app.local_nonce));

    db_close(&app.db);
    ui_cleanup(&app.ui);
    if (app.sockfd >= 0) {
        close(app.sockfd);
    }
    return 0;
}
