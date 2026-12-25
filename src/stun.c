#define _POSIX_C_SOURCE 200809L

#include "stun.h"

#include "crypto.h"
#include "proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

typedef struct {
    const char *host;
    const char *port;
} stun_server_entry_t;

static const stun_server_entry_t STUN_SERVERS[] = {
    { "stun.cloudflare.com",            "3478"  },
    { "stun.l.google.com",              "19302" },
    { "stunserver2025.stunprotocol.org","3478"  }
};

#define STUN_MSG_BINDING_REQ  0x0001U
#define STUN_MSG_BINDING_RESP 0x0101U
#define STUN_ATTR_MAPPED      0x0001U
#define STUN_ATTR_XOR_MAPPED  0x0020U

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void stun_init(stun_client_t *sc) {
    memset(sc, 0, sizeof(*sc));
}

static int stun_resolve_ipv4(const char *host, const char *port, struct sockaddr_in *out) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0 || !res) {
        return -1;
    }

    memcpy(out, res->ai_addr, sizeof(*out));
    freeaddrinfo(res);
    return 0;
}

static int stun_send_request_to(int sockfd, const struct sockaddr_in *dst,
                                uint8_t txid[STUN_TXID_LEN]) {
    if (crypto_random_bytes(txid, STUN_TXID_LEN) != 0) {
        return -1;
    }

    uint8_t req[STUN_HDR_LEN];
    proto_put_u16(req + 0, STUN_MSG_BINDING_REQ);
    proto_put_u16(req + 2, 0);
    proto_put_u32(req + 4, STUN_MAGIC_COOKIE);
    memcpy(req + 8, txid, STUN_TXID_LEN);

    ssize_t n = sendto(sockfd, req, sizeof(req), 0,
                       (const struct sockaddr *)dst, sizeof(*dst));
    return (n == (ssize_t)sizeof(req)) ? 0 : -1;
}

bool stun_is_response(const uint8_t *buf, size_t len) {
    if (len < STUN_HDR_LEN) {
        return false;
    }
    uint16_t type   = proto_get_u16(buf + 0);
    uint32_t cookie = proto_get_u32(buf + 4);
    return (type == STUN_MSG_BINDING_RESP && cookie == STUN_MAGIC_COOKIE);
}

static int stun_parse_response_txid(const uint8_t *buf, size_t len,
                                    const uint8_t expected_txid[STUN_TXID_LEN],
                                    struct in_addr *out_ip, uint16_t *out_port) {
    if (!stun_is_response(buf, len)) {
        return -1;
    }
    uint16_t msg_len = proto_get_u16(buf + 2);
    if ((size_t)msg_len + STUN_HDR_LEN > len) {
        return -1;
    }
    if (memcmp(buf + 8, expected_txid, STUN_TXID_LEN) != 0) {
        return -1;
    }

    bool found_xor = false;
    bool found_mapped = false;
    struct in_addr mapped_ip = {0};
    uint16_t mapped_port = 0;

    size_t pos = STUN_HDR_LEN;
    size_t end = STUN_HDR_LEN + (size_t)msg_len;
    while (pos + 4 <= end) {
        uint16_t attr_type = proto_get_u16(buf + pos);
        uint16_t attr_len  = proto_get_u16(buf + pos + 2);
        pos += 4;
        if (pos + attr_len > end) {
            break;
        }

        if (attr_type == STUN_ATTR_XOR_MAPPED && attr_len >= 8) {
            uint8_t family = buf[pos + 1];
            if (family == 0x01) {
                uint16_t xport = proto_get_u16(buf + pos + 2);
                uint32_t xip   = proto_get_u32(buf + pos + 4);
                *out_port = (uint16_t)(xport ^ (uint16_t)(STUN_MAGIC_COOKIE >> 16));
                uint32_t ip_host = xip ^ STUN_MAGIC_COOKIE;
                out_ip->s_addr = htonl(ip_host);
                found_xor = true;
                break;
            }
        } else if (attr_type == STUN_ATTR_MAPPED && attr_len >= 8 && !found_mapped) {
            uint8_t family = buf[pos + 1];
            if (family == 0x01) {
                mapped_port = proto_get_u16(buf + pos + 2);
                uint32_t ip_host = proto_get_u32(buf + pos + 4);
                mapped_ip.s_addr = htonl(ip_host);
                found_mapped = true;
            }
        }

        /* Attributes are padded to 4-byte boundaries */
        size_t padded = ((size_t)attr_len + 3U) & ~(size_t)3U;
        pos += padded;
    }

    if (found_xor) {
        return 0;
    }
    if (found_mapped) {
        *out_ip = mapped_ip;
        *out_port = mapped_port;
        return 0;
    }
    return -1;
}

int stun_discover(stun_client_t *sc, int sockfd) {
    size_t count = sizeof(STUN_SERVERS) / sizeof(STUN_SERVERS[0]);

    for (size_t i = 0; i < count; i++) {
        struct sockaddr_in srv;
        if (stun_resolve_ipv4(STUN_SERVERS[i].host, STUN_SERVERS[i].port, &srv) != 0) {
            continue;
        }

        for (int attempt = 0; attempt < 2; attempt++) {
            uint8_t txid[STUN_TXID_LEN];
            if (stun_send_request_to(sockfd, &srv, txid) != 0) {
                break;
            }

            uint64_t deadline = monotonic_ms() + 1200ULL;
            for (;;) {
                uint64_t now = monotonic_ms();
                if (now >= deadline) break;
                int timeout = (int)(deadline - now);

                struct pollfd pfd;
                pfd.fd = sockfd;
                pfd.events = POLLIN;
                pfd.revents = 0;

                int prc = poll(&pfd, 1, timeout);
                if (prc <= 0) {
                    if (prc < 0 && errno == EINTR) continue;
                    break;
                }

                uint8_t buf[512];
                struct sockaddr_in from;
                socklen_t from_len = sizeof(from);
                ssize_t n = recvfrom(sockfd, buf, sizeof(buf), 0,
                                     (struct sockaddr *)&from, &from_len);
                if (n <= 0) continue;

                struct in_addr ip;
                uint16_t port = 0;
                if (stun_parse_response_txid(buf, (size_t)n, txid, &ip, &port) == 0) {
                    sc->server_addr = srv;
                    sc->has_server = true;
                    snprintf(sc->server_name, sizeof(sc->server_name), "%s:%s",
                             STUN_SERVERS[i].host, STUN_SERVERS[i].port);
                    sc->mapped_ip = ip;
                    sc->mapped_port = port;
                    sc->has_mapped = true;
                    sc->pending = false;
                    return 0;
                }
            }
        }
    }
    return -1;
}

int stun_send_keepalive(stun_client_t *sc, int sockfd) {
    if (!sc->has_server) {
        return -1;
    }
    if (stun_send_request_to(sockfd, &sc->server_addr, sc->last_txid) != 0) {
        return -1;
    }
    sc->pending = true;
    return 0;
}

int stun_handle_response(stun_client_t *sc, const uint8_t *buf, size_t len, bool *changed) {
    if (changed) *changed = false;
    if (!sc->pending) {
        return -1;
    }
    struct in_addr ip;
    uint16_t port = 0;
    if (stun_parse_response_txid(buf, len, sc->last_txid, &ip, &port) != 0) {
        return -1;
    }
    sc->pending = false;
    if (!sc->has_mapped || sc->mapped_ip.s_addr != ip.s_addr || sc->mapped_port != port) {
        if (changed && sc->has_mapped) {
            *changed = true;
        }
        sc->mapped_ip = ip;
        sc->mapped_port = port;
        sc->has_mapped = true;
    }
    return 0;
}

void stun_format_mapped(const stun_client_t *sc, char *out, size_t out_size) {
    if (!sc->has_mapped) {
        snprintf(out, out_size, "unknown");
        return;
    }
    char ip_str[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &sc->mapped_ip, ip_str, sizeof(ip_str))) {
        snprintf(out, out_size, "unknown");
        return;
    }
    snprintf(out, out_size, "%s:%u", ip_str, (unsigned int)sc->mapped_port);
}
