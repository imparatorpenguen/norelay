#ifndef NORELAY_STUN_H
#define NORELAY_STUN_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define STUN_MAGIC_COOKIE 0x2112A442U
#define STUN_HDR_LEN      20U
#define STUN_TXID_LEN     12U

typedef struct {
    struct sockaddr_in server_addr;
    bool               has_server;
    char               server_name[128];
    uint8_t            last_txid[STUN_TXID_LEN];
    bool               pending;
    struct in_addr     mapped_ip;
    uint16_t           mapped_port; /* host byte order */
    bool               has_mapped;
} stun_client_t;

void stun_init(stun_client_t *sc);

/* Discover external IPv4:port synchronously at startup using the shared UDP socket.
   Returns 0 on success, -1 if all STUN servers failed. */
int  stun_discover(stun_client_t *sc, int sockfd);

/* Send a non-blocking STUN Binding Request to keep NAT mapping alive. */
int  stun_send_keepalive(stun_client_t *sc, int sockfd);

/* Check whether a received UDP datagram is a STUN Binding Response. */
bool stun_is_response(const uint8_t *buf, size_t len);

/* Parse a STUN Binding Response; updates mapped_ip/mapped_port if txid matches.
   Sets *changed = true if the mapped external address changed. Returns 0 if valid. */
int  stun_handle_response(stun_client_t *sc, const uint8_t *buf, size_t len, bool *changed);

/* Format mapped address as "a.b.c.d:port" */
void stun_format_mapped(const stun_client_t *sc, char *out, size_t out_size);

#endif /* NORELAY_STUN_H */
