# NoRelay

Zero-dependency, single-threaded, encrypted P2P terminal chat and file transfer application written in pure C11 over a single UDP socket — no relay servers, no signaling servers, no external system libraries.

## Features
- **Zero External Dependencies:** Pure C11 + POSIX APIs with vendored SQLite Amalgamation (`-DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION`). Links only against `libc` (no OpenSSL, libsodium, libuv, ncurses, pthread, or system libsqlite3).
- **Single UDP Socket + STUN & Hole Punching:** Discovers external `IP:PORT` via RFC 5389 STUN (`XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS`), keeps NAT mappings alive every 8s while waiting, punches every 500ms, and automatically adapts to NAT port drift when a valid HMAC-authenticated packet arrives from a shifted source port.
- **Authenticated Encryption (RFC 8439):** Pure C SHA-256, HMAC-SHA256, HKDF-SHA256, and ChaCha20-Poly1305 AEAD. Per-session random 24-byte nonces derive directional `tx_key`/`rx_key` via HKDF-SHA256 (`info="norelay-v1"`). Enforces strict monotonic nonces, 64-bit sliding replay protection, and `secure_zero()` key wiping on exit.
- **Reliable Chat & Non-Blocking File Transfer:** 600ms/5-retry reliable chat messaging + Selective Repeat sliding-window file transfer (1200-byte chunks, 24-packet window, 32-bit SACK bitmask), path-traversal filename sanitization, live progress display, and end-to-end SHA-256 verification.
- **SQLite WAL History:** Persists connections, messages, and file transfers in `~/.norelay.db` using prepared statements.

## Build Instructions

### Linux (x86_64 / arm64)
```bash
make
```

### Android Termux
```bash
pkg install clang make
make CC=clang
```

*(If `vendor/sqlite3.c` and `vendor/sqlite3.h` are not present, run `make fetch-sqlite` first.)*

## Usage

### 1. Generate and share a Pre-Shared Key (PSK)
Generate a 256-bit key once (`0600` permissions, saved to `~/.norelay.key`) and copy it securely to your other device(s):
```bash
./norelay --gen-key
```

### 2. Start NoRelay on both peers
```bash
./norelay
```
Each side displays its external `IP:PORT` discovered via STUN. Exchange addresses out-of-band and type the peer's `IP:PORT` at the `peer ip:port> ` prompt (or pass `--peer <ip:port>` on the command line).

### CLI Options
```text
--gen-key            Generate a 32-byte PSK (0600) and exit
--key <path>         Path to PSK file (default: ~/.norelay.key)
--db <path>          Path to SQLite DB (default: ~/.norelay.db)
--downloads <dir>    Directory for received files (default: ./downloads)
--bind-port <port>   Local UDP bind port (default: 0)
--peer <ip:port>     Peer IP:PORT to connect immediately
--no-stun            Disable STUN discovery (for local/LAN testing)
```

### Interactive Commands
- `/send <path>` — Offer a file for transfer (chat remains active during transfer)
- `/accept` / `/reject` — Accept or reject an incoming file offer
- `/history [N]` — Show last N messages (default 20)
- `/files [N]` — Show last N file transfers (default 20)
- `/status` — Show connection state, addresses, and packet counters
- `/help` — Show command summary
- `/quit` — Send `BYE`, record disconnect time in SQLite, restore terminal, and exit

## Testing
Run both the official cryptographic test vectors (FIPS 180-4, RFC 4231, RFC 5869, RFC 8439) and the automated loopback end-to-end test (wrong PSK rejection, port-drift correction, bidirectional encrypted chat, SQLite logging, and 5.5 MB file transfer SHA-256 check):
```bash
make test
```
