#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT_DIR/norelay"

if [[ ! -x "$BIN" ]]; then
    echo "ERROR: $BIN not found or not executable. Build with 'make' first." >&2
    exit 1
fi

TMPDIR_TEST="$(mktemp -d "${TMPDIR:-/tmp}/norelay-test.XXXXXX")"
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

wait_for_pattern() {
    local file="$1"
    local pattern="$2"
    local timeout_sec="${3:-15}"
    local tries=$((timeout_sec * 10))
    for ((i = 0; i < tries; i++)); do
        if grep -qF "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    echo "TIMEOUT waiting for '$pattern' in $file" >&2
    echo "--- $file ---" >&2
    cat "$file" >&2 || true
    return 1
}

echo "=== Test 1: PSK Generation & Permissions (0600) ==="
KEY_A="$TMPDIR_TEST/key_a.key"
KEY_WRONG="$TMPDIR_TEST/key_wrong.key"
"$BIN" --gen-key --key "$KEY_A"
"$BIN" --gen-key --key "$KEY_WRONG"

PERM="$(stat -c '%a' "$KEY_A")"
if [[ "$PERM" != "600" ]]; then
    echo "FAIL: Expected key permissions 600, got $PERM" >&2
    exit 1
fi
echo "PASS: PSK generated with mode 0600"

echo "=== Test 2: Wrong PSK Rejection ==="
PORT_W1=41101
PORT_W2=41102
LOG_W1="$TMPDIR_TEST/wrong1.log"
LOG_W2="$TMPDIR_TEST/wrong2.log"
FIFO_W1="$TMPDIR_TEST/fifo_w1"
FIFO_W2="$TMPDIR_TEST/fifo_w2"
mkfifo "$FIFO_W1" "$FIFO_W2"

"$BIN" --no-stun --key "$KEY_A" --db "$TMPDIR_TEST/w1.db" \
    --bind-port "$PORT_W1" --peer "127.0.0.1:$PORT_W2" < "$FIFO_W1" > "$LOG_W1" 2>&1 &
PID_W1=$!
PIDS+=("$PID_W1")
exec 3>"$FIFO_W1"

"$BIN" --no-stun --key "$KEY_WRONG" --db "$TMPDIR_TEST/w2.db" \
    --bind-port "$PORT_W2" --peer "127.0.0.1:$PORT_W1" < "$FIFO_W2" > "$LOG_W2" 2>&1 &
PID_W2=$!
PIDS+=("$PID_W2")
exec 4>"$FIFO_W2"

sleep 2
if grep -qF "[CONNECTED]" "$LOG_W1" || grep -qF "[CONNECTED]" "$LOG_W2"; then
    echo "FAIL: Peers connected despite mismatched PSK!" >&2
    cat "$LOG_W1" "$LOG_W2" >&2
    exit 1
fi

echo "/quit" >&3
echo "/quit" >&4
exec 3>&- 4>&-
wait "$PID_W1" || true
wait "$PID_W2" || true
echo "PASS: Mismatched PSK rejected cleanly"

echo "=== Test 3: Port-Drift Hole Punching, Encrypted Chat, SQLite, & 5.5 MB File Transfer ==="
PORT_A=41201
PORT_B_ACTUAL=41202
PORT_B_STALE=41299

LOG_A="$TMPDIR_TEST/peer_a.log"
LOG_B="$TMPDIR_TEST/peer_b.log"
DB_A="$TMPDIR_TEST/peer_a.db"
DB_B="$TMPDIR_TEST/peer_b.db"
DL_A="$TMPDIR_TEST/downloads_a"
DL_B="$TMPDIR_TEST/downloads_b"
FIFO_A="$TMPDIR_TEST/fifo_a"
FIFO_B="$TMPDIR_TEST/fifo_b"
mkfifo "$FIFO_A" "$FIFO_B"

# Peer A initially targets stale port (PORT_B_STALE) to test automatic port-drift correction!
"$BIN" --no-stun --key "$KEY_A" --db "$DB_A" --downloads "$DL_A" \
    --bind-port "$PORT_A" --peer "127.0.0.1:$PORT_B_STALE" < "$FIFO_A" > "$LOG_A" 2>&1 &
PID_A=$!
PIDS+=("$PID_A")
exec 5>"$FIFO_A"

# Peer B binds to PORT_B_ACTUAL and targets PORT_A
"$BIN" --no-stun --key "$KEY_A" --db "$DB_B" --downloads "$DL_B" \
    --bind-port "$PORT_B_ACTUAL" --peer "127.0.0.1:$PORT_A" < "$FIFO_B" > "$LOG_B" 2>&1 &
PID_B=$!
PIDS+=("$PID_B")
exec 6>"$FIFO_B"

wait_for_pattern "$LOG_A" "[NAT] Peer port shifted; updated target to 127.0.0.1:$PORT_B_ACTUAL" 10
wait_for_pattern "$LOG_A" "[CONNECTED]" 10
wait_for_pattern "$LOG_B" "[CONNECTED]" 10
echo "PASS: Port-drift auto-correction & mutual PSK handshake succeeded"

# Bidirectional encrypted chat
echo "Hello from Peer A - merhaba dunya!" >&5
wait_for_pattern "$LOG_B" "[peer] Hello from Peer A - merhaba dunya!" 10

echo "Reply from Peer B - encrypted ok!" >&6
wait_for_pattern "$LOG_A" "[peer] Reply from Peer B - encrypted ok!" 10
echo "PASS: Bidirectional encrypted chat delivered"

# Generate 5.5 MB random test file (non-multiple of 1200 bytes to test tail chunk)
SRC_FILE="$TMPDIR_TEST/payload_5mb.bin"
dd if=/dev/urandom of="$SRC_FILE" bs=1024 count=5632 status=none
# Append 333 extra bytes so size = 5,767,501 bytes (5.5 MB + 333 B)
dd if=/dev/urandom bs=333 count=1 status=none >> "$SRC_FILE"
SRC_SHA="$(sha256sum "$SRC_FILE" | awk '{print $1}')"
echo "Generated test file: $(stat -c '%s' "$SRC_FILE") bytes (sha256=$SRC_SHA)"

echo "/send $SRC_FILE" >&5
wait_for_pattern "$LOG_B" "[FILE] Incoming offer: \"payload_5mb.bin\"" 10

echo "/accept" >&6
# Send chat messages concurrently while file is transferring
echo "Concurrent chat while file transfers" >&5
echo "Concurrent reply from B" >&6

wait_for_pattern "$LOG_B" "[FILE] Received & SHA-256 verified: \"payload_5mb.bin\"" 30
wait_for_pattern "$LOG_A" "[FILE] Transfer complete & verified by peer: \"payload_5mb.bin\"" 30
wait_for_pattern "$LOG_B" "[peer] Concurrent chat while file transfers" 10
wait_for_pattern "$LOG_A" "[peer] Concurrent reply from B" 10

DST_FILE="$DL_B/payload_5mb.bin"
if [[ ! -f "$DST_FILE" ]]; then
    echo "FAIL: Downloaded file missing at $DST_FILE" >&2
    exit 1
fi
DST_SHA="$(sha256sum "$DST_FILE" | awk '{print $1}')"
if [[ "$SRC_SHA" != "$DST_SHA" ]]; then
    echo "FAIL: SHA-256 mismatch! src=$SRC_SHA dst=$DST_SHA" >&2
    exit 1
fi
echo "PASS: 5.5 MB file transferred and verified via sha256sum ($DST_SHA)"

# Check /status, /history, /files commands & clean /quit
echo "/status" >&5
echo "/history 10" >&5
echo "/files 10" >&5
wait_for_pattern "$LOG_A" "Message history (last 10):" 5
wait_for_pattern "$LOG_A" "File transfers (last 10):" 5

echo "/quit" >&5
wait_for_pattern "$LOG_B" "disconnected (BYE)" 5
echo "/quit" >&6

exec 5>&- 6>&-
wait "$PID_A"
wait "$PID_B"

# Verify SQLite records directly if sqlite3 CLI is available
if command -v sqlite3 >/dev/null 2>&1; then
    CONN_ENDED="$(sqlite3 "$DB_A" "SELECT COUNT(*) FROM connections WHERE ended_at IS NOT NULL;")"
    MSG_DELIV="$(sqlite3 "$DB_A" "SELECT COUNT(*) FROM messages WHERE delivered = 1;")"
    FILE_OK_A="$(sqlite3 "$DB_A" "SELECT COUNT(*) FROM file_transfers WHERE status = 'completed' AND sha256 = '$SRC_SHA';")"
    FILE_OK_B="$(sqlite3 "$DB_B" "SELECT COUNT(*) FROM file_transfers WHERE status = 'completed' AND sha256 = '$DST_SHA';")"

    if [[ "$CONN_ENDED" -lt 1 || "$MSG_DELIV" -lt 4 || "$FILE_OK_A" -lt 1 || "$FILE_OK_B" -lt 1 ]]; then
        echo "FAIL: SQLite verification failed (conn_ended=$CONN_ENDED msg_deliv=$MSG_DELIV file_a=$FILE_OK_A file_b=$FILE_OK_B)" >&2
        sqlite3 "$DB_A" "SELECT * FROM connections; SELECT * FROM messages; SELECT * FROM file_transfers;" >&2
        exit 1
    fi
    echo "PASS: SQLite WAL records verified (connections, delivered messages, completed file_transfers)"
fi

echo "=== ALL LOOPBACK END-TO-END TESTS PASSED ==="
