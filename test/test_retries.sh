#!/usr/bin/env bash
# test/test_retries.sh
# Purpose: Verify that a tunnel survives its server going away. After
# --retries healthcheck failures the client drops its registration and keeps
# trying to register again (it used to exit); once the server is back, with the
# same secret, the tunnel registers again and carries traffic.

# shellcheck disable=SC1091
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT

log "Logs will be written to $LOGDIR"

# --- 1) Start weft server ---
SERVER_BIND_PORT=$(find_free_port)
SERVER_LOG="$LOGDIR/server.log"
SECRET_FILE="$LOGDIR/secret"

log "Starting weft server on port $SERVER_BIND_PORT..."
"$WEFT_BIN" server --verbose --bind-ip 127.0.0.1 --port "$SERVER_BIND_PORT" --secret-file "$SECRET_FILE" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
pids+=($SERVER_PID)

# Wait for the secret file to be created
for i in $(seq 1 10); do
    if [ -f "$SECRET_FILE" ]; then break; fi
    sleep 0.5
done

if [ ! -f "$SECRET_FILE" ]; then
    log "Failed to find secret file."
    cat "$SERVER_LOG"
    exit 2
fi

CONN_SECRET=$(cat "$SECRET_FILE" | tr -d '\n')
log "Found connection secret: $CONN_SECRET"

# --- 2) Start weft tunnel with --retries 3 ---
LOCAL_PORT=$(find_free_port)
REMOTE_PORT=$(find_free_port)
TUNNEL_LOG="$LOGDIR/tunnel.log"
WEFT_URL="weft://${CONN_SECRET}@127.0.0.1:${SERVER_BIND_PORT}"
LOCAL_URL="tcp://127.0.0.1:${LOCAL_PORT}"
REMOTE_URL="tcp://127.0.0.1:${REMOTE_PORT}"

wait_for_port "$SERVER_BIND_PORT"

log "Starting weft tunnel with --retries 3..."
"$WEFT_BIN" tunnel --verbose --retries 3 "$WEFT_URL" "$LOCAL_URL" "$REMOTE_URL" >"$TUNNEL_LOG" 2>&1 &
TUNNEL_PID=$!
pids+=($TUNNEL_PID)

# Give the tunnel time to establish
sleep 2

# Verify tunnel is running
if ! ps -p $TUNNEL_PID > /dev/null; then
    log "Tunnel failed to start"
    cat "$TUNNEL_LOG"
    exit 3
fi
log "Tunnel is running."

# --- 3) Stop server to trigger healthcheck failures ---
log "Stopping server to trigger healthcheck failures..."
kill $SERVER_PID
# Remove from pids array so cleanup doesn't try to kill it again
pids=("${pids[@]/$SERVER_PID}")

# --- 4) The tunnel notices, drops its registration, and keeps retrying ---
log "Waiting for the tunnel to give up its registration..."
TIMEOUT=60
ELAPSED=0
until grep -q "registering again" "$TUNNEL_LOG"; do
    sleep 1
    ELAPSED=$((ELAPSED + 1))
    if [ $ELAPSED -ge $TIMEOUT ]; then
        log "FAIL: tunnel did not drop its registration within ${TIMEOUT}s."
        cat "$TUNNEL_LOG"
        exit 4
    fi
done
if ! grep -q "Healthcheck failed" "$TUNNEL_LOG"; then
    log "FAIL: Missing 'Healthcheck failed' in tunnel log."
    cat "$TUNNEL_LOG"
    exit 5
fi
sleep 3
if ! ps -p $TUNNEL_PID > /dev/null; then
    log "FAIL: tunnel exited instead of retrying."
    cat "$TUNNEL_LOG"
    exit 6
fi
log "Tunnel is still running and retrying [OK]"

# --- 5) Bring the server back with the same secret: the tunnel re-registers ---
REGISTERED_BEFORE=$(grep -c "Assigned IP and proxy port" "$TUNNEL_LOG")
log "Restarting server on port $SERVER_BIND_PORT..."
"$WEFT_BIN" server --verbose --bind-ip 127.0.0.1 --port "$SERVER_BIND_PORT" --connection-secret "$CONN_SECRET" >"$LOGDIR/server2.log" 2>&1 &
pids+=($!)
wait_for_port "$SERVER_BIND_PORT"

TIMEOUT=60
ELAPSED=0
while [ "$(grep -c "Assigned IP and proxy port" "$TUNNEL_LOG")" -le "$REGISTERED_BEFORE" ]; do
    sleep 1
    ELAPSED=$((ELAPSED + 1))
    if [ $ELAPSED -ge $TIMEOUT ]; then
        log "FAIL: tunnel did not register again within ${TIMEOUT}s."
        cat "$TUNNEL_LOG"
        exit 7
    fi
done
log "Tunnel registered again [OK]"

# --- 6) Traffic flows through the re-registered tunnel ---
python3 -c "
import socket
s = socket.socket(); s.bind(('127.0.0.1', $LOCAL_PORT)); s.listen(1)
c, _ = s.accept(); c.sendall(b'pong'); c.close()
" &
pids+=($!)
sleep 0.5
for i in $(seq 1 20); do
    GOT=$(python3 -c "
import socket
s = socket.create_connection(('127.0.0.1', $REMOTE_PORT), timeout=3)
print(s.recv(4).decode())
" 2>/dev/null || true)
    if [ "$GOT" = "pong" ]; then break; fi
    sleep 1
done
if [ "$GOT" != "pong" ]; then
    log "FAIL: no traffic through the re-registered tunnel (got '$GOT')."
    cat "$TUNNEL_LOG"
    exit 8
fi
if grep -q "accept error" "$TUNNEL_LOG"; then
    log "FAIL: the old registration's accept loop kept running."
    exit 9
fi

log "SUCCESS: the tunnel survived its server going away."
RESULT=0
exit $RESULT
