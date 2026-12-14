#!/usr/bin/env bash
# test/test_config_replicas.sh
# Purpose: Two `weft tunnel --config` processes serve the same --replica route.
# Both register, /readyz and /status report them, traffic flows, and after one
# process is killed with SIGKILL (no shutdown sent) traffic keeps flowing
# through the other. A config change is then picked up without a restart.

# shellcheck disable=SC1091
source "$(dirname "$0")/lib.sh"
trap cleanup EXIT

log "Logs will be written to $LOGDIR"

SERVER_PORT=$(find_free_port)
SECRET_FILE="$LOGDIR/secret"
"$WEFT_BIN" server --verbose --bind-ip 127.0.0.1 --port "$SERVER_PORT" --secret-file "$SECRET_FILE" >"$LOGDIR/server.log" 2>&1 &
pids+=($!)
for i in $(seq 1 20); do
    [ -f "$SECRET_FILE" ] && break
    sleep 0.5
done
CONN_SECRET=$(tr -d '\n' <"$SECRET_FILE")
wait_for_port "$SERVER_PORT"

start_target_http_server "replicated"
REMOTE_PORT=$(find_free_port)
CONFIG="$LOGDIR/tunnels.json"
write_config() {
    cat >"$CONFIG.tmp" <<JSON
{"tunnels": [$1]}
JSON
    mv "$CONFIG.tmp" "$CONFIG"
}
WEB='{"name": "web", "server": "weft://'"$CONN_SECRET"'@127.0.0.1:'"$SERVER_PORT"'", "local": "http://127.0.0.1:'"$TARGET_PORT"'", "remote": "http://127.0.0.1:'"$REMOTE_PORT"'", "replica": true}'
write_config "$WEB"

start_replica() {
    local name=$1 health=$2
    "$WEFT_BIN" tunnel --verbose --config "$CONFIG" --config-poll 500ms --instance-id "$name" --health-addr "127.0.0.1:$health" >"$LOGDIR/$name.log" 2>&1 &
    pids+=($!)
    REPLICA_PID=$!
}
HEALTH_A=$(find_free_port)
HEALTH_B=$(find_free_port)
start_replica pod-a "$HEALTH_A"; PID_A=$REPLICA_PID
start_replica pod-b "$HEALTH_B"; PID_B=$REPLICA_PID

for h in "$HEALTH_A" "$HEALTH_B"; do
    for i in $(seq 1 40); do
        curl -fsS "http://127.0.0.1:$h/readyz" >/dev/null 2>&1 && break
        sleep 0.5
    done
    if ! curl -fsS "http://127.0.0.1:$h/status" | grep -q '"registered":true'; then
        log "FAIL: replica on health port $h is not registered."
        curl -sS "http://127.0.0.1:$h/status"
        cat "$LOGDIR"/pod-*.log
        exit 3
    fi
done
log "Both replicas registered [OK]"

fetch() {
    curl -fsS --max-time 10 "http://127.0.0.1:$REMOTE_PORT/index.html"
}
for i in $(seq 1 20); do
    [ "$(fetch 2>/dev/null)" = "replicated" ] && break
    sleep 0.5
done
if [ "$(fetch)" != "replicated" ]; then
    log "FAIL: no traffic through the replicated route."
    exit 4
fi
log "Traffic flows [OK]"

log "Killing pod-a with SIGKILL..."
kill -9 "$PID_A"
# The server notices pod-a's keepalives stopped within a few seconds.
sleep 6
for i in $(seq 1 10); do
    if [ "$(fetch)" != "replicated" ]; then
        log "FAIL: request $i failed after pod-a died."
        cat "$LOGDIR/server.log" | tail -30
        exit 5
    fi
done
log "Traffic kept flowing through pod-b [OK]"

log "Removing the tunnel from the config..."
write_config ""
for i in $(seq 1 20); do
    if ! curl -fsS "http://127.0.0.1:$HEALTH_B/status" | grep -q '"name":"web"'; then
        break
    fi
    sleep 0.5
done
if curl -fsS "http://127.0.0.1:$HEALTH_B/status" | grep -q '"name":"web"'; then
    log "FAIL: pod-b still runs the removed tunnel."
    exit 6
fi
if ! ps -p "$PID_B" >/dev/null; then
    log "FAIL: pod-b exited on a config change."
    exit 7
fi
log "Config change applied without a restart [OK]"

log "SUCCESS: replicas from --config fail over."
RESULT=0
exit $RESULT
