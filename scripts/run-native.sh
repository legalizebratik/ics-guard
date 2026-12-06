#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$ROOT/.run"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
S="$ROOT/secrets"

export CA_FILE="$S/tls/ca.crt" TLS_CERT_FILE="$S/tls/tls.crt" TLS_KEY_FILE="$S/tls/tls.key"
export SERVICE_TOKEN_FILE="$S/service-token"
export KEY_SERVICE_URL="https://localhost:8081" AUDIT_SERVICE_URL="https://localhost:8082"
export PLC_ADDR="127.0.0.1:1502" VERIFIER_ADDR="127.0.0.1:8502" SIGNER_ADDR="127.0.0.1:5020"
export TAP_FILE="$RUN/tap/frames.log" SCADA_TARGET="127.0.0.1:5020"

start() {
  [[ -d "$S" ]] || "$ROOT/scripts/gen-secrets.sh"
  mkdir -p "$RUN/logs" "$RUN/tap" "$RUN/audit" "$RUN/signer"
  cd "$ROOT"
  launch plc-emulator env PLC_LISTEN_HOST=127.0.0.1 PLC_LISTEN_PORT=1502 "$PY" -m emulators.plc
  launch key-service env LISTEN_HOST=127.0.0.1 KEYS_DIR="$S/source-keys" KEYS_STATE_FILE="$RUN/keys-state.json" "$PY" -m services.key_service
  launch audit-service env LISTEN_HOST=127.0.0.1 AUDIT_LOG_PATH="$RUN/audit/events.jsonl" "$PY" -m services.audit_service
  sleep 2
  launch cmd-verifier env LISTEN_HOST=127.0.0.1 "$PY" -m services.cmd_verifier
  launch cmd-signer env LISTEN_HOST=127.0.0.1 LISTEN_PORT=5020 COUNTER_STATE_FILE="$RUN/signer/counter" "$PY" -m services.cmd_signer
  sleep 1
  echo "стенд запущен, журналы в $RUN/logs"
}

launch() {
  local name="$1"; shift
  nohup "$@" > "$RUN/logs/$name.log" 2>&1 &
  echo $! > "$RUN/$name.pid"
}

stop() {
  for pid_file in "$RUN"/*.pid; do
    [[ -e "$pid_file" ]] || continue
    kill "$(cat "$pid_file")" 2>/dev/null || true
    rm -f "$pid_file"
  done
  echo "стенд остановлен"
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  scenarios) shift; cd "$ROOT"; "$PY" -m tests.scenarios "$@" ;;
  scada) shift; cd "$ROOT"; "$PY" -m emulators.scada "$@" ;;
  *) echo "использование: $0 start|stop|scenarios [N...]|scada <команда>" >&2; exit 2 ;;
esac
