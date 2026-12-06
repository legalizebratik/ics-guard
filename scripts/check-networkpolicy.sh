#!/usr/bin/env bash
set -uo pipefail

KUBECTL="${KUBECTL:-kubectl}"
NODE_HOST="${CLUSTER_HOST:-$("$KUBECTL" get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | awk '{print $1}')}"
SEGMENT_NETWORK="${SEGMENT_NETWORK:-ics-guard_scada-segment}"
INTRUDER_IP="${INTRUDER_IP:-172.30.50.66}"
PROBE_IMAGE="${PROBE_IMAGE:-ics-guard/cmd-signer:latest}"
FAILED=0

connect_code='import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close()
    print("open")
except OSError:
    print("closed")'

start_probe() {
  local ns="$1"
  "$KUBECTL" run netpol-probe -n "$ns" --image="$PROBE_IMAGE" --image-pull-policy=Never --restart=Never \
    --labels=app.kubernetes.io/name=netpol-probe --command \
    --overrides='{"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"runAsUser":10001,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"netpol-probe","image":"'"$PROBE_IMAGE"'","imagePullPolicy":"Never","command":["sleep","600"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' \
    >/dev/null
  "$KUBECTL" wait -n "$ns" --for=condition=Ready pod/netpol-probe --timeout=60s >/dev/null
}

stop_probe() {
  "$KUBECTL" delete pod netpol-probe -n "$1" --now --ignore-not-found >/dev/null
}

from_pod() {
  "$KUBECTL" exec -n "$1" "$2" -- python3 -c "$connect_code" "$3" "$4" 2>/dev/null || echo closed
}

from_host() {
  docker run --rm --entrypoint python3 "$PROBE_IMAGE" -c "$connect_code" "$1" "$2" 2>/dev/null || echo closed
}

from_signer() {
  docker exec ics-guard-cmd-signer-1 python3 -c "$connect_code" "$1" "$2" 2>/dev/null || echo closed
}

from_segment() {
  docker run --rm --network "$SEGMENT_NETWORK" --ip "$INTRUDER_IP" --entrypoint python3 "$PROBE_IMAGE" -c "$connect_code" "$1" "$2" 2>/dev/null || echo closed
}

prometheus_target() {
  "$KUBECTL" exec -n monitoring "$PROM_POD" -- wget -qO- http://127.0.0.1:9090/api/v1/targets 2>/dev/null \
    | grep -q '"health":"up"' && echo open || echo closed
}

check() {
  local expected="$1" description="$2" actual="$3" mark="OK"
  [[ "$actual" == "$expected" ]] || { mark="ОШИБКА"; FAILED=1; }
  echo "  [$mark] $description: ожидается $expected, факт $actual"
}

pod_ip() {
  "$KUBECTL" get pod -n "$1" -l "app.kubernetes.io/name=$2" -o jsonpath='{.items[0].status.podIP}'
}

PLC=plc-emulator.plant.svc.cluster.local
KEYS=key-service.ics-guard.svc.cluster.local
AUDIT=audit-service.ics-guard.svc.cluster.local
VERIFIER=cmd-verifier.ics-guard.svc.cluster.local
PROM=prometheus.monitoring.svc.cluster.local
VERIFIER_POD="$("$KUBECTL" get pod -n ics-guard -l app.kubernetes.io/name=cmd-verifier -o name | head -1)"
PROM_POD="$("$KUBECTL" get pod -n monitoring -l app.kubernetes.io/name=prometheus -o name | head -1)"
PLC_POD="$("$KUBECTL" get pod -n plant -l app.kubernetes.io/name=plc-emulator -o name | head -1)"

echo "Проверка NetworkPolicy ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
echo
echo "Разрешённые потоки:"
check open "cmd-verifier → plc-emulator:502" "$(from_pod ics-guard "$VERIFIER_POD" "$PLC" 502)"
check open "cmd-verifier → key-service:8081" "$(from_pod ics-guard "$VERIFIER_POD" "$KEYS" 8081)"
check open "cmd-verifier → audit-service:8082" "$(from_pod ics-guard "$VERIFIER_POD" "$AUDIT" 8082)"
check open "prometheus → audit-service:8082 (target up)" "$(prometheus_target)"
check open "cmd-signer 172.30.50.10 → NodePort 30502 cmd-verifier" "$(from_signer "$NODE_HOST" 30502)"
check open "cmd-signer 172.30.50.10 → NodePort 30081 key-service" "$(from_signer "$NODE_HOST" 30081)"
check open "узел сегмента SCADA $INTRUDER_IP → NodePort 30502 cmd-verifier" "$(from_segment "$NODE_HOST" 30502)"

echo
echo "Запрещённые потоки:"
start_probe ics-guard
check closed "посторонний под в ics-guard → plc-emulator:502" "$(from_pod ics-guard netpol-probe "$PLC" 502)"
check closed "посторонний под в ics-guard → key-service:8081" "$(from_pod ics-guard netpol-probe "$KEYS" 8081)"
check closed "посторонний под в ics-guard → audit-service:8082" "$(from_pod ics-guard netpol-probe "$AUDIT" 8082)"
check closed "посторонний под в ics-guard → cmd-verifier:8502 (ClusterIP)" "$(from_pod ics-guard netpol-probe "$VERIFIER" 8502)"
stop_probe ics-guard
start_probe monitoring
check closed "посторонний под в monitoring → audit-service:8082" "$(from_pod monitoring netpol-probe "$AUDIT" 8082)"
check closed "посторонний под в monitoring → prometheus:9090" "$(from_pod monitoring netpol-probe "$PROM" 9090)"
stop_probe monitoring
check closed "узел сегмента SCADA $INTRUDER_IP → NodePort 30081 key-service" "$(from_segment "$NODE_HOST" 30081)"
check closed "контейнер вне сегмента SCADA → NodePort 30502 cmd-verifier" "$(from_host "$NODE_HOST" 30502)"
check closed "контейнер вне сегмента SCADA → NodePort 30081 key-service" "$(from_host "$NODE_HOST" 30081)"
check closed "хост (контейнер) → под plc-emulator:502 напрямую" "$(from_host "$(pod_ip plant plc-emulator)" 502)"
check closed "хост (контейнер) → под audit-service:8082 напрямую" "$(from_host "$(pod_ip ics-guard audit-service)" 8082)"
check closed "plc-emulator → key-service:8081 (egress из plant)" "$(from_pod plant "$PLC_POD" "$KEYS" 8081)"

echo
if [[ "$FAILED" == 0 ]]; then echo "ИТОГ: все потоки соответствуют политике"; else echo "ИТОГ: есть расхождения с политикой"; fi
exit "$FAILED"
