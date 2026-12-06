#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
S="${SECRETS_DIR:-$ROOT/secrets}"
K="$ROOT/deploy/k8s"
KUBECTL="${KUBECTL:-kubectl}"

[[ -s "$S/tls/tls.crt" && -s "$S/service-token" ]] || { echo "нет секретов: запустите scripts/gen-secrets.sh" >&2; exit 1; }

NODE_IP="$("$KUBECTL" get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | awk '{print $1}')"
if ! openssl x509 -in "$S/tls/tls.crt" -noout -text | grep -q "IP Address:$NODE_IP\b"; then
  echo "в сертификате нет IP узла $NODE_IP (на него ходит cmd-signer через NodePort)." >&2
  echo "перевыпуск: EXTRA_SANS=\"IP:$NODE_IP\" scripts/gen-secrets.sh --renew-tls" >&2
  exit 1
fi

apply_generated() {
  "$KUBECTL" "$@" --dry-run=client -o yaml | "$KUBECTL" apply -f -
}

"$KUBECTL" apply -f "$K/namespaces/"

apply_generated create secret generic source-keys -n ics-guard --from-file="$S/source-keys"
apply_generated create secret generic service-token -n ics-guard --from-file=token="$S/service-token"
apply_generated create secret generic tls -n ics-guard \
  --from-file=ca.crt="$S/tls/ca.crt" --from-file=tls.crt="$S/tls/tls.crt" --from-file=tls.key="$S/tls/tls.key"
apply_generated create configmap ics-guard-ca -n monitoring --from-file=ca.crt="$S/tls/ca.crt"
apply_generated create secret generic grafana-admin -n monitoring --from-file=password="$S/grafana-admin-password"
apply_generated create configmap grafana-dashboards -n monitoring \
  --from-file=ics-guard.json="$ROOT/monitoring/grafana-dashboard.json" \
  --from-file=scada-probe.json="$ROOT/monitoring/grafana-scada-probe.json" \
  --from-file=test-results.json="$ROOT/monitoring/grafana-test-results.json"

compgen -G "$K/networkpolicy/*.yaml" >/dev/null && "$KUBECTL" apply -f "$K/networkpolicy/"
"$KUBECTL" apply -f "$K/plant/" -f "$K/ics-guard/" -f "$K/monitoring/"

if [[ "${1:-}" == "--restart" ]]; then
  "$KUBECTL" rollout restart deployment -n plant
  "$KUBECTL" rollout restart deployment -n ics-guard
  "$KUBECTL" rollout restart deployment -n monitoring
fi

wait_active_standby() {
  local deadline=$((SECONDS + 180)) status
  while (( SECONDS < deadline )); do
    status="$("$KUBECTL" get deployment cmd-verifier -n ics-guard \
      -o jsonpath='{.spec.replicas} {.status.replicas} {.status.updatedReplicas} {.status.readyReplicas}')"
    read -r want have updated ready <<< "$status"
    if [[ "$have" == "$want" && "$updated" == "$want" && "${ready:-0}" == 1 ]]; then
      echo "deployment \"cmd-verifier\": $want реплик обновлено, активна 1 (лидер Lease), остальные — горячий резерв"
      return 0
    fi
    sleep 2
  done
  echo "cmd-verifier: не дождались схемы активный/резерв ($status)" >&2
  return 1
}

for ns in plant ics-guard monitoring; do
  for deploy in $("$KUBECTL" get deployment -n "$ns" -o name); do
    if [[ "$deploy" == deployment.apps/cmd-verifier ]]; then
      wait_active_standby
    else
      "$KUBECTL" rollout status -n "$ns" "$deploy" --timeout=180s
    fi
  done
done
echo "лидер cmd-verifier: $("$KUBECTL" get lease cmd-verifier-leader -n ics-guard -o jsonpath='{.spec.holderIdentity}')"
"$KUBECTL" get pods,svc -n ics-guard -o wide
