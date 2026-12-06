#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KUBECTL="${KUBECTL:-kubectl}"
if [[ -z "${CLUSTER_HOST:-}" ]]; then
  CLUSTER_HOST="$("$KUBECTL" get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | awk '{print $1}')"
fi
export CLUSTER_HOST
exec docker compose -f "$ROOT/deploy/docker-compose.host.yml" "$@"
