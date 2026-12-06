#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export TAG="${TAG:-latest}" BASE_IMAGE="${BASE_IMAGE:-alt:p11}"
"$ROOT/scripts/compose-local.sh" build "$@"
docker images 'ics-guard/*' --format 'table {{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.Size}}'
