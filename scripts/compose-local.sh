#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec docker compose -p ics-guard-local -f "$ROOT/deploy/docker-compose.host.yml" -f "$ROOT/deploy/docker-compose.local.yml" "$@"
