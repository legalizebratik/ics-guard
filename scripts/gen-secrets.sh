#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${SECRETS_DIR:-$ROOT/secrets}"
SOURCES="${SOURCES:-1 2}"
EXTRA_SANS="${EXTRA_SANS:-}"
MODE="${1:-}"

case "$MODE" in
  "") ;;
  --force) rm -rf "$OUT" ;;
  --renew-tls) rm -rf "$OUT/tls" ;;
  *) echo "использование: $0 [--force | --renew-tls]" >&2; exit 2 ;;
esac

umask 077
mkdir -p "$OUT/source-keys" "$OUT/tls"
chmod 700 "$OUT" "$OUT/source-keys" "$OUT/tls"

new_hex() {
  [[ -s "$1" ]] && return 0
  openssl rand -hex 32 > "$1"
  echo "  создан $(basename "$(dirname "$1")")/$(basename "$1")"
}

for id in $SOURCES; do
  new_hex "$OUT/source-keys/$id"
done
new_hex "$OUT/service-token"
[[ -s "$OUT/grafana-admin-password" ]] || { openssl rand -base64 18 | tr -d '/+=\n' > "$OUT/grafana-admin-password"; echo "  создан grafana-admin-password"; }

if [[ ! -s "$OUT/tls/tls.crt" ]]; then
  SANS="DNS:localhost,IP:127.0.0.1,DNS:host.docker.internal"
  for svc in key-service audit-service cmd-verifier; do
    SANS="$SANS,DNS:$svc,DNS:$svc.ics-guard,DNS:$svc.ics-guard.svc,DNS:$svc.ics-guard.svc.cluster.local"
  done
  [[ -n "$EXTRA_SANS" ]] && SANS="$SANS,$EXTRA_SANS"

  cat > "$OUT/tls/openssl.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = ics-guard
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = $SANS
authorityKeyIdentifier = keyid
subjectKeyIdentifier = hash
CNF

  openssl req -x509 -newkey rsa:3072 -nodes -days 365 -sha256 \
    -subj "/CN=ics-guard lab CA" -keyout "$OUT/tls/ca.key" -out "$OUT/tls/ca.crt" \
    -config "$OUT/tls/openssl.cnf" -extensions ca_ext 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -sha256 -subj "/CN=ics-guard services" \
    -keyout "$OUT/tls/tls.key" -out "$OUT/tls/tls.csr" -config "$OUT/tls/openssl.cnf" 2>/dev/null
  openssl x509 -req -in "$OUT/tls/tls.csr" -CA "$OUT/tls/ca.crt" -CAkey "$OUT/tls/ca.key" -CAcreateserial \
    -days 365 -sha256 -extfile "$OUT/tls/openssl.cnf" -extensions server_ext -out "$OUT/tls/tls.crt" 2>/dev/null
  rm -f "$OUT/tls/tls.csr" "$OUT/tls/ca.srl"
  chmod 644 "$OUT"/tls/*.crt
  echo "  выпущен сертификат, SAN: $SANS"
fi

chmod 600 "$OUT"/source-keys/* "$OUT/service-token" "$OUT/grafana-admin-password" "$OUT"/tls/*.key
echo "секреты в $OUT готовы"
