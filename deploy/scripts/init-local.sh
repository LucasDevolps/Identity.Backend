#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
umask 077

random_secret() {
  printf '%s%s' "$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 28)" "Aa1-"
}

set_value() {
  local key="$1" value="$2"
  if grep -q "^${key}=" .env; then
    python3 - "$key" "$value" <<'PY'
import sys
key, value = sys.argv[1], sys.argv[2]
lines = open(".env", encoding="utf-8").read().splitlines()
with open(".env", "w", encoding="utf-8") as handle:
    for line in lines:
        handle.write(f"{key}={value}\n" if line.startswith(f"{key}=") else line + "\n")
PY
  else
    printf '%s=%s\n' "$key" "$value" >> .env
  fi
}

if [[ -f .env ]]; then
  echo ".env already exists; keeping the current values."
else
  cp .env.example .env
  set_value SQL_SA_PASSWORD "$(random_secret)"
  set_value SQL_MIGRATOR_PASSWORD "$(random_secret)"
  set_value SQL_APP_PASSWORD "$(random_secret)"
  set_value REDIS_PASSWORD "$(random_secret)"
  set_value DATA_PROTECTION_CERT_PASSWORD "$(random_secret)"
  client_secret="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 40)"
  set_value SAMPLE_CLIENT_SECRET "$client_secret"
  set_value SAMPLE_CLIENT_SECRET_SHA256 "$(printf '%s' "$client_secret" | sha256sum | cut -d' ' -f1)"
  echo "Created .env with random local secrets."
fi

mkdir -p secrets
chmod 700 secrets

if [[ ! -f secrets/jwt-signing-key.pem ]]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out secrets/jwt-signing-key.pem
  openssl pkey -in secrets/jwt-signing-key.pem -pubout -out secrets/jwt-signing-key.pub.pem
  echo "Generated the ES256 signing key in secrets/jwt-signing-key.pem."
fi

if [[ ! -f secrets/dataprotection.pfx ]]; then
  password="$(grep '^DATA_PROTECTION_CERT_PASSWORD=' .env | cut -d= -f2-)"
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=identity-dataprotection" \
    -keyout secrets/dataprotection.key -out secrets/dataprotection.crt 2>/dev/null
  openssl pkcs12 -export -out secrets/dataprotection.pfx -inkey secrets/dataprotection.key -in secrets/dataprotection.crt \
    -passout "pass:${password}"
  rm -f secrets/dataprotection.key
  echo "Generated the Data Protection certificate in secrets/dataprotection.pfx."
fi

chmod 644 secrets/jwt-signing-key.pem secrets/dataprotection.pfx
echo "Done. Start the stack with: docker compose up -d --build"
