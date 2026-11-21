#!/usr/bin/env bash
set -euo pipefail

service="${1:?service name required}"
timeout="${2:-300}"
deadline=$((SECONDS + timeout))

while (( SECONDS < deadline )); do
  container="$(docker compose ps -q "$service" || true)"
  if [[ -n "$container" ]]; then
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container")"
    if [[ "$status" == "healthy" ]]; then
      echo "$service is healthy"
      exit 0
    fi
    if [[ "$status" == "exited" || "$status" == "dead" ]]; then
      echo "$service stopped with status $status"
      exit 1
    fi
  fi
  sleep 5
done

echo "$service did not become healthy within ${timeout}s"
exit 1
