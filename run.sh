#!/usr/bin/env bash
# Run HackNyang FAC.
#   ./run.sh --dev     http://127.0.0.1:8080, data in ./data, login disabled (development)
#   ./run.sh           https on 0.0.0.0:${FAC_PORT:-8443} with FAC_TLS_CERT/KEY; without them http on 127.0.0.1
#                      only (FAC_HOST=<address> to insist, e.g. behind your own TLS)
#   ./run.sh --prod    same as default; used by fac.service
#   ./run.sh --test    run the automated test suite
#   ./run.sh --doctor  self-check: binaries, kernel features per engine, ports, permissions,
#                      systemd (ko/en report; --lang ko|en, --json, --data DIR)
# Engine features (nftables, conntrack, Practice Lab) require root.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"
PY=python3
[ -x "$ROOT/.venv/bin/python" ] && PY="$ROOT/.venv/bin/python"
export PYTHONPATH="$ROOT/backend${PYTHONPATH:+:$PYTHONPATH}"
export FAC_FRONTEND="${FAC_FRONTEND:-$ROOT/frontend}"

MODE="${1:-}"
if [ "$(id -u)" -ne 0 ] && [ "$MODE" != "--test" ] && [ "$MODE" != "--doctor" ]; then
  echo "[FAC] warning: not root - reading/applying firewall state and the Practice Lab will fail" >&2
fi

case "$MODE" in
  --dev)
    export FAC_DATA_DIR="${FAC_DATA_DIR:-$ROOT/data}" FAC_AUTH="${FAC_AUTH:-off}"
    exec "$PY" -m uvicorn --factory fac.app:create_app --host "${FAC_HOST:-127.0.0.1}" --port "${FAC_PORT:-8080}" --no-proxy-headers --reload --reload-dir "$ROOT/backend"
    ;;
  --test)
    exec "$PY" -m pytest "$ROOT/tests" -q "${@:2}"
    ;;
  --doctor)
    exec "$PY" -m fac.doctor "${@:2}"
    ;;
  ""|--prod)
    export FAC_DATA_DIR="${FAC_DATA_DIR:-/var/lib/fac}"
    HOST="${FAC_HOST:-0.0.0.0}"
    TLS=()
    if [ -n "${FAC_TLS_CERT:-}" ]; then
      if [ -r "$FAC_TLS_CERT" ] && [ -r "${FAC_TLS_KEY:-}" ]; then
        export FAC_TLS=1
        TLS=(--ssl-certfile "$FAC_TLS_CERT" --ssl-keyfile "$FAC_TLS_KEY")
      else
        echo "[FAC] ERROR: TLS certificate or key not readable ($FAC_TLS_CERT, ${FAC_TLS_KEY:-FAC_TLS_KEY is not set})." \
             "Passwords must not cross the network in clear text: listening on 127.0.0.1 only." >&2
        HOST=127.0.0.1
      fi
    elif [ -z "${FAC_HOST:-}" ]; then
      echo "[FAC] warning: no FAC_TLS_CERT: http on 127.0.0.1 only (see $ROOT/run.sh)" >&2
      HOST=127.0.0.1
    fi
    # no reverse proxy in front of FAC: never take the client address from a request header
    ARGS=(--factory fac.app:create_app --host "$HOST" --no-proxy-headers --port "${FAC_PORT:-8443}")
    exec "$PY" -m uvicorn "${ARGS[@]}" ${TLS[@]+"${TLS[@]}"}
    ;;
  *) sed -n 2,10p "$0"; exit 2 ;;
esac
