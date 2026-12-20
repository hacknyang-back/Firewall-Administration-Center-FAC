#!/usr/bin/env bash
# DAST: OWASP ZAP against a throwaway FAC server. No sudo.
# Server and ZAP run together in a new user+network namespace (unshare -rn) that
# has only loopback, so the scan cannot reach the host network, the management
# LAN or the internet, and the "root" inside it has no privileges on the host.
# Usage: tests/security/run_dast.sh <zap_dir> <java_home> <out_dir>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ZAP_DIR="$1"; JAVA_HOME="$2"; OUT="$(realpath -m "$3")"
mkdir -p "$OUT"
export ROOT ZAP_DIR JAVA_HOME OUT
exec unshare -rn bash -c '
set -euo pipefail
ip link set lo up
DATA=$(mktemp -d); ZHOME=$(mktemp -d)
export FAC_DATA_DIR=$DATA FAC_PORT=18080 ZAP_OUT=$OUT
export FAC_ADMIN_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -d "/+=")
cd "$ROOT"
PYTHONPATH=backend .venv/bin/python -m uvicorn --factory fac.app:create_app --host 127.0.0.1 --port $FAC_PORT >"$OUT/server.log" 2>&1 &
SRV=$!
trap "kill $SRV 2>/dev/null; rm -rf $DATA $ZHOME" EXIT
for i in $(seq 50); do curl -fs http://127.0.0.1:$FAC_PORT/api/session >/dev/null && break; sleep 0.2; done
ip -br addr > "$OUT/netns.txt"
FAC_TOKEN=$(curl -fs -H "Content-Type: application/json" \
  -d "{\"username\":\"admin\",\"password\":\"$FAC_ADMIN_PASSWORD\"}" http://127.0.0.1:$FAC_PORT/api/login | sed -n "s/.*\"token\":\"\([^\"]*\)\".*/\1/p")
[ -n "$FAC_TOKEN" ] || { echo "login failed"; exit 2; }
export FAC_TOKEN
rc=0; PATH=$JAVA_HOME/bin:$PATH "$ZAP_DIR/zap.sh" -cmd -dir "$ZHOME" -silent \
  -config api.disablekey=true \
  -config replacer.full_list\(0\).description=session -config replacer.full_list\(0\).enabled=true \
  -config replacer.full_list\(0\).matchtype=REQ_HEADER -config replacer.full_list\(0\).matchstr=X-FAC-Session \
  -config replacer.full_list\(0\).regex=false -config replacer.full_list\(0\).replacement=$FAC_TOKEN \
  -config replacer.full_list\(1\).description=csrf -config replacer.full_list\(1\).enabled=true \
  -config replacer.full_list\(1\).matchtype=REQ_HEADER -config replacer.full_list\(1\).matchstr=X-FAC-Request \
  -config replacer.full_list\(1\).regex=false -config replacer.full_list\(1\).replacement=1 \
  -autorun "$ROOT/tests/security/zap_plan.yaml" >"$OUT/zap.log" 2>&1 || rc=$?
echo "zap rc=$rc" | tee "$OUT/zap.rc"
# authenticated coverage: how many answers were not 401 (the replacer really applied)
grep -oE "HTTP/1.1\" [0-9]{3}" "$OUT/server.log" | sort | uniq -c > "$OUT/status_counts.txt"
'
