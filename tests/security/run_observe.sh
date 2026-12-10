#!/usr/bin/env bash
# Network (tshark) + behaviour (strace) observation of a throwaway FAC server. No sudo.
# Runs in a new user+network namespace (unshare -rn): loopback plus a dummy
# interface holding the default route, so any connection FAC or its GUI tries
# to open to the outside is captured by tshark and then dropped; nothing leaves
# the namespace. strace records the commands the server runs, the files it
# writes and the sockets it connects. Usage: run_observe.sh <out_dir>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$(realpath -m "$1")"; mkdir -p "$OUT"
export ROOT OUT
exec unshare -rn bash -c '
set -euo pipefail
ip link set lo up
ip link add d0 type dummy && ip addr add 198.18.0.2/24 dev d0 && ip link set d0 up && ip route add default via 198.18.0.1
DATA=$(mktemp -d); export FAC_DATA_DIR=$DATA FAC_PORT=18081
export FAC_ADMIN_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -d "/+=")
ip -br addr > "$OUT/netns.txt"; ip route >> "$OUT/netns.txt"
tshark -q -i any -w "$OUT/observe.pcapng" >"$OUT/tshark.log" 2>&1 & TS=$!
sleep 2
cd "$ROOT"
# (strace -o ignores SIGTERM: the trap below ends the server it runs, then strace exits)
PYTHONPATH=backend strace -f -qq -s 200 -o "$OUT/strace.txt" -e trace=execve,connect,openat,unlink,unlinkat,rename,renameat2,mkdir \
  .venv/bin/python -m uvicorn --factory fac.app:create_app --host 127.0.0.1 --port $FAC_PORT >"$OUT/server.log" 2>&1 & SRV=$!
trap "pkill -P $SRV; kill $TS 2>/dev/null; sleep 1; rm -rf $DATA" EXIT
for i in $(seq 100); do curl -fs http://127.0.0.1:$FAC_PORT/api/session >/dev/null && break; sleep 0.2; done
rc=0; .venv/bin/python tests/security/observe.py http://127.0.0.1:$FAC_PORT "$OUT" || rc=$?
echo "observe rc=$rc" | tee "$OUT/observe.rc"
echo "$DATA" > "$OUT/data_dir.txt"
'
