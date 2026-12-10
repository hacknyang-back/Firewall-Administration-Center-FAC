#!/usr/bin/env bash
# AI Agent Boarding as it runs when installed: FAC as root, HTTPS, the provider CLI as another account.
#
#   sudo tests/agent/verify_root.sh [account] [claude|codex]      (default: the sudo caller, claude)
#
# Uses a temporary root-owned copy in /opt, port 127.0.0.1:18444 and its own Lab (namespaces abt-*).
# It does not touch the installed service, /var/lib/fac, the host firewall or an existing Lab.
# One short real AI session is run with the CLI login of <account>. Everything is removed at the end.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 2; }
WHO="${1:-${SUDO_USER:-}}"; PROVIDER="${2:-claude}"
[ -n "$WHO" ] && [ "$(id -u "$WHO")" != 0 ] || { echo "give a non-root account"; exit 2; }
case "$PROVIDER" in claude|codex) ;; *) echo "claude or codex"; exit 2 ;; esac
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
D="$(mktemp -d /opt/fac-boarding-check.XXXXXX)"; PID=""
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null || true
  for n in $(ip netns list | awk '$1 ~ /^abt-/ {print $1}'); do ip netns pids "$n" | xargs -r kill 2>/dev/null || true; ip netns del "$n" || true; done
  rm -rf "$D"
}
trap cleanup EXIT
chmod 755 "$D"
tar -C "$SRC" --exclude=.git --exclude=./.security --exclude=./data --exclude=.venv --exclude=__pycache__ -cf - . | tar -C "$D" --no-same-owner -xf -
chmod -R go-w "$D"
python3 -m venv "$D/.venv"; "$D/.venv/bin/pip" install -q -r "$D/requirements.txt"
mkdir -m 700 "$D/etc"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=fac-check -keyout "$D/etc/key.pem" -out "$D/etc/cert.pem" 2>/dev/null
PW="$(head -c 18 /dev/urandom | base64)"
env FAC_LAB_PREFIX=abt FAC_AGENT_USER="$WHO" FAC_DATA_DIR="$D/data" FAC_HOST=127.0.0.1 FAC_PORT=18444 FAC_AUTH=on \
    FAC_TLS_CERT="$D/etc/cert.pem" FAC_TLS_KEY="$D/etc/key.pem" FAC_ADMIN_PASSWORD="$PW" "$D/run.sh" --prod >"$D/fac.log" 2>&1 &
PID=$!
CHECK_PW="$PW" CHECK_UID="$(id -u "$WHO")" CHECK_PROVIDER="$PROVIDER" CHECK_CERT="$D/etc/cert.pem" "$D/.venv/bin/python" - <<'PY' || { tail -20 "$D/fac.log"; exit 1; }
import http.cookiejar, json, os, ssl, sys, time, urllib.error, urllib.request
from pathlib import Path
tls = ssl.create_default_context(cafile=os.environ["CHECK_CERT"]); tls.check_hostname = False
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(m, p, b=None):
    r = urllib.request.Request("https://127.0.0.1:18444/api" + p, method=m, data=None if b is None else json.dumps(b).encode(),
                               headers={"X-FAC-Request": "1", "Content-Type": "application/json"})
    try:
        return json.load(op.open(r, timeout=120))
    except urllib.error.HTTPError as e:
        return {"error": e.read().decode()[:300]}
def uids():
    out = {}
    for d in Path("/proc").glob("[0-9]*"):
        try:
            a = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode()
            if "/fac-boarding-check." in a and "mcp_server.py" in a or "/tmp/fac-agent-" in a:
                st = (d / "status").read_text()
                out[a[:60]] = [int(x) for x in st.split("Uid:")[1].split("\n")[0].split()] + st.split("Groups:")[1].split("\n")[0].split()
        except OSError:
            pass
    return out
bad = 0
def check(name, ok, detail=""):
    global bad
    bad += not ok
    print(("PASS " if ok else "FAIL ") + name, detail)
for _ in range(60):
    try:
        call("GET", "/session"); break
    except OSError:
        time.sleep(0.5)
call("POST", "/login", {"username": "admin", "password": os.environ["CHECK_PW"]})
check("lab created", call("POST", "/lab/create", {}).get("ok") is True)
check("lab baseline applied", call("POST", "/apply", {"target": "lab", "message": "baseline", "confirm_timeout": 0}).get("state") == "committed")
prov, uid = os.environ["CHECK_PROVIDER"], int(os.environ["CHECK_UID"])
p = call("POST", "/agent/providers/check", {"provider": prov})
check("provider logged in for the agent account", not p.get("error"), str(p.get("version") or p.get("error")))
r = call("POST", "/agent/session", {"provider": prov, "experiment": "root check", "minutes": 4, "max_tool_calls": 5, "consent": True,
                                    "objective": "Call get_overview once, then report in one sentence whether the Lab is up."})
if "error" in r:
    check("session started", False, r["error"]); sys.exit(1)
seen, t0 = {}, time.time()
while time.time() - t0 < 150:
    seen.update(uids())
    s = call("GET", "/agent/state?since=99999")["session"]
    if s["status"] != "active" or s["error"] or (s["metrics"]["tool_calls"] and s["activity"] == "idle"):
        break
    time.sleep(0.3)
check("real answer from the provider", s["connection"] == "connected", str(s["error"] or s["metrics"]))
check("tool call through fac-mcp over HTTPS", s["metrics"]["tool_calls"] >= 1)
check("agent processes never run as root", bool(seen) and all(set(v[:4]) == {uid} and not v[4:] for v in seen.values()), str(list(seen.values())))
call("POST", "/agent/session/stop", {}); time.sleep(3)
check("no agent process or directory left", not uids() and not list(Path("/tmp").glob("fac-agent-*")))
call("POST", "/agent/experiment/stop", {})
check("baseline restore verified", call("POST", "/agent/experiment/restore", {}).get("ok") is True)
call("POST", "/lab/destroy", {})
print("RESULT", "FAIL" if bad else "PASS"); sys.exit(bool(bad))
PY
