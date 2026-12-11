#!/usr/bin/env bash
# Put this development branch into the installed service, check it, and be able to go back.
#
#   sudo tests/agent/install_dev.sh [account]            # back up, install HEAD, check, use the AI Boarding Center
#   sudo tests/agent/install_dev.sh --ui [account]       # only the browser check, e.g. after an interruption
#   sudo tests/agent/install_dev.sh --rollback <backup>  # program of the backup again; data and settings stay
#
# <account> is the OS account with the Claude Code / Codex login (default: the sudo caller).
# - Backs up program, settings, data and units first. If installing fails, the old program comes back by itself.
# - apt is not run. Python packages are held at the versions tested in the repository's .venv.
# - The host firewall is never applied to. The browser check uses the Practice Lab (target lab) only.
# - Passwords and session tokens are not printed or stored.
# FAC_SEND_CONFIG=1 allows the AI check when the candidate configuration is not the shipped default.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 2; }
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
TS="$(date +%Y%m%d-%H%M%S)"
URL=https://127.0.0.1:8443
MODE=install
case "${1:-}" in --ui) MODE=ui; shift ;; --rollback) MODE=rollback; shift ;; esac

wait_up() { for _ in $(seq 60); do curl -skf -o /dev/null "$URL/api/session" && return 0; sleep 1; done; return 1; }
version() { curl -sk "$URL/api/session" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p'; }

restore_program() {  # $1 = backup
  tar -tzf "$1" opt/fac/VERSION >/dev/null || { echo "not a usable backup: $1"; return 1; }
  systemctl stop fac.service
  rm -rf /opt/fac.failed && mv /opt/fac /opt/fac.failed
  if tar -C / -xzf "$1" opt/fac etc/systemd/system/fac.service; then
    rm -rf /opt/fac.failed
  else
    rm -rf /opt/fac && mv /opt/fac.failed /opt/fac; echo "restore failed, program left as it was"
  fi
  systemctl daemon-reload; systemctl start fac.service
  wait_up && echo "running: version $(version)"
}

if [ $MODE = rollback ]; then
  [ -f "${1:-}" ] || { echo "give the backup file: ls /var/backups/fac-pre-*"; exit 2; }
  restore_program "$1"; exit $?
fi

WHO="${1:-${SUDO_USER:-}}"
[ -n "$WHO" ] && [ "$(id -u "$WHO")" != 0 ] || { echo "give a non-root account"; exit 2; }
DEV="$(stat -c %U "$SRC/VERSION")"
D="$(mktemp -d /var/tmp/fac-dev-check.XXXXXX)"; chmod 755 "$D"     # summary and Lab screenshots
P="$D/private"; mkdir -m 700 "$P"                                   # host details, root only
SUM="$D/summary.txt"; : > "$SUM"; FAILS=0
say() { echo "$*" | tee -a "$SUM"; }
check() { if [ "$2" = 0 ]; then say "PASS $1 ${3:-}"; else FAILS=$((FAILS + 1)); say "FAIL $1 ${3:-}"; fi; }

state() {  # what must not change: host firewall, network, settings, data
  local d="$P/$1"; mkdir -p "$d"
  nft -s list ruleset > "$d/host-ruleset" 2>&1
  ip -br addr | sort > "$d/addresses"; ip route show table all > "$d/routes"
  sysctl -n net.ipv4.ip_forward > "$d/ip-forward"
  for i in /proc/sys/net/ipv6/conf/*/forwarding; do echo "$(basename "$(dirname "$i")") $(cat "$i")"; done | sort > "$d/forwarding6"
  (cd /etc/fac && find . -type f -print0 | sort -z | xargs -0 -r sha256sum) > "$d/settings"
  (cd /var/lib/fac && sha256sum candidate.json running*.json users.json revisions/*.json 2>/dev/null) > "$d/data"
}
# The kernel lists "anycast <prefix>:: dev IF" only while IPv6 forwarding of IF is on. After the VM slept it can be off for
# the management NIC; install.sh applies deploy/90-fac.conf again and the entry returns. Exactly that is accepted, nothing else.
routes_explained() {  # $1 = label
  local on; on="$(join "$P/before/forwarding6" "$P/$1/forwarding6" | awk '$2 == 0 && $3 == 1 {print $1}')"
  diff <(sort "$P/before/routes") <(sort "$P/$1/routes") | grep '^[<>]' | awk -v on="$on" '
    BEGIN {split(on, a, "\n"); for (i in a) ok[a[i]] = 1}
    !($1 == ">" && $2 == "anycast" && $4 == "dev" && ($5 in ok)) {bad = 1} END {exit bad}'
}
compare() {  # $1 = label, rest = items
  local label="$1" f bad=""; shift
  for f in "$@"; do cmp -s "$P/before/$f" "$P/$label/$f" && continue
    say "     $f differs:"; [ "$f" = routes ] && diff "$P/before/$f" "$P/$label/$f" | grep '^[<>]' | head -5 | tee -a "$SUM"
    if [ "$f" = routes ] && routes_explained "$label"; then say "     only the entry the kernel adds when IPv6 forwarding of that interface goes 0 -> 1 (deploy/90-fac.conf)"; else bad="$bad $f"; fi
  done
  check "unchanged ($label): $*" "$([ -z "$bad" ]; echo $?)" "${bad:+DIFFERENT:$bad (sudo diff -r $P/before $P/$label)}"
}

ui_check() {
  local pwf=/etc/fac/initial-admin-password had="$P/running-lab.json" token="" rc flag=""
  if [ -n "$(ip netns list | grep '^fac-')" ]; then say "SKIP AI Boarding Center: a Practice Lab is in use; remove it first, then run --ui"; return; fi
  local pw=""; [ -s "$pwf" ] && pw="$(cat "$pwf")"
  login() {
    printf '%s' "$pw" | python3 -c '
import json, ssl, sys, urllib.request
r = urllib.request.Request(sys.argv[1] + "/api/login", json.dumps({"username": "admin", "password": sys.stdin.read().strip()}).encode(),
                           {"Content-Type": "application/json", "X-FAC-Request": "1"})
try: print(urllib.request.urlopen(r, context=ssl._create_unverified_context()).headers["Set-Cookie"].split("fac_session=")[1].split(";")[0])
except Exception: pass' "$URL"
  }
  [ -n "$pw" ] && token="$(login)"
  if [ -z "$token" ]; then read -rsp "FAC admin password (not stored): " pw </dev/tty; echo; token="$(login)"; fi
  pw=""
  [ -n "$token" ]; check "administrator login" $?
  [ -n "$token" ] || return
  state ui-before
  cp -p /var/lib/fac/running-lab.json "$had" 2>/dev/null
  mkdir -p "$D/shots"; chown "$DEV" "$D/shots"
  [ "${FAC_SEND_CONFIG:-}" = 1 ] && flag=--send-config
  printf '%s' "$token" | runuser -u "$DEV" -- env HOME="$(getent passwd "$DEV" | cut -d: -f6)" "$SRC/.venv/bin/python" \
    "$SRC/tests/agent/ui_check.py" "$URL" "$D/shots" claude codex $flag 2>&1 | tee -a "$SUM"
  rc=${PIPESTATUS[1]}
  printf 'cookie = "fac_session=%s"\n' "$token" | curl -sk -o /dev/null -K - -X POST -H "X-FAC-Request: 1" "$URL/api/logout"; token=""
  if [ "$rc" = 3 ]; then return; fi
  check "AI Boarding Center in the browser" "$rc"
  [ -z "$(ip netns list | grep '^fac-')" ]; check "Lab removed" $?
  [ -z "$(ls -d /tmp/fac-agent-* 2>/dev/null)" ]; check "no agent directory left" $?
  # the Lab's own configuration record as it was; revisions, audit log and AI records stay as history
  if [ -f "$had" ]; then cp -p "$had" /var/lib/fac/running-lab.json; else rm -f /var/lib/fac/running-lab.json; fi
  state ui-after
  local f bad=""; for f in host-ruleset addresses routes ip-forward settings; do cmp -s "$P/ui-before/$f" "$P/ui-after/$f" || bad="$bad $f"; done
  check "host firewall, network and settings unchanged by the AI check" "$([ -z "$bad" ]; echo $?)" "$bad"
  [ -z "$(comm -23 <(sort "$P/ui-before/data") <(sort "$P/ui-after/data"))" ]; check "existing data files unchanged by the AI check" $?
  say "     added history: $(comm -13 <(sort "$P/ui-before/data") <(sort "$P/ui-after/data") | grep -c revisions) revision(s), $(ls /var/lib/fac/agent/s-*.json 2>/dev/null | wc -l) AI session record(s)"
}

finish() { say "RESULT $([ $FAILS = 0 ] && echo PASS || echo "FAIL ($FAILS)")"; echo "Summary: $SUM"; exit "$FAILS"; }

if [ $MODE = ui ]; then say "== AI Boarding Center check $TS, version $(version)"; ui_check; finish; fi

# ------------------------------------------------------------------ preflight
git_() { runuser -u "$DEV" -- git -C "$SRC" "$@"; }
[ -z "$(git_ status --porcelain --untracked-files=no)" ] || { echo "uncommitted changes: commit first"; exit 2; }
[ -z "$(ip netns list | grep '^fac-')" ] || { echo "a Practice Lab is in use: remove it first (Network > Practice Lab)"; exit 2; }
[ "$(df --output=avail -m /opt | tail -1)" -gt 2000 ] || { echo "less than 2 GB free"; exit 2; }
REV="$(git_ rev-parse --short HEAD)"; OLD="$(cat /opt/fac/VERSION)"
R="$(mktemp -d /var/tmp/fac-dev-src.XXXXXX)"; trap 'rm -rf "$R"' EXIT
git_ archive HEAD | tar -C "$R" --no-same-owner -xf - || { echo "cannot read the source"; exit 2; }
NEW="$(cat "$R/VERSION")"
runuser -u "$DEV" -- "$SRC/.venv/bin/pip" freeze | grep -E '^[A-Za-z0-9_.-]+==[A-Za-z0-9_.+!-]+$' > "$P/constraints.txt"
say "== FAC $OLD -> $NEW (commit $REV) $TS, agent account $WHO"

# ------------------------------------------------------------------ backup, install
state before
systemctl stop fac.service
B="/var/backups/fac-pre-$NEW-$TS.tgz"
(umask 077; tar -C / -czf "$B" opt/fac etc/fac var/lib/fac $(cd / && ls etc/systemd/system/fac*.service)) && tar -tzf "$B" opt/fac/VERSION var/lib/fac/candidate.json >/dev/null 2>&1
if [ $? != 0 ]; then systemctl start fac.service; echo "backup failed, nothing was installed"; exit 1; fi
say "     backup: $B ($(du -h "$B" | cut -f1), root only)"
cp -p /etc/fac/fac.env "$P/fac.env"
[ -z "$(tail -c1 /etc/fac/fac.env)" ] || echo >> /etc/fac/fac.env
grep -q '^FAC_AGENT_USER=' /etc/fac/fac.env || printf '%s\n' "# AI Agent Boarding: account that runs the provider CLI" "FAC_AGENT_USER=$WHO" >> /etc/fac/fac.env
PIP_CONSTRAINT="$P/constraints.txt" "$R/install.sh" --skip-packages > "$P/install.log" 2>&1; rc=$?
if [ $rc != 0 ] || ! wait_up || [ "$(version)" != "$NEW" ]; then
  say "FAIL install (exit $rc, log $P/install.log): going back to $OLD"
  cp -p "$P/fac.env" /etc/fac/fac.env
  restore_program "$B" | tee -a "$SUM"; FAILS=1; finish
fi
sleep 5   # the start-up restore runs right after the port opens
check "service" "$(systemctl is-active --quiet fac && systemctl is-enabled --quiet fac; echo $?)" "version $(version)"
bad="$(cd "$R" && find . -type f -print0 | xargs -0 -I{} sh -c 'cmp -s "$1" "/opt/fac/$1" || echo "$1"' _ {} | wc -l)"
check "installed files equal commit $REV" "$bad" "($(cd "$R" && find . -type f | wc -l) files)"
[ -z "$(find /opt/fac ! -type l \( ! -user root -o -perm /022 \) -print -quit)" ]; check "program belongs to root, writable by nobody else" $?
state after
compare after host-ruleset addresses routes ip-forward data
grep -v '^#' /etc/fac/fac.env | grep -v '^FAC_AGENT_USER=' | cmp -s - <(grep -v '^#' "$P/fac.env" | grep -v '^FAC_AGENT_USER='); check "settings kept, only FAC_AGENT_USER added" $?
/opt/fac/run.sh --doctor --json > "$P/doctor.json" 2>/dev/null
say "     doctor: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["counts"])' "$P/doctor.json" 2>&1 | tail -1)"
ui_check
say "     go back to $OLD: sudo $SRC/tests/agent/install_dev.sh --rollback $B"
finish
