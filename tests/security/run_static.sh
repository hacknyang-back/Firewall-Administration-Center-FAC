#!/usr/bin/env bash
# Security Assurance: static + test-based checks of one commit. No sudo, no network
# except tool databases (pip-audit OSV/PyPI lookups). Raw output goes to <out_dir>
# (internal; .security/ is git-ignored). Then build_trust_data.py makes the public data.
# Usage: run_static.sh <out_dir>      tools from $FAC_SEC_TOOLS (default ~/.local/share/fac-sec):
#   venv/bin/{bandit,semgrep,pip-audit}, bin/gitleaks, clam/{root,db}
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="${FAC_SEC_TOOLS:-$HOME/.local/share/fac-sec}"
OUT="$(realpath -m "$1")"; mkdir -p "$OUT"; cd "$ROOT"
REV=$(git rev-parse HEAD)
[ -z "$(git status --porcelain -- backend frontend install.sh run.sh requirements.txt)" ] || echo "WARNING: uncommitted product changes" | tee "$OUT/dirty.txt"
step() { echo "== $1"; date -Iseconds > "$OUT/$1.time"; }
rc() { echo "$2" > "$OUT/$1.rc"; }
echo "$REV" > "$OUT/commit.txt"; git log -1 --format=%cI > "$OUT/commit_date.txt"

step bandit
"$T/venv/bin/bandit" --version | head -1 > "$OUT/bandit.version"
"$T/venv/bin/bandit" -r backend -f json -o "$OUT/bandit.json" -q; rc bandit $?

step semgrep
"$T/venv/bin/semgrep" --version > "$OUT/semgrep.version"
"$T/venv/bin/semgrep" scan --metrics=off --config p/python --config p/javascript --config p/security-audit \
  --config p/secrets --timeout 120 --json -o "$OUT/semgrep.json" backend frontend/js frontend/index.html frontend/trust.html \
  install.sh run.sh > "$OUT/semgrep.log" 2>&1; rc semgrep $?

step gitleaks
"$T/bin/gitleaks" version > "$OUT/gitleaks.version"
git rev-list --count HEAD > "$OUT/gitleaks.commits"
"$T/bin/gitleaks" git . --redact --no-banner --report-format json --report-path "$OUT/gitleaks-history.json" > "$OUT/gitleaks-history.log" 2>&1; rc gitleaks-history $?
# tree = exactly what this commit ships (git archive): ignored local folders such as
# .security/ (raw pcaps with throwaway test-session cookies) and .venv are not part of it
G=$(mktemp -d); git archive HEAD | tar -x -C "$G"
(cd "$G" && "$T/bin/gitleaks" dir . --redact --no-banner --report-format json --report-path "$OUT/gitleaks-tree.json" > "$OUT/gitleaks-tree.log" 2>&1); rc gitleaks-tree $?
sed -i "s#$G/##g" "$OUT/gitleaks-tree.json"; rm -rf "$G"

step pip-audit
"$T/venv/bin/pip-audit" --version > "$OUT/pip-audit.version"
.venv/bin/python -m pip freeze --exclude-editable > "$OUT/freeze-dev.txt"
# the runtime set an install gets (requirements.txt resolved in a clean venv)
V=$(mktemp -d); python3 -m venv "$V" && "$V/bin/pip" install -q -r requirements.txt -r requirements-agent.txt && "$V/bin/pip" freeze > "$OUT/freeze-runtime.txt"; rm -rf "$V"
for n in runtime dev; do
  "$T/venv/bin/pip-audit" -r "$OUT/freeze-$n.txt" --format json -o "$OUT/pip-audit-$n.json" --progress-spinner off > "$OUT/pip-audit-$n.log" 2>&1; rc pip-audit-$n $?
done

step clamav
C="$T/clam"; export LD_LIBRARY_PATH="$C/root/usr/lib/x86_64-linux-gnu" CVD_CERTS_DIR="$C/root/etc/clamav/certs"
"$C/root/usr/bin/clamscan" -d "$C/db" --version > "$OUT/clamav.version"
D=$(mktemp -d); git archive --format=tar.gz -o "$D/fac-$REV.tar.gz" HEAD; mkdir "$D/x"; tar -xzf "$D/fac-$REV.tar.gz" -C "$D/x"
sha256sum "$D/fac-$REV.tar.gz" | sed "s#$D/##" > "$OUT/release-tarball.sha256"
"$C/root/usr/bin/clamscan" -d "$C/db" -r -i --scan-archive=yes "$D/fac-$REV.tar.gz" "$D/x" /opt/fac > "$OUT/clamscan.log" 2>&1; rc clamscan $?
sed -i "s#$D/#<release>/#g" "$OUT/clamscan.log"; rm -rf "$D"

step integrity
tests/security/integrity.sh make HEAD "$OUT/SHA256SUMS" > "$OUT/integrity-make.txt"
tests/security/integrity.sh check "$OUT/SHA256SUMS" /opt/fac > "$OUT/integrity-optfac.txt" 2>&1; rc integrity-optfac $?

# the installed version against the manifest of its own release tag
IV=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' /opt/fac/backend/fac/__init__.py 2>/dev/null)
if git rev-parse -q --verify "v$IV^{commit}" >/dev/null; then
  tests/security/integrity.sh make "v$IV" "$OUT/SHA256SUMS-installed" >/dev/null
  { echo "v$IV"; tests/security/integrity.sh check "$OUT/SHA256SUMS-installed" /opt/fac 2>&1 | tail -1; } > "$OUT/integrity-optfac-own.txt"
fi

step pytest
# AI Agent Boarding: boundaries, races, crash, fuzzing and the real Lab (unprivileged namespace)
tests/agent/run_rootless.sh tests/backend/test_agent.py tests/backend/test_agent_security.py -q -p no:warnings \
  --junitxml="$OUT/junit-agent.xml" > "$OUT/pytest-agent.log" 2>&1; rc pytest-agent $?
# 09 input validation, 10 access control, then the whole backend suite as the regression run
.venv/bin/python -m pytest -q -p no:warnings --junitxml="$OUT/junit-input.xml" tests/backend/test_models.py \
  tests/backend/test_v02_hardening.py tests/backend/test_dns_engine.py tests/backend/test_dns_api.py \
  "tests/backend/test_security_assurance.py::test_object_names_with_shell_or_path_payloads_rejected" \
  "tests/backend/test_security_assurance.py::test_capture_download_cannot_leave_capture_dir" > "$OUT/pytest-input.log" 2>&1; rc pytest-input $?
.venv/bin/python -m pytest -q -p no:warnings --junitxml="$OUT/junit-access.xml" tests/backend/test_api.py \
  tests/backend/test_security_assurance.py -k "not payloads and not capture_download" > "$OUT/pytest-access.log" 2>&1; rc pytest-access $?
.venv/bin/python -m pytest -q -p no:warnings --junitxml="$OUT/junit-backend.xml" tests/backend tests/test_content.py > "$OUT/pytest-backend.log" 2>&1; rc pytest-backend $?
date -Iseconds > "$OUT/finished.txt"
grep -h . "$OUT"/*.rc | paste -sd' ' -; ls "$OUT"/*.rc | xargs -n1 basename | paste -sd' ' -
