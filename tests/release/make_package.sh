#!/usr/bin/env bash
# Recovery package of a tag for a new Ubuntu 22.04 VM: source, Git history, Python wheels, checksums.
#   tests/release/make_package.sh <tag> <out_dir> [previous fac-aegis-*.tar.gz]
# No sudo. Without a previous package the wheels come from PyPI: needs Ubuntu 22.04 (Python 3.10) with .venv and the
# network. With one its wheels are used again, on any machine; only when the requirements did not change since.
# Contains only what is in Git plus redistributable Python wheels. No data, settings, keys or logins.
set -euo pipefail
cd "$(dirname "$0")/../.."
TAG="$1"; OUT="$(realpath -m "$2")"; N="fac-aegis-$TAG"; D="$OUT/$N"; PREV="${3:+$(realpath "$3")}"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || { echo "no such tag: $TAG"; exit 2; }
[ "v$(git show "$TAG:VERSION")" = "$TAG" ] || { echo "VERSION in $TAG is not ${TAG#v}"; exit 2; }
[ ! -e "$D" ] || { echo "exists: $D"; exit 2; }
mkdir -p "$D"/{source,wheels,config-example}

git archive "$TAG" | tar -x -C "$D/source"
git bundle create -q "$D/repository.bundle" refs/heads/feature/ai-agent-boarding "refs/tags/$TAG" refs/tags/v0.2.1 refs/tags/v0.3.0
cp "$D/source/docs/RESTORE.md" "$D/RESTORE.md"

if [ -n "$PREV" ]; then
  O=$(mktemp -d); trap 'rm -rf "$O"' EXIT
  tar -xzf "$PREV" -C "$O" --strip-components=1
  (cd "$O" && sha256sum --quiet -c SHA256SUMS.txt)
  for f in requirements.txt requirements-agent.txt constraints.txt backend/fac/defaults.py; do
    cmp "$O/source/$f" "$D/source/$f" || { echo "$f changed: build without a previous package"; exit 2; }
  done
  cp "$O"/wheels/* "$D/wheels/"; cp "$O/config-example/candidate.example.json" "$D/config-example/"
else
# runtime wheels for Ubuntu 22.04 (Python 3.10, x86_64), at the tested versions
.venv/bin/python -m pip download -q --only-binary=:all: -d "$D/wheels" -c "$D/source/constraints.txt" -r "$D/source/requirements.txt" -r "$D/source/requirements-agent.txt" pip
python3 - "$D/wheels" > "$D/wheels/LICENSES.txt" <<'PY'
import email, sys, zipfile
from pathlib import Path
print("Python packages in this folder, unmodified from PyPI. Full licence texts are inside each wheel.\n")
for w in sorted(Path(sys.argv[1]).glob("*.whl")):
    z = zipfile.ZipFile(w)
    m = email.message_from_bytes(z.read(next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))))
    lic = m["License-Expression"] or "; ".join(c.split("::")[-1].strip() for c in m.get_all("Classifier", []) if c.startswith("License")) or (m["License"] or "").split("\n")[0]
    assert lic, f"no licence stated: {w.name}"
    print(f"{m['Name']} {m['Version']}: {lic}")
PY
PYTHONPATH="$D/source/backend" PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -c 'import json; from fac.defaults import DEFAULT_CONFIG as c; print(json.dumps(c, indent=1, ensure_ascii=False))' > "$D/config-example/candidate.example.json"
fi

cat > "$D/config-example/fac.env.example" <<'ENV'
# Example of /etc/fac/fac.env. install.sh writes the real file with a random first password.
FAC_DATA_DIR=/var/lib/fac
FAC_PORT=8443
FAC_TLS_CERT=/etc/fac/tls/fac.crt
FAC_TLS_KEY=/etc/fac/tls/fac.key
FAC_RESTORE_ON_START=1
# AI Agent Boarding: ordinary account in which Claude Code / Codex is logged in
#FAC_AGENT_USER=<account>
ENV

(cd "$D" && find . -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS.txt)
tar -C "$OUT" --owner=0 --group=0 --numeric-owner --sort=name --mtime="$(git log -1 --format=%cI "$TAG^{commit}")" -cf - "$N" | gzip -n > "$OUT/$N.tar.gz"
(cd "$OUT" && sha256sum "$N.tar.gz" | tee "$N.tar.gz.sha256"); du -h "$OUT/$N.tar.gz" | cut -f1
tests/security/integrity.sh make "$TAG" "$OUT/SHA256SUMS-$TAG.txt"
