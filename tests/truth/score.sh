#!/usr/bin/env bash
# The whole score sheet for one FAC: five kinds of cases against the answer sheet, one JSON file each.
#   tests/truth/score.sh <output folder> [<folder of another FAC version>]
cd "$(dirname "$0")/../.." || exit 1
out=$(realpath -m "$1") && mkdir -p "$out" || exit 1
code=$(realpath "${2:-.}")
# FAC_APART=1 (with sudo, on a test machine): real root in namespaces of its own instead of an unprivileged one
run() { if [ -n "${FAC_APART:-}" ]; then tests/machine/apart.sh .venv/bin/python tests/truth/grade.py "$@"; else FAC_RUN=tests/truth/grade.py tests/agent/run_rootless.sh "$@"; fi; }
one() { run --code "$code" --packets 40 --out "$out/$1.json" "${@:2}" | head -1 | sed "s/^/$1 /"; }
one policies --seed 101 --cases 250
one apps     --seed 102 --cases 120 --apps
one blocks   --seed 103 --cases 80 --blocks
one open     --seed 104 --cases 150 --open
one clock    --seed 105 --cases 100 --clock
