#!/usr/bin/env bash
# Run pytest with a real Practice Lab but without sudo: root of an unprivileged user + network + mount
# namespace. The host firewall and network cannot be reached from there.
#   tests/agent/run_rootless.sh tests/backend/test_agent.py -q
# FAC_TOOLS=<folder>: engines that are not installed here (Suricata, conntrack, wg, ...), unpacked with "dpkg -x" into this
# folder; they are laid over /usr and /etc inside the namespace only, nothing on this machine changes.
# FAC_RUN=<program>: run this instead of pytest, e.g. FAC_RUN="tests/truth/grade.py" (a file for Python).
cd "$(dirname "$0")/../.." || exit 1
exec unshare -Urmn --kill-child bash -c '
  mount -t tmpfs none /run && mkdir -p /run/netns && ip link set lo up || exit 1
  if [ -n "${FAC_TOOLS:-}" ]; then
    for d in usr etc; do [ ! -d "$FAC_TOOLS/$d" ] || mount -t overlay fac-tools -o "lowerdir=$FAC_TOOLS/$d:/$d" "/$d" || exit 1; done
    if [ -e /usr/lib/one_user.so ]; then export LD_PRELOAD=/usr/lib/one_user.so; fi   # see one_user.c
  fi
  if [ -n "${FAC_RUN:-}" ]; then exec .venv/bin/python "$FAC_RUN" "$@"; fi
  exec .venv/bin/python -m pytest -p no:cacheprovider "$@"' _ "$@"
