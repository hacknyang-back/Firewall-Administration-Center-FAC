#!/usr/bin/env bash
# Run pytest with a real Practice Lab but without sudo: root of an unprivileged user + network + mount
# namespace. The host firewall and network cannot be reached from there.
#   tests/agent/run_rootless.sh tests/backend/test_agent.py -q
cd "$(dirname "$0")/../.." || exit 1
exec unshare -Urmn --kill-child bash -c '
  mount -t tmpfs none /run && mkdir -p /run/netns && ip link set lo up && exec .venv/bin/python -m pytest -p no:cacheprovider "$@"' _ "$@"
