#!/usr/bin/env bash
# HackNyang FAC - security engine setup (Suricata IDS/IPS, ET Open, nDPI, NFQUEUE).
# Idempotent; safe to re-run. Called by install.sh --with-suricata, or by hand:
#
#   sudo bash backend/fac/content/install/security-engines.sh [--data /var/lib/fac] [--no-rules] [--skip-packages]
#
# What it does
#   1. apt: suricata suricata-update libndpi-bin tshark tcpdump
#   2. kernel: load + persist nfnetlink_queue / nft_queue (inline IPS); report if missing
#   3. disables the distro suricata.service (it hard-codes --af-packet; FAC runs
#      its own fac-suricata.service written on the first IDS/IPS apply)
#   4. first ET Open download with suricata-update into <data>/suricata/update
#   5. self-check: suricata --build-info (NFQ, AF_PACKET), nft queue dry-run
set -euo pipefail
DATA=/var/lib/fac
RULES=1 PACKAGES=1
while [ $# -gt 0 ]; do
  case "$1" in
    --data) DATA="$2"; shift ;;
    --no-rules) RULES=0 ;;
    --skip-packages) PACKAGES=0 ;;
    -h|--help) sed -n 2,14p "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
say() { printf '\033[1;38;2;232;117;50m[FAC/security]\033[0m %s\n' "$*"; }
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

if [ $PACKAGES = 1 ]; then
  say "Installing packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -q suricata suricata-update libndpi-bin tshark tcpdump >/dev/null
fi

say "Kernel modules for inline IPS (NFQUEUE)"
NFQ_OK=1
for m in nfnetlink_queue nft_queue; do
  if modprobe "$m" 2>/dev/null; then echo "  loaded $m"; else echo "  MISSING $m"; NFQ_OK=0; fi
done
if [ $NFQ_OK = 1 ]; then
  printf 'nfnetlink_queue\nnft_queue\n' > /etc/modules-load.d/fac-ips.conf
else
  say "WARNING: nft_queue/nfnetlink_queue not available (install linux-modules-extra-$(uname -r)?)."
  say "         FAC will run IDS (AF_PACKET) + active-response blocking instead of inline IPS."
fi

say "Distro suricata.service -> disabled (FAC manages fac-suricata.service)"
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  systemctl disable --now suricata.service 2>/dev/null || true
fi

mkdir -p "$DATA/suricata/update/data"
if [ $RULES = 1 ]; then
  say "Downloading ET Open with suricata-update (may take a minute)"
  if suricata-update -D "$DATA/suricata/update/data" -o "$DATA/suricata/update/rules" \
       --suricata-conf /etc/suricata/suricata.yaml --no-test --no-reload -q; then
    echo "  rules: $(grep -c '^alert\|^drop' "$DATA/suricata/update/rules/suricata.rules" || true)"
  else
    say "WARNING: suricata-update failed (offline?). FAC keeps working with its local rules;"
    say "         retry later from Security > Rules > Update or re-run this script."
  fi
fi
chmod 700 "$DATA" 2>/dev/null || true

say "Self-check"
suricata --build-info | grep -E "NFQueue support|AF_PACKET support" | sed 's/^/  /' || true
if printf 'table inet fac_capcheck {\n chain c {\n  type filter hook forward priority 0; policy accept;\n  queue num 0 bypass\n }\n}\n' | nft -c -f - 2>/dev/null; then
  echo "  nft queue statement: OK (inline IPS possible)"
else
  echo "  nft queue statement: NOT available (IDS + active response only)"
fi
command -v ndpiReader >/dev/null && echo "  ndpiReader: $(ndpiReader -h 2>&1 | head -1)"
say "Done. Enable IDS/IPS in the GUI (Security > IDS/IPS) and apply."
