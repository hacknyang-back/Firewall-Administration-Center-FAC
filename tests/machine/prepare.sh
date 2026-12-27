#!/usr/bin/env bash
# What the tests need on a fresh Ubuntu test machine: the engines as packages, the kernel modules, the Python packages.
set -euo pipefail
cd "$(dirname "$0")/../.."
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -q
sudo apt-get install -y -q nftables conntrack iproute2 tcpdump iputils-ping suricata dnsmasq-base dnsutils wireguard-tools libndpi-bin python3-venv
sudo systemctl disable --now suricata 2>/dev/null || true      # the package starts one of its own
for m in nf_conntrack nft_queue nft_ct nft_nat nft_masq nft_redir nft_reject_inet nft_fib_inet nft_log 8021q wireguard sch_htb sch_fq_codel sch_ingress ifb act_mirred cls_u32 cls_flower dummy veth; do
  sudo modprobe "$m" 2>/dev/null || echo "no module $m"
done
python3 -m venv .venv
.venv/bin/pip install -q -r requirements-dev.txt
