#!/usr/bin/env bash
# HackNyang FAC installer for Ubuntu 24.04 LTS / Debian 12 (VMware Linux VM).
#
#   sudo ./install.sh                  # core engines + FAC in /opt/fac, systemd service
#   sudo ./install.sh --with-all       # + Suricata/nDPI, dnsmasq, WireGuard, TShark
#   sudo ./install.sh --with-suricata --with-dnsmasq --with-wireguard --with-tshark --with-ndpi
#   sudo ./install.sh --no-service     # install only, do not enable/start fac.service
#   sudo ./install.sh --with-agent     # AI Agent Boarding adapter (Lab only; needs a provider CLI, see docs)
#   sudo ./install.sh --no-rules       # with Suricata: skip the first ET Open download
#   sudo ./install.sh --skip-packages  # do not run apt (offline / packages already installed)
#   sudo ./install.sh --dev            # also install test tooling (pytest, playwright)
#   sudo ./install.sh --uninstall      # remove FAC (program, units, kernel settings); keeps data
#   sudo ./install.sh --uninstall --purge   # ... and delete /var/lib/fac, /etc/fac, /var/log/fac
#
# Re-running is safe (idempotent): existing data, TLS key, admin password and
# fac.env are kept; new settings are appended to fac.env only when missing.
set -euo pipefail
umask 022   # root runs what is installed here: a loose umask of the caller must not make it group-writable

PREFIX="${FAC_PREFIX:-/opt/fac}"
ETC="${FAC_ETC:-/etc/fac}"
# a data folder chosen at the first install is written in fac.env: an upgrade and --uninstall find it there
ENV_DATA="$(sed -n 's/^FAC_DATA_DIR=//p' "$ETC/fac.env" 2>/dev/null | tail -1 || true)"
DATA="${FAC_DATA:-${ENV_DATA:-/var/lib/fac}}"
for d in "$PREFIX" "$DATA" "$ETC"; do
  case "$d" in *..*) ;; /?*/?*) continue ;; esac
  echo "not a folder of its own: $d (FAC_PREFIX, FAC_DATA, FAC_ETC need a full path such as /srv/fac)" >&2; exit 2
done
WITH_SURICATA=0 WITH_DNSMASQ=0 WITH_WG=0 WITH_TSHARK=0 WITH_NDPI=0 WITH_AGENT=0
SERVICE=1 DEV=0 RULES=1 PACKAGES=1 UNINSTALL=0 PURGE=0
for a in "$@"; do
  case "$a" in
    --with-suricata) WITH_SURICATA=1 WITH_NDPI=1 ;;
    --with-dnsmasq) WITH_DNSMASQ=1 ;;
    --with-wireguard) WITH_WG=1 ;;
    --with-tshark) WITH_TSHARK=1 ;;
    --with-ndpi) WITH_NDPI=1 ;;
    --with-all) WITH_SURICATA=1 WITH_DNSMASQ=1 WITH_WG=1 WITH_TSHARK=1 WITH_NDPI=1 ;;
    --with-agent) WITH_AGENT=1 ;;
    --no-service) SERVICE=0 ;;
    --no-rules) RULES=0 ;;
    --skip-packages) PACKAGES=0 ;;
    --dev) DEV=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    -h|--help) sed -n 2,17p "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1;38;2;232;117;50m[FAC]\033[0m %s\n' "$*"; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo ./install.sh)"; exit 1; }
HAVE_SYSTEMD=0
[ -d /run/systemd/system ] && command -v systemctl >/dev/null && HAVE_SYSTEMD=1
SRC="$(cd "$(dirname "$0")" && pwd)"

# Files outside $PREFIX/$DATA/$ETC that FAC installs (removed by --uninstall)
SYSCTL_FILE=/etc/sysctl.d/90-fac.conf
MOD_CORE=/etc/modules-load.d/fac.conf
MOD_NET=/etc/modules-load.d/fac-net.conf
MOD_IPS=/etc/modules-load.d/fac-ips.conf
RT_PROTOS=/etc/iproute2/rt_protos.d/fac.conf
UNITS="fac.service fac-lockdown.service fac-dnsmasq.service fac-suricata.service"
# What FAC consists of. Only this is copied and made readable for everyone: a backup, a key or a capture
# somebody left next to it is not.
SHIPPED=".github .gitignore .gitleaksignore backend frontend deploy docs tests install.sh run.sh VERSION constraints.txt requirements.txt
  requirements-agent.txt requirements-dev.txt README.md CHANGELOG.md CLAUDE.md DEV_LOG.md NEXT.md PROJECT_STATUS.md
  SECURITY.md VERIFICATION.md BRAND.md LICENSE NOTICE memory scripts"

# ---------------------------------------------------------------------------- uninstall
if [ $UNINSTALL = 1 ]; then
  say "Uninstalling HackNyang FAC (data is kept unless --purge)"
  if [ $HAVE_SYSTEMD = 1 ]; then
    for u in $UNITS; do
      systemctl disable --now "$u" 2>/dev/null || true
      rm -f "/etc/systemd/system/$u"
    done
    systemctl daemon-reload || true
  fi
  # engines FAC supervised itself (dnsmasq, suricata, wireguard-go) on the host
  if [ -d "$DATA/run" ]; then
    for f in "$DATA"/run/*@host.json; do
      [ -e "$f" ] || continue
      pid="$(sed -n 's/.*"pid": *\([0-9][0-9]*\).*/\1/p' "$f")"
      [ -n "$pid" ] && kill -TERM -- "-$pid" 2>/dev/null || true
      rm -f "$f"
    done
  fi
  # While the ruleset still filters: the WireGuard interfaces FAC made, then the forwarding it switched on
  for ifn in $( { cat "$DATA/vpn/host/interfaces"; for k in "$DATA"/vpn/host/*.key "$DATA"/vpn/host/*.conf; do
                   k="${k##*/}"; echo "${k%.*}"; done; } 2>/dev/null | grep -E '^[A-Za-z][A-Za-z0-9_.-]{0,14}$' | sort -u); do
    ip link show dev "$ifn" >/dev/null 2>&1 && ip link del dev "$ifn" && say "removed WireGuard interface $ifn"
  done
  if [ -f "$DATA/forwarding.before" ]; then
    sysctl -q -e -p "$DATA/forwarding.before" && rm -f "$DATA/forwarding.before" && say "IP forwarding is back to what it was before FAC"
  fi
  # FAC owns exactly one nftables table
  if command -v nft >/dev/null && nft list table inet fac >/dev/null 2>&1; then
    nft delete table inet fac && say "removed nftables table inet fac (traffic is no longer filtered by FAC)"
  fi
  # QoS download shaping devices are named ifb<interface> (ifbens33); the kernel's own ifb0/ifb1 are left alone
  for d in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep '^ifb[a-z]' || true); do
    ip link del dev "$d" 2>/dev/null || true
  done
  rm -f "$SYSCTL_FILE" "$MOD_CORE" "$MOD_NET" "$MOD_IPS" "$RT_PROTOS"
  rm -rf "$PREFIX"
  if [ $PURGE = 1 ]; then
    rm -rf "$DATA" "$ETC" /var/log/fac
    say "purged $DATA $ETC /var/log/fac"
  else
    say "kept $DATA and $ETC (use --uninstall --purge to delete them)"
  fi
  say "Done. apt packages were left unchanged. IP forwarding is now: $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unknown)"
  exit 0
fi

# ---------------------------------------------------------------------------- packages
command -v apt-get >/dev/null || [ $PACKAGES = 0 ] || { echo "apt-get not found: FAC supports Ubuntu/Debian"; exit 1; }
if [ $PACKAGES = 1 ]; then
  say "Installing packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  PKGS="python3 python3-venv python3-pip nftables conntrack iproute2 tcpdump iputils-ping openssl ca-certificates util-linux"
  [ $WITH_SURICATA = 1 ] && PKGS="$PKGS suricata suricata-update"
  [ $WITH_NDPI = 1 ] && PKGS="$PKGS libndpi-bin"
  [ $WITH_DNSMASQ = 1 ] && PKGS="$PKGS dnsmasq-base dnsutils"
  [ $WITH_WG = 1 ] && PKGS="$PKGS wireguard-tools"
  [ $WITH_TSHARK = 1 ] && PKGS="$PKGS tshark"
  # shellcheck disable=SC2086  # word splitting of the package list is intended
  apt-get install -y -q $PKGS
  if [ $WITH_WG = 1 ] && ! modprobe -n wireguard 2>/dev/null; then
    say "kernel has no wireguard module: installing the userspace fallback wireguard-go"
    apt-get install -y -q wireguard-go || say "wireguard-go not available (enable the universe repository)"
  fi
else
  say "Skipping apt (--skip-packages)"
fi

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  say "WARNING: ufw is active. Its tables can drop traffic FAC accepts. Consider: sudo ufw disable"
fi

# ---------------------------------------------------------------------------- program
say "Copying FAC to $PREFIX"
mkdir -p "$PREFIX"
if [ "$SRC" != "$PREFIX" ]; then
  ITEMS=()
  for i in $SHIPPED; do if [ -e "$SRC/$i" ]; then ITEMS+=("$i"); fi; done
  tar -C "$SRC" --exclude='__pycache__' --exclude=.pytest_cache --exclude=memory/private -cf - "${ITEMS[@]}" | tar -C "$PREFIX" --no-same-owner -xf -
fi
# The service runs these files as root: nobody else may change them. Also corrects folders and files
# left by an earlier install, before anything from $PREFIX is executed. Everyone may read the program (no secrets
# there): the copy keeps the modes of the source folder, and the AI account has to start the fac-mcp adapter.
# Anything else in the folder (an earlier version copied all it found) is for root only.
chown -hR root:root "$PREFIX"
chmod 755 "$PREFIX"
for f in "$PREFIX"/* "$PREFIX"/.[!.]*; do
  if [ -L "$f" ] || [ ! -e "$f" ]; then continue; fi
  case " $(echo $SHIPPED) .venv " in
    *" ${f##*/} "*) chmod -R go-w,a+rX "$f" ;;
    *) chmod -R go-rwx "$f" ;;
  esac
done
chmod 755 "$PREFIX/run.sh" "$PREFIX/install.sh"

say "Creating Python virtual environment"
[ -x "$PREFIX/.venv/bin/python" ] || python3 -I -m venv "$PREFIX/.venv"   # -I: no Python file from the folder this was started in
"$PREFIX/.venv/bin/pip" install -q --upgrade pip
"$PREFIX/.venv/bin/pip" install -q -r "$PREFIX/requirements.txt"
# an upgrade keeps the AI adapter working where it is already set up
if [ $WITH_AGENT = 1 ] || grep -qs '^FAC_AGENT_USER=.' "$ETC/fac.env"; then
  "$PREFIX/.venv/bin/pip" install -q -r "$PREFIX/requirements-agent.txt"
fi
if [ $DEV = 1 ]; then
  "$PREFIX/.venv/bin/pip" install -q -r "$PREFIX/requirements-dev.txt"
  "$PREFIX/.venv/bin/python" -I -m playwright install --with-deps chromium || say "playwright browser install failed (GUI tests will skip)"
fi

# ---------------------------------------------------------------------------- kernel
say "Kernel settings (conntrack accounting, modules)"
# Up to v0.4.4 this file made the machine a router at every boot, with or without a ruleset. Now the first apply
# switches forwarding on and remembers what it was, unless another file asks for it.
if grep -qs '^net\.ipv4\.ip_forward *= *1' "$SYSCTL_FILE" && [ ! -e "$DATA/forwarding.before" ] &&
   ! find /etc/sysctl.conf /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d -type f ! -path "$SYSCTL_FILE" \
       -exec grep -lsE '^ *net[./]ipv4[./]ip_forward *= *1' {} + 2>/dev/null | grep -q .; then
  if [ -e "$DATA/running.json" ]; then   # a ruleset is confirmed: forwarding stays on, --uninstall ends it
    (umask 077; printf 'net.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\n' > "$DATA/forwarding.before")
  else
    sysctl -q -w net.ipv4.ip_forward=0 2>/dev/null || true
    sysctl -q -w net.ipv6.conf.all.forwarding=0 2>/dev/null || true
    say "IP forwarding is off until the first apply (restart Docker or other programs that need it)"
  fi
fi
install -m 0644 "$PREFIX/deploy/90-fac.conf" "$SYSCTL_FILE"
echo nf_conntrack > "$MOD_CORE"
install -m 0644 "$PREFIX/deploy/fac-modules.conf" "$MOD_NET"
modprobe nf_conntrack 2>/dev/null || true
for m in 8021q wireguard sch_htb sch_fq_codel ifb act_mirred cls_u32 cls_flower; do
  modprobe "$m" 2>/dev/null || say "kernel module $m not available (feature check: ./run.sh --doctor)"
done
modprobe nft_queue 2>/dev/null || say "nft_queue module not available: IPS policies run as IDS + active response"
sysctl -q -p "$SYSCTL_FILE" 2>/dev/null || sysctl -q --system || true
mkdir -p "$(dirname "$RT_PROTOS")"
install -m 0644 "$PREFIX/deploy/fac-rt_protos.conf" "$RT_PROTOS"   # "proto fac" in ip route

# ---------------------------------------------------------------------------- data, TLS, env
say "Data and TLS"
mkdir -p "$DATA" "$ETC/tls" /var/log/fac "$DATA/dns/import"
chmod 700 "$DATA" "$ETC"
if [ ! -f "$ETC/tls/fac.crt" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$(hostname)/O=HackNyang FAC" \
    -keyout "$ETC/tls/fac.key" -out "$ETC/tls/fac.crt" >/dev/null 2>&1
fi
chmod 600 "$ETC/tls/fac.key"
if [ ! -f "$ETC/fac.env" ]; then
  umask 077
  cat > "$ETC/fac.env" <<ENV
FAC_DATA_DIR=$DATA
FAC_PORT=8443
FAC_TLS_CERT=$ETC/tls/fac.crt
FAC_TLS_KEY=$ETC/tls/fac.key
ENV
  umask 022
fi
# The first password creates the account here and is stored nowhere else: in fac.env every process FAC starts
# would inherit it, and it would come back if users.json were ever deleted.
if [ ! -f "$DATA/users.json" ]; then
  PW="$(sed -n 's/^FAC_ADMIN_PASSWORD=//p' "$ETC/fac.env" | tail -1)"
  [ -n "$PW" ] || PW="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-16)"
  (umask 077; echo "$PW" > "$ETC/initial-admin-password")
  # -I: never import from the folder the installer was started in
  FAC_ADMIN_PASSWORD="$PW" "$PREFIX/.venv/bin/python" -I -c \
    'import sys; sys.path.insert(0, sys.argv[1]); import pathlib; from fac.auth import Auth; Auth(pathlib.Path(sys.argv[2]))' \
    "$PREFIX/backend" "$DATA"
fi
sed -i '/^FAC_ADMIN_PASSWORD=/d' "$ETC/fac.env"
# settings added in v0.2.0 (appended once on upgrade)
# (systemd EnvironmentFile has no inline comments: the comment goes on its own line)
sed -i 's/^\(FAC_RESTORE_ON_START=1\) *#.*/\1/' "$ETC/fac.env"   # fix files written by an early v0.2 build
if ! grep -q '^FAC_RESTORE_ON_START=' "$ETC/fac.env"; then
  printf '%s\n' "# re-apply the confirmed host config after a reboot / engine crash" "FAC_RESTORE_ON_START=1" >> "$ETC/fac.env"
fi
chmod 600 "$ETC/fac.env"
[ -f "$ETC/initial-admin-password" ] && chmod 600 "$ETC/initial-admin-password"

# ---------------------------------------------------------------------------- security engines
if [ $WITH_SURICATA = 1 ]; then
  say "Security engines (Suricata, nDPI, NFQUEUE, ET Open)"
  SEC_ARGS=(--data "$DATA")
  [ $RULES = 0 ] && SEC_ARGS+=(--no-rules)
  [ $PACKAGES = 0 ] && SEC_ARGS+=(--skip-packages)
  bash "$PREFIX/backend/fac/content/install/security-engines.sh" "${SEC_ARGS[@]}" || \
    say "security-engines.sh reported a problem (FAC still runs; see ./run.sh --doctor)"
fi

# ---------------------------------------------------------------------------- systemd
if [ $HAVE_SYSTEMD = 1 ]; then
  if [ $WITH_DNSMASQ = 1 ] || [ -f /etc/systemd/system/fac-dnsmasq.service ]; then
    say "Installing fac-dnsmasq.service (enabled by FAC on the first successful DNS-filter apply)"
    install -m 0644 "$PREFIX/deploy/fac-dnsmasq.service" /etc/systemd/system/fac-dnsmasq.service
    sed -i "s#/var/lib/fac#$DATA#g" /etc/systemd/system/fac-dnsmasq.service
    if systemctl is-enabled --quiet dnsmasq.service 2>/dev/null; then
      say "NOTE: the distribution dnsmasq.service is enabled; disable it to free port 53 on LAN interfaces"
    fi
  fi
  # fac-suricata.service is written by FAC itself on the first IDS/IPS apply (its argv depends on the config)
  install -m 0644 "$PREFIX/deploy/fac.service" /etc/systemd/system/fac.service
  sed -i -e "s#/opt/fac#$PREFIX#g" -e "s#/etc/fac/#$ETC/#g" /etc/systemd/system/fac.service
  install -m 0644 "$PREFIX/deploy/fac-lockdown.service" /etc/systemd/system/fac-lockdown.service
  sed -i -e "s#/opt/fac#$PREFIX#g" -e "s#/var/lib/fac#$DATA#g" /etc/systemd/system/fac-lockdown.service
  systemctl daemon-reload
  if [ $SERVICE = 1 ]; then
    systemctl enable fac-lockdown.service   # acts at the next boot; starting it now would cut live traffic
    say "Enabling and (re)starting fac.service"
    systemctl enable fac.service
    systemctl restart fac.service
  fi
elif [ $SERVICE = 1 ]; then
  say "systemd is not running (container?): start FAC with: sudo sh -c 'set -a; . $ETC/fac.env; exec $PREFIX/run.sh --prod'"
fi

IP="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)"
say "Done."
echo "  GUI:      https://${IP:-<vm-ip>}:8443   (self-signed certificate)"
echo "  Login:    admin / $(cat "$ETC/initial-admin-password" 2>/dev/null || echo '<unchanged>')"
echo "  Password file: $ETC/initial-admin-password (change it in System > Admin, then delete the file)"
echo "  Logs:     journalctl -u fac -f"
echo "  Check:    sudo $PREFIX/run.sh --doctor        (engines, kernel features, ports, permissions)"
echo "  Safety:   every apply auto-rolls back after 60 s unless you press Confirm."
