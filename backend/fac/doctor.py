"""``run.sh --doctor``: self-check of a FAC installation (binaries, kernel
features per engine, ports, permissions, systemd) with a friendly ko/en report.

    ./run.sh --doctor            # language from $LANG (ko_* -> Korean)
    ./run.sh --doctor --lang en  # force English
    ./run.sh --doctor --json     # machine readable

Read-only: kernel features are probed in throw-away network namespaces
(``network.kernel_caps``) and with ``nft -c`` dry-runs; nothing on the host
changes. Exit code 0 = no FAIL, 1 = at least one FAIL, 2 = bad arguments.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import sys
from pathlib import Path

OK, WARN, FAIL, INFO = "OK", "WARN", "FAIL", "INFO"

# message id -> (en, ko)
MSG: dict[str, tuple[str, str]] = {
    "title": ("HackNyang FAC self-check", "HackNyang FAC 자체 점검"),
    "root": ("running as root", "root 권한으로 실행"),
    "not_root": ("not root: kernel probes and engine control need root (sudo ./run.sh --doctor)",
                 "root가 아닙니다: 커널 점검과 엔진 제어에는 root가 필요합니다 (sudo ./run.sh --doctor)"),
    "python": ("Python {v}", "Python {v}"),
    "python_old": ("Python {v} is older than 3.10", "Python {v} 버전이 3.10보다 낮습니다"),
    "pymods": ("Python packages: {v}", "Python 패키지: {v}"),
    "pymods_missing": ("missing Python packages: {v} (pip install -r requirements.txt)",
                       "누락된 Python 패키지: {v} (pip install -r requirements.txt)"),
    "bin_ok": ("{v}", "{v}"),
    "bin_missing_core": ("{v} not found - required (sudo ./install.sh)", "{v} 없음 - 필수 구성요소 (sudo ./install.sh)"),
    "bin_missing_opt": ("{v} not found - {f} unavailable ({h})", "{v} 없음 - {f} 사용 불가 ({h})"),
    "nft_ok": ("nftables kernel support (dry-run of a test table)", "nftables 커널 지원 (테스트 테이블 dry-run)"),
    "nft_fail": ("nftables dry-run failed: {v}", "nftables dry-run 실패: {v}"),
    "fac_table": ("FAC table loaded on the host (inet fac)", "호스트에 FAC 테이블 적용됨 (inet fac)"),
    "fac_table_none": ("FAC table not loaded on the host yet (apply target host)",
                       "호스트에 아직 FAC 테이블이 없습니다 (대상 host로 적용하세요)"),
    "fwd_on": ("IPv4 forwarding enabled", "IPv4 포워딩 활성화"),
    "fwd_off": ("IPv4 forwarding disabled (FAC switches it on with the first apply to the host)",
                "IPv4 포워딩 비활성화 (호스트에 처음 적용할 때 FAC가 켭니다)"),
    "acct_on": ("conntrack byte/packet accounting on", "conntrack 바이트/패킷 집계 켜짐"),
    "acct_off": ("nf_conntrack_acct=0: session bytes and top talkers stay empty",
                 "nf_conntrack_acct=0: 세션 바이트와 Top 통신 통계가 비어 있게 됩니다"),
    "netns_ok": ("network namespaces (Practice Lab)", "네트워크 네임스페이스 (실습 랩)"),
    "netns_fail": ("cannot create network namespaces: Practice Lab unavailable",
                   "네트워크 네임스페이스 생성 불가: 실습 랩 사용 불가"),
    "cap": ("{f}: {v}", "{f}: {v}"),
    "ips_inline": ("inline IPS possible (nft queue / NFQUEUE)", "인라인 IPS 가능 (nft queue / NFQUEUE)"),
    "ips_no_inline": ("inline IPS unavailable ({v}); IDS + active response is used instead",
                      "인라인 IPS 불가 ({v}); IDS + 자동 차단(active response)으로 동작"),
    "wg_kernel": ("WireGuard: kernel module", "WireGuard: 커널 모듈"),
    "wg_user": ("WireGuard: userspace wireguard-go fallback (slower)", "WireGuard: 사용자 공간 wireguard-go 대체 (느림)"),
    "wg_none": ("WireGuard unavailable (apt install wireguard-tools; kernel module or wireguard-go)",
                "WireGuard 사용 불가 (apt install wireguard-tools; 커널 모듈 또는 wireguard-go 필요)"),
    "vlan_ok": ("802.1Q VLAN interfaces", "802.1Q VLAN 인터페이스"),
    "vlan_no": ("VLANs unavailable (modprobe 8021q)", "VLAN 사용 불가 (modprobe 8021q)"),
    "qos_ok": ("QoS: HTB + leaf {v}", "QoS: HTB + 리프 {v}"),
    "qos_no": ("QoS unavailable: tc HTB qdisc cannot be created (sch_htb)", "QoS 사용 불가: tc HTB qdisc 생성 불가 (sch_htb)"),
    "ifb_ok": ("QoS download shaping (ifb + mirred)", "QoS 다운로드 셰이핑 (ifb + mirred)"),
    "ifb_no": ("download shaping unavailable (ifb/act_mirred modules)", "다운로드 셰이핑 불가 (ifb/act_mirred 모듈)"),
    "port_free": ("port {v} free for FAC", "FAC용 포트 {v} 사용 가능"),
    "port_fac": ("port {v} in use (FAC is probably running)", "포트 {v} 사용 중 (FAC가 실행 중인 것으로 보임)"),
    "dns53": ("port 53 used by another resolver on {v}: FAC dnsmasq binds LAN interfaces only (bind-dynamic)",
              "다른 DNS가 {v}에서 53번 포트 사용 중: FAC dnsmasq는 LAN 인터페이스에만 바인딩 (bind-dynamic)"),
    "data_ok": ("data dir {v} (0700, root)", "데이터 디렉터리 {v} (0700, root)"),
    "data_perm": ("data dir {v} is accessible by other users (chmod 700)", "데이터 디렉터리 {v}에 다른 사용자가 접근 가능 (chmod 700)"),
    "data_missing": ("data dir {v} does not exist yet (created at first start)", "데이터 디렉터리 {v} 없음 (최초 실행 시 생성)"),
    "secret_ok": ("secret files are 0600 ({v} checked)", "비밀 파일 권한 0600 ({v}개 확인)"),
    "secret_bad": ("secret file readable by others: {v}", "다른 사용자가 읽을 수 있는 비밀 파일: {v}"),
    "secret_noperm": ("not checked without root: {v}", "root가 아니라 확인하지 못함: {v}"),
    "tls_ok": ("TLS certificate {v}", "TLS 인증서 {v}"),
    "tls_none": ("no TLS certificate configured: GUI served over plain HTTP", "TLS 인증서 미설정: GUI가 HTTP로 제공됨"),
    "sd_none": ("systemd is not PID 1 (container?): engines are supervised by FAC itself",
                "systemd가 PID 1이 아님 (컨테이너?): 엔진은 FAC가 직접 관리"),
    "unit_ok": ("{v}: {s}", "{v}: {s}"),
    "unit_missing": ("{v} not installed (sudo ./install.sh)", "{v} 미설치 (sudo ./install.sh)"),
    "conflict": ("{v} is active and may conflict with FAC ({h})", "{v} 활성 상태 - FAC와 충돌 가능 ({h})"),
    "summary": ("{ok} OK, {warn} warnings, {fail} failures", "정상 {ok}, 경고 {warn}, 실패 {fail}"),
}

SECTIONS = {"system": ("System", "시스템"), "binaries": ("Binaries", "실행 파일"),
            "kernel": ("Kernel features per engine", "엔진별 커널 기능"), "ports": ("Ports", "포트"),
            "perms": ("Permissions", "권한"), "systemd": ("systemd", "systemd")}

CORE = [("nft", "nftables"), ("ip", "iproute2"), ("conntrack", "conntrack"), ("tc", "iproute2 tc"),
        ("tcpdump", "tcpdump"), ("ping", "iputils-ping"), ("openssl", "openssl")]
OPTIONAL = [("dnsmasq", "DNS filter", "apt install dnsmasq-base"),
            ("wg", "WireGuard VPN", "apt install wireguard-tools"),
            ("wireguard-go", "WireGuard userspace fallback", "apt install wireguard-go"),
            ("suricata", "IDS/IPS", "./install.sh --with-suricata"),
            ("suricata-update", "ET Open rule updates", "apt install suricata-update"),
            ("ndpiReader", "nDPI application report", "apt install libndpi-bin"),
            ("tshark", "TShark decoding", "apt install tshark"),
            ("unshare", "parallel lab WireGuard isolation", "util-linux")]


class Report:
    def __init__(self, lang: str):
        self.lang = lang
        self.items: list[dict] = []

    def add(self, section: str, level: str, key: str, **kw) -> None:
        en, ko = MSG[key]
        self.items.append({"section": section, "level": level, "id": key,
                           "message": (ko if self.lang == "ko" else en).format(**kw), "message_en": en.format(**kw)})

    def counts(self) -> dict:
        return {lv: sum(1 for i in self.items if i["level"] == lv) for lv in (OK, WARN, FAIL, INFO)}


def _which(b: str) -> str | None:
    from .engine import runner
    return runner.which(b)


def _port_in_use(port: int, host: str = "0.0.0.0") -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def check(lang: str = "en", data_dir: str | None = None) -> Report:
    from .engine import network, runner, suricata
    rep = Report(lang)
    root = os.geteuid() == 0
    rep.add("system", OK if root else FAIL, "root" if root else "not_root")
    v = ".".join(map(str, sys.version_info[:3]))
    rep.add("system", OK if sys.version_info >= (3, 10) else FAIL, "python" if sys.version_info >= (3, 10) else
            "python_old", v=v)
    missing = []
    for m in ("fastapi", "uvicorn", "pydantic"):
        try:
            __import__(m)
        except ImportError:
            missing.append(m)
    rep.add("system", FAIL if missing else OK, "pymods_missing" if missing else "pymods",
            v=", ".join(missing) if missing else "fastapi, uvicorn, pydantic")

    # binaries
    for b, pkg in CORE:
        p = _which(b)
        rep.add("binaries", OK if p else FAIL, "bin_ok" if p else "bin_missing_core", v=p or f"{b} ({pkg})")
    for b, feat, hint in OPTIONAL:
        p = _which(b) or (b == "wireguard-go" and _which("wireguard")) or None
        rep.add("binaries", OK if p else WARN, "bin_ok" if p else "bin_missing_opt", v=p or b, f=feat, h=hint)

    # kernel features per engine
    if root and _which("nft"):
        r = runner.run(["nft", "-c", "-f", "-"], record=False,
                       input="table inet fac_doctor {\n chain c { type filter hook forward priority 0; }\n}\n")
        rep.add("kernel", OK if r.ok else FAIL, "nft_ok" if r.ok else "nft_fail", v=r.stderr.strip()[:120])
        t = runner.run(["nft", "list", "table", "inet", "fac"], record=False)
        rep.add("kernel", OK if t.ok else INFO, "fac_table" if t.ok else "fac_table_none")
    fwd = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1"
    rep.add("kernel", OK if fwd else WARN, "fwd_on" if fwd else "fwd_off")
    try:
        acct = Path("/proc/sys/net/netfilter/nf_conntrack_acct").read_text().strip() == "1"
    except OSError:
        acct = False
    rep.add("kernel", OK if acct else WARN, "acct_on" if acct else "acct_off")
    if root:
        caps = network.kernel_caps(refresh=True)
        ok_ns = runner.run(["ip", "netns", "add", f"facdoc-{os.getpid()}"], record=False).ok
        runner.run(["ip", "netns", "del", f"facdoc-{os.getpid()}"], record=False)
        rep.add("kernel", OK if ok_ns else WARN, "netns_ok" if ok_ns else "netns_fail")
        nfq = suricata.nfqueue_capability(refresh=True)
        rep.add("kernel", OK if nfq["available"] else WARN, "ips_inline" if nfq["available"] else "ips_no_inline",
                v=nfq.get("detail") or nfq.get("method"))
        if caps.get("wireguard"):
            rep.add("kernel", OK, "wg_kernel")
        elif caps.get("wireguard_go") and caps.get("wg_tool"):
            rep.add("kernel", WARN, "wg_user")
        else:
            rep.add("kernel", WARN, "wg_none")
        rep.add("kernel", OK if caps.get("vlan") else WARN, "vlan_ok" if caps.get("vlan") else "vlan_no")
        leaf = next((q for q in ("fq_codel", "sfq", "pfifo") if caps.get(f"qdisc:{q}")), None)
        rep.add("kernel", OK if caps.get("qdisc:htb") else WARN, "qos_ok" if caps.get("qdisc:htb") else "qos_no",
                v=leaf or "-")
        ifb = caps.get("ifb") and caps.get("action:mirred")
        rep.add("kernel", OK if ifb else WARN, "ifb_ok" if ifb else "ifb_no")
        for k in ("qdisc:cake", "filter:flower", "filter:u32"):
            rep.add("kernel", INFO, "cap", f=k, v="yes" if caps.get(k) else "no")

    # ports
    port = int(os.environ.get("FAC_PORT", "8443"))
    used = _port_in_use(port)
    rep.add("ports", INFO if used else OK, "port_fac" if used else "port_free", v=port)
    ss = runner.run(["ss", "-H", "-lnu", "sport", "= :53"], record=False)
    holders = sorted({l.split()[3].rsplit(":", 1)[0] for l in ss.stdout.splitlines() if len(l.split()) > 3})
    if holders:
        rep.add("ports", INFO, "dns53", v=", ".join(holders))

    # permissions
    d = Path(data_dir or os.environ.get("FAC_DATA_DIR", "/var/lib/fac"))
    if d.exists():
        st = d.stat()
        good = not (st.st_mode & 0o077) and st.st_uid == 0
        rep.add("perms", OK if good else WARN, "data_ok" if good else "data_perm", v=str(d))
        secrets = [*d.glob("vpn/*/*.key"), *d.glob("vpn/lab/peers/*.key"), d / "users.json",
                   Path("/etc/fac/fac.env"), Path("/etc/fac/tls/fac.key"), Path("/etc/fac/initial-admin-password")]
        bad, n, unreadable = [], 0, []
        for f in secrets:
            try:
                if f.exists():
                    n += 1
                    if stat.S_IMODE(f.stat().st_mode) & 0o077:
                        bad.append(str(f))
            except PermissionError:  # non-root run (allowed by run.sh --doctor): report, do not crash
                unreadable.append(str(f.parent))
        if bad or not unreadable:
            rep.add("perms", WARN if bad else OK, "secret_bad" if bad else "secret_ok", v=", ".join(bad) if bad else n)
        if unreadable:
            rep.add("perms", INFO, "secret_noperm", v=", ".join(sorted(set(unreadable))))
    else:
        rep.add("perms", INFO, "data_missing", v=str(d))
    cert = os.environ.get("FAC_TLS_CERT")
    env_noperm = False
    if not cert:  # `sudo run.sh --doctor` does not load the service's EnvironmentFile
        try:
            env = Path("/etc/fac/fac.env").read_text()
            cert = next((l.split("=", 1)[1].strip() for l in env.splitlines() if l.startswith("FAC_TLS_CERT=")), None)
        except PermissionError:
            env_noperm = True
        except OSError:
            pass
    if env_noperm:
        rep.add("perms", INFO, "secret_noperm", v="/etc/fac/fac.env (TLS)")
    elif cert and Path(cert).exists():
        rep.add("perms", OK, "tls_ok", v=cert)
    else:
        rep.add("perms", WARN, "tls_none")

    # systemd
    if not Path("/run/systemd/system").exists():
        rep.add("systemd", INFO, "sd_none")
    else:
        for unit, required in (("fac.service", True), ("fac-dnsmasq.service", False), ("fac-suricata.service", False)):
            if not (Path("/etc/systemd/system") / unit).exists():
                rep.add("systemd", WARN if required else INFO, "unit_missing", v=unit)
                continue
            a = runner.run(["systemctl", "is-active", unit], record=False, timeout=10).stdout.strip()
            e = runner.run(["systemctl", "is-enabled", unit], record=False, timeout=10).stdout.strip()
            rep.add("systemd", OK if (a == "active" or not required) else WARN, "unit_ok", v=unit, s=f"{a}/{e}")
        for unit, hint in (("dnsmasq.service", "port 53 on LAN interfaces"),
                           ("suricata.service", "FAC runs fac-suricata.service"),
                           ("ufw.service", "its tables can drop traffic FAC accepts")):
            if runner.run(["systemctl", "is-active", "--quiet", unit], record=False, timeout=10).ok:
                # ufw.service stays "active" (oneshot) even when the firewall is disabled
                if unit == "ufw.service" and runner.which("ufw") and \
                        "Status: active" not in runner.run(["env", "LC_ALL=C", "ufw", "status"], record=False, timeout=10).stdout:
                    continue
                rep.add("systemd", WARN, "conflict", v=unit, h=hint)
    return rep


def render(rep: Report) -> str:
    lang = rep.lang
    color = sys.stdout.isatty()
    col = {OK: "\033[32m", WARN: "\033[33m", FAIL: "\033[31m", INFO: "\033[36m"}
    out = [f"== {MSG['title'][1 if lang == 'ko' else 0]} =="]
    for sec, names in SECTIONS.items():
        items = [i for i in rep.items if i["section"] == sec]
        if not items:
            continue
        out.append(f"\n[{names[1] if lang == 'ko' else names[0]}]")
        for i in items:
            tag = f"{i['level']:<4}"
            if color:
                tag = col[i["level"]] + tag + "\033[0m"
            out.append(f"  {tag}  {i['message']}")
    c = rep.counts()
    en, ko = MSG["summary"]
    out.append("\n" + (ko if lang == "ko" else en).format(ok=c[OK], warn=c[WARN], fail=c[FAIL]))
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    lang = "ko" if os.environ.get("LANG", "").startswith("ko") else "en"
    as_json = False
    data_dir = None
    while argv:
        a = argv.pop(0)
        if a == "--lang" and argv:
            lang = argv.pop(0)
        elif a == "--json":
            as_json = True
        elif a == "--data" and argv:
            data_dir = argv.pop(0)
        else:
            print(__doc__)
            return 2
    if lang not in ("ko", "en"):
        print("--lang ko|en")
        return 2
    rep = check(lang, data_dir)
    if as_json:
        print(json.dumps({"items": rep.items, "counts": rep.counts()}, ensure_ascii=False, indent=1))
    else:
        print(render(rep))
    return 1 if rep.counts()[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
