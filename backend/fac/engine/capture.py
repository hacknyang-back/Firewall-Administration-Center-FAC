"""Bounded packet capture with tcpdump (pcap saved for Wireshark/TShark)."""
from __future__ import annotations

import re
import time
from pathlib import Path

from . import runner

BPF_SAFE = re.compile(r"^[A-Za-z0-9 .:/()\[\]!=<>&|-]*\Z")
KEEP_FILES, KEEP_BYTES = 50, 500 * 1024 * 1024  # saved captures: the newest ones within both limits
IF_SAFE = re.compile(r"^[A-Za-z0-9_.\-@]{1,15}\Z")


def parse_tcpdump_line(line: str) -> dict:
    # "12:00:00.000000 IP 192.168.10.10.40000 > 203.0.113.50.80: Flags [S], seq 1, ... length 0"
    m = re.match(r"^(\S+)\s+(?:(\S+)\s+(In|Out|P|M)\s+)?(IP6?|ARP)\s+(\S+?)(?:\.(\d+))?\s+>\s+(\S+?)(?:\.(\d+))?:\s*(.*)$", line)
    if not m:
        return {"raw": line}
    flags = re.search(r"Flags \[([^\]]+)\]", m.group(9) or "")
    proto = "tcp" if flags else ("icmp" if "ICMP" in (m.group(9) or "") else ("udp" if "UDP" in (m.group(9) or "") or m.group(6) else "other"))
    return {"time": m.group(1), "iface": m.group(2), "dir": m.group(3), "family": m.group(4), "src": m.group(5),
            "sport": m.group(6), "dst": m.group(7), "dport": m.group(8), "proto": proto,
            "flags": flags.group(1) if flags else None, "info": (m.group(9) or "")[:200], "raw": line}


def prune(folder: Path) -> None:
    total = 0
    for i, p in enumerate(sorted(folder.glob("*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True)):
        total += p.stat().st_size
        if i and (i >= KEEP_FILES or total > KEEP_BYTES):  # the newest always stays: it was just asked for
            p.unlink(missing_ok=True)


def capture(data_dir: Path, iface: str = "any", bpf: str = "", count: int = 50, seconds: int = 10,
            ns: str | None = None) -> dict:
    if not IF_SAFE.match(iface):
        raise ValueError("invalid interface")
    if not BPF_SAFE.match(bpf or "") or any(t.startswith("-") for t in (bpf or "").split()):
        # a token like "-z cmd" would be parsed by tcpdump as an option (command execution)
        raise ValueError("filter contains unsupported characters")
    count = max(1, min(int(count), 2000))
    seconds = max(1, min(int(seconds), 60))
    if not runner.which("tcpdump"):
        return {"ok": False, "error": "tcpdump not installed"}
    pcap = Path(data_dir) / "captures" / f"cap-{time.time_ns() // 1_000_000}.pcap"
    argv = ["timeout", str(seconds), "tcpdump", "-i", iface, "-nn", "-c", str(count), "-w", str(pcap)]
    if bpf.strip():
        argv += ["--", *bpf.split()]
    r = runner.run(argv, ns=ns, timeout=seconds + 5)
    if r.rc not in (0, 124):  # 124: the time limit ended it; anything else is tcpdump's own error, not "no packets"
        return {"ok": False, "command": " ".join(r.argv), "error": (r.stderr.strip() or f"tcpdump exited {r.rc}")[-500:]}
    rd = runner.run(["tcpdump", "-nn", "-tt", "-r", str(pcap)], ns=ns, record=False)
    prune(pcap.parent)
    pkts = [parse_tcpdump_line(l) for l in rd.stdout.splitlines() if l.strip()]
    return {"ok": pcap.exists(), "command": " ".join(r.argv), "pcap": pcap.name, "packets": pkts,
            "stderr": "\n".join([r.stderr.strip(), *([] if rd.ok else [rd.stderr.strip()])])[-500:]}
