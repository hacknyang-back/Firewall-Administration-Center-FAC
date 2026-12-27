"""The real kernel as a witness: a firewall namespace with the five interfaces of make.LINKS, and one namespace that holds the
far ends of all five cables. Frames are put on a cable by hand, so any sender address is possible, and every frame carries
a number of its own: what comes out where, and with which addresses, is read from the cables, not from FAC.

Needs root of a network namespace (tests/agent/run_rootless.sh) and touches nothing outside of its two namespaces."""
from __future__ import annotations

import ctypes
import json
import os
import select
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field
from ipaddress import ip_address

from .make import LINKS
from .oracle import Pkt

MAGIC = b"FACtruth"
CLONE_NEWNET = 0x40000000
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}


def _sh(*argv, ns=None, input=None, ok=True):
    r = subprocess.run([*(["ip", "netns", "exec", ns] if ns else []), *argv], input=input, capture_output=True, text=True)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(argv)[:200]}: {r.stderr[:600]}")
    return r


def _sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


@dataclass
class Seen:
    """What became of one frame."""
    out: list = field(default_factory=list)       # (interface, src, dst, sport, dport)
    refused: bool = False                         # an ICMP "not allowed" came back to the sender's side
    answered: bool = False                        # the firewall itself answered a ping


class Wire:
    def __init__(self, prefix: str | None = None):
        prefix = prefix or os.environ.get("FAC_LAB_PREFIX", "fact")
        self.fw, self.far, self.serial = f"{prefix}-tfw", f"{prefix}-tfar", 0
        self.close()
        for n in (self.fw, self.far):
            _sh("ip", "netns", "add", n)
            _sh("ip", "link", "set", "lo", "up", ns=n)
        sysctl = ["net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv6.conf.default.accept_dad=0", "net.ipv4.icmp_ratelimit=0", "net.ipv6.icmp.ratelimit=0"]
        sysctl += [f"net.ipv4.conf.{x}.{k}=0" for x in ("all", "default") for k in ("rp_filter", "send_redirects")]
        _sh("sysctl", "-qw", *sysctl, ns=self.fw)
        _sh("sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1", ns=self.far)
        self.mac = {}
        for n, (dev, (a4, a6, nets)) in enumerate(LINKS.items()):
            _sh("ip", "link", "add", dev, "netns", self.fw, "type", "veth", "peer", "name", dev, "netns", self.far)
            here, there = f"02:00:00:00:01:{n:02x}", f"02:00:00:00:02:{n:02x}"
            self.mac[dev] = (bytes.fromhex(here.replace(":", "")), bytes.fromhex(there.replace(":", "")))
            _sh("ip", "link", "set", dev, "address", here, "up", ns=self.fw)
            _sh("ip", "link", "set", dev, "address", there, "up", ns=self.far)
            g4, g6 = a4.rsplit(".", 1)[0] + ".254", a6[:-1] + "fe"
            _sh("ip", "addr", "add", f"{a4}/24", "dev", dev, ns=self.fw)
            _sh("ip", "-6", "addr", "add", f"{a6}/64", "dev", dev, "nodad", ns=self.fw)
            for g in (g4, g6):
                _sh("ip", "neigh", "add", g, "lladdr", there, "dev", dev, "nud", "permanent", ns=self.fw)
            for net in nets:
                _sh("ip", *(["-6"] if ":" in net else []), "route", "add", net, "via", g6 if ":" in net else g4, "dev", dev, ns=self.fw)
        self.sock = self._socket(self.far)
        time.sleep(.1)

    def close(self):
        if getattr(self, "sock", None):
            self.sock.close()
        for n in (self.fw, self.far):
            _sh("ip", "netns", "del", n, ok=False)

    @staticmethod
    def _socket(ns: str) -> socket.socket:
        libc = ctypes.CDLL(None, use_errno=True)
        with open("/proc/self/ns/net") as here, open(f"/run/netns/{ns}") as there:
            if libc.setns(there.fileno(), CLONE_NEWNET):
                raise OSError(ctypes.get_errno(), "setns")
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 23)
            finally:
                libc.setns(here.fileno(), CLONE_NEWNET)
        s.setblocking(False)
        return s

    # ---- rules and counters
    def load(self, script: str) -> str | None:
        """None, or why the kernel refused it."""
        r = _sh("nft", "-f", "-", ns=self.fw, input=script, ok=False)
        return r.stderr if r.returncode else None

    def block(self, *addresses: str):
        for a in addresses:
            _sh("nft", "add", "element", "inet", "fac", "fac_block6" if ":" in a else "fac_block4", f"{{ {a} }}", ns=self.fw)

    def counters(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for x in json.loads(_sh("nft", "-j", "list", "table", "inet", "fac", ns=self.fw).stdout)["nftables"]:
            r = x.get("rule")
            for e in r["expr"] if r else []:
                if "counter" in e:
                    out[r.get("comment", "?")] = out.get(r.get("comment", "?"), 0) + e["counter"]["packets"]
        return {k: v for k, v in out.items() if v}

    # ---- frames
    def frame(self, p: Pkt, token: int, flags: int | None = None, echo_reply: bool = False) -> bytes:
        s, d = ip_address(p.src), ip_address(p.dst)
        body = MAGIC + struct.pack("!I", token)
        proto = PROTO[p.proto] if s.version == 4 or p.proto != "icmp" else 58
        if p.proto == "tcp":
            flags = flags if flags is not None else 0x02 if p.opens and not p.known else 0x10
            l4 = struct.pack("!HHIIBBHHH", p.sport, p.dport, 1000 + (0 if flags & 2 else 13), 0 if flags == 2 else 1001, 0x50, flags, 64000, 0, 0) + body
        elif p.proto == "udp":
            l4 = struct.pack("!HHHH", p.sport, p.dport, 8 + len(body), 0) + body
        else:
            kind = (0 if echo_reply else 8) if s.version == 4 else (129 if echo_reply else 128)
            l4 = struct.pack("!BBHHH", kind, 0, 0, p.sport, 1) + body
        pseudo = b"" if p.proto == "icmp" and s.version == 4 else s.packed + d.packed + struct.pack("!HH" if s.version == 4 else "!II", *((proto, len(l4)) if s.version == 4 else (len(l4), proto)))
        at = {"tcp": 16, "udp": 6, "icmp": 2}[p.proto]
        l4 = l4[:at] + struct.pack("!H", _sum(pseudo + l4) or (0xFFFF if p.proto == "udp" else 0)) + l4[at + 2:]
        if s.version == 4:
            h = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(l4), token & 0xFFFF, 0, 64, proto, 0) + s.packed + d.packed
            h = h[:10] + struct.pack("!H", _sum(h)) + h[12:]
        else:
            h = struct.pack("!IHBB", 6 << 28, len(l4), proto, 64) + s.packed + d.packed
        here, there = self.mac[p.in_if]
        return here + there + struct.pack("!H", 0x0800 if s.version == 4 else 0x86DD) + h + l4

    def _read(self, data: bytes, dev: str, seen: dict[int, Seen]):
        at = data.find(MAGIC)
        if at < 0:
            return
        token = struct.unpack("!I", data[at + 8:at + 12])[0]
        if token not in seen:
            return
        v4 = data[12:14] == b"\x08\x00"
        ip = data[14:]
        proto, l4 = (ip[9], ip[(ip[0] & 15) * 4:]) if v4 else (ip[6], ip[40:])
        src, dst = (ip[12:16], ip[16:20]) if v4 else (ip[8:24], ip[24:40])
        if proto in (1, 58):
            kind = l4[0]
            if kind in (3, 1) and at > 14 + (20 if v4 else 40) + 8 + 8:
                seen[token].refused = True
                return
            if kind in (0, 129) and not self.replying:
                seen[token].answered = True
                return
            sport, dport = struct.unpack("!H", l4[4:6])[0], 0
        else:
            sport, dport = struct.unpack("!HH", l4[:4])
        seen[token].out.append((dev, str(ip_address(src)), str(ip_address(dst)), sport, dport))

    replying = False

    def send(self, frames: list[tuple[str, int, bytes]], wait: float = 0.25) -> dict[int, Seen]:
        """Put the frames on their cables one after the other, then listen until it is quiet."""
        while select.select([self.sock], [], [], 0)[0]:
            self.sock.recv(65535)
        seen = {t: Seen() for _, t, _ in frames}

        def drain(limit):
            end = time.monotonic() + limit
            while (left := end - time.monotonic()) > 0 and select.select([self.sock], [], [], left)[0]:
                data, addr = self.sock.recvfrom(65535)
                if addr[2] != socket.PACKET_OUTGOING:
                    self._read(data, addr[0], seen)
        for dev, _, data in frames:
            self.sock.sendto(data, (dev, 0))
        drain(0.005)
        # softirq work is done when the last frame, a harmless one to ourselves, has come back
        drain(wait if any(not s.out and not s.refused and not s.answered for s in seen.values()) else 0.01)
        return seen

    def number(self) -> tuple[int, int]:
        """A token, and a source port that was not used lately."""
        self.serial += 1
        return self.serial, 1024 + self.serial % 60000
