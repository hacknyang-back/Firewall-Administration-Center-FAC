"""Unit 12: a VPN connection and what it does not decide. Remote PC (fac-road) -> WireGuard -> firewall -> LAN, in the Practice Lab.
No key is stored: the lines that show keys are left out."""
import re
import subprocess
import time

from evidence import ENV, example, private

SHOW = "interface|listening|endpoint|allowed ips|handshake|transfer"
LAN = "192.168.10.10"
PASS = lambda ok: "pass" if ok else "blocked"


def tunnel(e, *policies, connect=True, enabled=True):
    """FAC's own exercise: server on the firewall, one peer, a zone for the VPN; then these policies."""
    e.world.apply()
    r = e.world.post("/api/vpn/lab/road/setup")
    cfg = e.world.get("/api/config")
    for i, (service, action) in enumerate(policies):
        cfg["policies"].insert(i, {"id": 5 + i, "name": f"vpn-{service.lower()}", "src_zone": r["zone"], "dst_zone": "LAN", "service": [service], "action": action})
    for p in cfg["wireguard"]["peers"]:
        p["enabled"] = enabled
    e.world.post("/api/config", cfg, "put")
    a = e.world.post("/api/apply", {"target": "lab", "confirm_timeout": 0, "message": "academy"})
    assert a["ok"], a
    if connect:
        c = e.world.post("/api/vpn/lab/road/connect")
        assert c["ok"], c
        e.data["wireguard"] = c.get("mode")
        time.sleep(1)
    return r["address"].split("/")[0]


def ssh(e, **kw):
    """is there an answer from port 22 of the office server"""
    return e.run(f"nc -v -z -w 2 {LAN} 22", at="road", **kw).rc == 0


@example("12-01", env="lab", kind="fail", handshake=True, inside="blocked")
def connected_not_allowed(e):
    """The tunnel stands, no policy allows anything."""
    tunnel(e)
    inside = ssh(e)
    out = e.run("wg show wg0", keep=SHOW).out
    e.run("nft list table inet fac", keep="fac:sys:fwd-default")
    e.fact(handshake="latest handshake" in out, inside=PASS(inside))
    e.world.post("/api/vpn/lab/road/disconnect")


@example("12-02", env="lab", handshake=True, ssh="pass", web="blocked", counted=True)
def connected_and_allowed(e):
    """The same tunnel and one policy for SSH: SSH answers, the web port does not."""
    tunnel(e, ("SSH", "accept"))
    s = ssh(e)
    out = e.run("wg show wg0", keep=SHOW).out
    w = e.run(f"nc -v -z -w 2 {LAN} 80", at="road").rc == 0
    r = e.run("nft list table inet fac", keep="fac:pol:5").out
    e.fact(handshake="latest handshake" in out, ssh=PASS(s), web=PASS(w), counted=bool(re.search(r"packets [1-9]", r)))
    e.world.post("/api/vpn/lab/road/disconnect")


@example("12-03", env="lab", outside_udp=True, outside_reads_inside=False, inside_plain=True)
def two_packets(e):
    """The same traffic on the Internet side and after decryption."""
    addr = tunnel(e, ("SSH", "accept"))
    ssh(e, hide=True)
    cmds = ["tcpdump -n -t -c 4 -i ens33 'udp port 51820'", "tcpdump -n -t -c 3 -i wg0 'tcp port 22'"]
    ps = [subprocess.Popen(["ip", "netns", "exec", e.world.name("fw"), "sh", "-c", c.replace("-n -t", "-n -t --immediate-mode")], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV) for c in cmds]
    time.sleep(1.5)
    ssh(e)
    outs = []
    for c, p in zip(cmds, ps):
        try:
            out = p.communicate(timeout=8)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
        outs.append(re.sub(r", options \[.*?\]", "", private(out)).strip())
        e.steps.append({"at": "fw", "cmd": c, "out": outs[-1], "rc": 0, "cut": True})
    e.fact(outside_udp="UDP" in outs[0] and ".51820" in outs[0], outside_reads_inside=LAN in outs[0], inside_plain=f"{addr}." in outs[1] and f"{LAN}.22" in outs[1])
    e.world.post("/api/vpn/lab/road/disconnect")


@example("12-04", env="lab", kind="answer", office="wgroad", internet="eth0")
def split_tunnel(e):
    """Which traffic goes into the tunnel is a matter of the routes on the PC."""
    tunnel(e, ("SSH", "accept"))
    e.run("ip route", at="road")
    dev = lambda ip: re.search(r"dev (\S+)", e.run(f"ip route get {ip}", at="road").out).group(1)
    e.fact(office=dev(LAN), internet=dev("203.0.113.60"))
    e.world.post("/api/vpn/lab/road/disconnect")


@example("12-05", env="lab", kind="fail", own="pass", other="blocked", policy_saw_it=False)
def allowed_ips(e):
    """The policy allows ping from the whole VPN zone. WireGuard itself drops a sender address that is not in AllowedIPs."""
    addr = tunnel(e, ("PING", "accept"))
    e.run(f"ping -c 1 -W 1 {LAN}", at="road", hide=True)
    e.run("wg show wg0", keep="allowed ips")
    count = lambda: int(re.search(r"packets (\d+)", e.run("nft list table inet fac", keep="fac:pol:5", hide=True).out).group(1))
    own = e.run(f"ping -c 1 -W 1 -I {addr} {LAN}", at="road", keep="from|transmitted").rc == 0
    e.setup("ip addr add 10.99.0.77/32 dev wgroad", at="road", fold=False)
    n = count()
    other = e.run(f"ping -c 1 -W 1 -I 10.99.0.77 {LAN}", at="road", keep="from|transmitted").rc == 0
    e.fact(own=PASS(own), other=PASS(other), policy_saw_it=count() != n)
    e.world.post("/api/vpn/lab/road/disconnect")


@example("12-06", env="lab", kind="fail", handshake=False, inside="blocked")
def unknown_key(e):
    """The administrator switched this peer off. The server does not answer at all."""
    tunnel(e, ("SSH", "accept"), enabled=False)
    inside = ssh(e)
    out = e.run("wg show wgroad", at="road", keep=SHOW).out
    e.run("wg show wg0", keep=SHOW)
    e.fact(handshake="latest handshake" in out, inside=PASS(inside))
    e.world.post("/api/vpn/lab/road/disconnect")
