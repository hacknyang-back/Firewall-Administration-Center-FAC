"""Unit 04: addresses, routes, neighbours, sockets and the packets of one connection."""
import re
import subprocess
import time

from evidence import ENV, example, private


@example("04-01", kind="answer", local="ens34", server="ens33")
def routes(e):
    e.run("ip -4 -br addr")
    e.run("ip route")
    a = e.run("ip route get 192.168.10.10").out
    b = e.run("ip route get 203.0.113.50").out
    e.fact(local=re.search(r"dev (\S+)", a).group(1), server=re.search(r"dev (\S+)", b).group(1))


@example("04-02", kind="answer", wide="ens33", narrow="ens34", other="ens33")
def longest_prefix(e):
    e.setup("ip route add default via 203.0.113.50", "ip route add 203.0.113.64/26 dev ens34", fold=False)
    e.run("ip route")
    dev = lambda ip: re.search(r"dev (\S+)", e.run(f"ip route get {ip}").out).group(1)
    e.fact(wide=dev("203.0.113.50"), narrow=dev("203.0.113.70"), other=dev("198.51.100.7"))


@example("04-03", kind="fail", gateway="found", nobody="not found", via_gateway=True)
def neighbours(e):
    e.tcp("203.0.113.50", 80, hide=True)
    e.run("ping -c 1 -W 1 192.168.10.77", at="pc", keep="transmitted|Unreachable")
    out = e.run("ip neigh", at="pc", keep=r"^192\.168").out
    e.fact(gateway="found" if re.search(r"192\.168\.10\.1 .*lladdr", out) else "?", nobody="not found" if re.search(r"192\.168\.10\.77 .*(FAILED|INCOMPLETE)", out) else "?",
           via_gateway="203.0.113.50 " not in out)


@example("04-04", flags=["S", "S.", "."], ttl=[64, 63])
def handshake(e):
    """One connection seen on both sides of the firewall."""
    def cap(dev, n):
        cmd = f"tcpdump -n -v -t -c {n} -i {dev} 'tcp port 80'"
        p = subprocess.Popen(["ip", "netns", "exec", e.world.name("fw"), "sh", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV)
        return cmd, p
    caps = [cap("ens34", 3), cap("ens33", 1)]
    time.sleep(1)
    e.tcp("203.0.113.50", 80)
    seen = []
    for cmd, p in caps:
        out = private(p.communicate(timeout=10)[0])
        lines = [re.sub(r"\s+", " ", x).strip() for x in re.split(r"\n(?=IP )", out) if x.startswith("IP ")]
        lines = [re.sub(r"tos 0x0, |id \d+, |offset 0, |, cksum \S+ \(.*?\)|, options \[.*?\]|, length \d+(?=\))", "", x) for x in lines]
        seen.append(lines)
        e.steps.append({"at": "fw", "cmd": cmd, "out": "\n".join(lines), "rc": 0, "cut": True})
    e.fact(flags=[re.search(r"Flags \[(.*?)\]", x).group(1) for x in seen[0]], ttl=[int(re.search(r"ttl (\d+)", s[0]).group(1)) for s in seen])


@example("04-05", kind="fail", first="firewall answers", second="server answers")
def ttl(e):
    a = e.run("ping -c 1 -W 1 -t 1 203.0.113.50", at="pc", keep="exceeded|transmitted|from").out
    b = e.run("ping -c 1 -W 1 -t 2 203.0.113.50", at="pc", keep="exceeded|transmitted|from").out
    e.fact(first="firewall answers" if "192.168.10.1" in a and "exceeded" in a else "?", second="server answers" if "64 bytes from 203.0.113.50" in b else "?")


@example("04-06", kind="fail", off="blocked", on="pass")
def forwarding(e):
    e.setup("sysctl -w net.ipv4.ip_forward=0", fold=False)
    off = e.tcp("203.0.113.50", 80)
    e.setup("sysctl -w net.ipv4.ip_forward=1", fold=False)
    e.fact(off="pass" if off else "blocked", on="pass" if e.tcp("203.0.113.50", 80) else "blocked")


@example("04-07", listens=True, established=True)
def sockets(e):
    e.run("ss -tln", at="web")
    import sys
    from pathlib import Path
    ns = lambda at: ["ip", "netns", "exec", e.world.name(at), sys.executable, str(Path(__file__).with_name("serve6.py"))]
    fifo = "/tmp/ev-say"
    subprocess.run(["rm", "-f", fifo]); subprocess.run(["mkfifo", fifo], check=True)
    srv = subprocess.Popen([*ns("web"), "echo", "9000"], env=ENV)
    time.sleep(0.4)
    cli = subprocess.Popen([*ns("pc"), "hold", "203.0.113.50", "9000", fifo], stdout=subprocess.PIPE, text=True, env=ENV)
    try:
        cli.stdout.readline()
        a = e.run("ss -tn", at="pc").out
        e.fact(listens=":80 " in e.steps[0]["out"], established="ESTAB" in a and "203.0.113.50:9000" in a)
    finally:
        for p in (cli, srv):
            p.kill()
            p.wait()
        subprocess.run(["rm", "-f", fifo])
