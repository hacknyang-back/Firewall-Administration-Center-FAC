"""Unit 18: a change with a way back. FAC's own confirm window in the Practice Lab; and what "atomic" means, with nft alone."""
import json
import time

from evidence import example

PASS = lambda ok: "pass" if ok else "blocked"
BLOCK = {"id": 5, "name": "wrong-change", "src_zone": "LAN", "dst_zone": "WAN", "src": ["any"], "dst": ["any"], "service": ["any"], "action": "drop"}


def send(e, seconds, change=lambda c: c["policies"].insert(0, dict(BLOCK))):
    """put a change into the practice configuration and apply it with a confirm window"""
    cfg = json.loads(json.dumps(e.world.start))
    change(cfg)
    e.world.post("/api/config", cfg, "put")
    return e.world.api.post("/api/apply", json={"target": "lab", "confirm_timeout": seconds, "message": "academy"}).json()


def rule(e, **kw):
    return "fac:pol:5" in e.run("nft list chain inet fac forward", keep="fac:pol:", **kw).out


@example("18-01", env="lab", kind="fail", before="pass", during="blocked", after="pass", state="rolled_back", rule_left=False)
def nobody_confirms(e):
    e.world.apply()
    b = e.tcp("203.0.113.60", 80)
    assert send(e, 8)["ok"]
    d = e.tcp("203.0.113.60", 80)
    rule(e)
    end = time.time() + 25
    while time.time() < end and e.world.get("/api/apply/status").get("pending"):
        time.sleep(0.5)
    a = e.tcp("203.0.113.60", 80)
    left = rule(e)
    last = e.world.get("/api/apply/status").get("last_event") or {}
    e.data["event"] = {k: last.get(k) for k in ("type", "reason", "ok")}
    e.fact(before=PASS(b), during=PASS(d), after=PASS(a), state=last.get("type"), rule_left=left)


@example("18-02", env="lab", confirmed=True, second_apply="refused", stays=True)
def confirmed(e):
    """A good change is confirmed. While it waits, another one is refused."""
    e.world.apply()

    def allow_ssh(c):
        c["policies"].insert(0, {**BLOCK, "name": "ssh-out", "service": ["SSH"], "action": "accept"})
    assert send(e, 30, allow_ssh)["ok"]
    other = send(e, 30)
    e.data["second"] = {k: other.get(k) for k in ("ok", "error", "detail")}
    e.run("nc -v -z -w 2 203.0.113.50 22", at="pc")
    r = e.world.post("/api/confirm")
    e.fact(confirmed=bool(r["ok"]), second_apply="refused" if not other.get("ok") else "taken", stays=rule(e))


@example("18-03", env="lab", kind="fail", confirm="refused", noticed=True)
def changed_from_outside(e):
    """Before the confirmation somebody else changes FAC's rules by hand. FAC compares with the kernel and does not confirm."""
    e.world.apply()
    assert send(e, 30, lambda c: c["policies"].insert(0, {**BLOCK, "name": "ssh-out", "service": ["SSH"], "action": "accept"}))["ok"]
    e.setup("nft insert rule inet fac forward tcp dport 23 counter accept", fold=False)
    r = e.world.post("/api/confirm")
    e.data["answer"] = {k: r.get(k) for k in ("ok", "error")}
    e.run("nft list chain inet fac forward", keep="dport 23|fac:pol:5")
    e.world.post("/api/rollback")
    e.run("nft list chain inet fac forward", keep="dport 23|fac:pol:")
    e.fact(confirm="refused" if not r["ok"] else "taken", noticed="outside FAC" in (r.get("error") or ""))


FILE = """printf '%s\\n' 'add table inet t' 'add chain inet t c { type filter hook forward priority 0; policy drop; }' 'add rule inet t c ct state established accept' 'add rule inet t c tcp dport 80 acept' > change.nft"""


@example("18-04", env="box", tables_left=0, refused=True)
def atomic(e):
    """The last line has a typing error. nft loads all lines of a file or none."""
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="ev-")
    e.run(FILE, cwd=d)
    r = e.run("nft -f change.nft", cwd=d)
    out = e.run("nft list ruleset").out
    e.fact(refused=r.rc != 0, tables_left=out.count("table "))
    shutil.rmtree(d)


@example("18-05", env="box", kind="fail", half_done=True, web_rule=False)
def line_by_line(e):
    """The same lines typed one after the other: the first three are in force when the fourth fails."""
    e.setup("nft add table inet t", "nft 'add chain inet t c { type filter hook forward priority 0; policy drop; }'", "nft add rule inet t c ct state established accept", fold=False)
    e.run("nft add rule inet t c tcp dport 80 acept")
    out = e.run("nft list ruleset").out
    e.fact(half_done="policy drop" in out, web_rule="dport 80" in out)
