"""Unit 10: seen, blocked afterwards, blocked in the path; and a list of bad names that does not know a new one. Real Suricata in the Practice Lab.
The "attack" is one line of text (the name of a tool in a web request) that a rule of FAC looks for."""
import json
import time
from pathlib import Path

from evidence import example

ATTACK = "curl -s -S -m 3 -A sqlmap/1.7 http://203.0.113.1/?id=1"
NORMAL = "curl -s -S -m 3 -A Mozilla/5.0 http://203.0.113.1/"


def ids(active, mode="ids", **more):
    def change(c):
        c["ips"].update(enabled=True, mode=mode, et_open=False, **more)
        c["ips"]["active_response"]["enabled"] = active
    return change


def log(e):
    return Path(e.world.dir) / "suricata" / "lab" / "log"


def alerts(e, sid, seconds=15):
    """wait until the alert is in FAC's list (that is also when active response has decided)"""
    end = time.time() + seconds
    while time.time() < end:
        got = [a for a in e.world.get(f"/api/security/alerts?target=lab&sid={sid}&limit=20")["alerts"]]
        if got:
            return got
        time.sleep(0.5)
    return []


def start(e, change, warm=NORMAL, at="web"):
    e.world.apply(change)
    end = time.time() + 20                      # Suricata reads its rules first; wait until it writes down ordinary traffic
    while time.time() < end:
        e.run(warm, at=at, hide=True)
        time.sleep(1)
        if (log(e) / "eve.json").exists() and '"event_type":"http"' in (log(e) / "eve.json").read_text():
            return
    raise AssertionError("suricata writes nothing")


def eve(e, sid, fields):
    return e.run(f"jq -c 'select(.alert.signature_id == {sid}) | {fields}' eve.json | tail -n 1", cwd=str(log(e)))


FIELDS = "{src_ip, dest_ip, sid: .alert.signature_id, severity: .alert.severity, action: .alert.action, signature: .alert.signature}"


@example("10-01", env="lab", attack="pass", alert=True, action="allowed", again="pass")
def detect_only(e):
    """IDS without a response: the request gets its answer, and an alert is written."""
    start(e, ids(False))
    a = e.run(ATTACK, at="web")
    got = alerts(e, 9000001)
    line = eve(e, 9000001, FIELDS).out
    e.fact(attack="pass" if a.rc == 0 else "blocked", alert=bool(got), action=json.loads(line)["action"])
    e.fact(again="pass" if e.run(ATTACK, at="web").rc == 0 else "blocked")


@example("10-02", env="lab", kind="fail", first="pass", then="blocked", listed=True, office="pass")
def active_response(e):
    """Active response: the first request passes, then its sender is on the block list."""
    start(e, ids(True))
    first = e.run(ATTACK, at="web")
    end = time.time() + 15
    while time.time() < end and not e.world.get("/api/security/blocks?target=lab")["active"]:
        alerts(e, 9000001, 1)                   # reading the alerts makes FAC look at the log now
        time.sleep(0.5)
    then = e.run(NORMAL, at="web")
    listed = e.run("nft list set inet fac fac_block4", keep="elements|expires").out
    office = e.run("curl -s -S -m 3 http://172.16.10.10:8080/", at="pc")
    e.fact(first="pass" if first.rc == 0 else "blocked", then="pass" if then.rc == 0 else "blocked", listed="203.0.113.50" in listed, office="pass" if office.rc == 0 else "blocked")
    e.world.api.delete("/api/security/blocks/203.0.113.50?target=lab")


@example("10-03", env="lab", kind="answer", names_only="pass", alert=True, action="allowed")
def false_positive(e):
    """The rule looks for a text. A harmless request with the same text gives the same alert."""
    start(e, ids(False))
    n = len(alerts(e, 9000001, 1))
    r = e.run("curl -s -S -m 3 -A 'report-reader sqlmap/1.7 summary' http://203.0.113.1/", at="web")
    end = time.time() + 15
    while time.time() < end and len(got := alerts(e, 9000001, 1)) <= n:
        time.sleep(0.5)
    line = eve(e, 9000001, "{sid: .alert.signature_id, action: .alert.action, user_agent: .http.http_user_agent}").out
    e.fact(names_only="pass" if r.rc == 0 else "blocked", alert=len(got) > n and "report-reader" in line, action=json.loads(line)["action"])


@example("10-04", env="lab", kind="answer", known="NXDOMAIN", unknown="NOERROR")
def list_knows_only_what_is_on_it(e):
    """DNS filter with the malware list: the listed name gets no address. A name that nobody has reported yet does."""
    def change(c):
        c["dns_filter"].update(enabled=True, categories=["malware"], upstream=["203.0.113.50"])
    e.world.apply(change)
    time.sleep(1)
    a = e.run("dig +time=2 +tries=1 malware.badcat.example @192.168.10.1", at="pc", keep="status:|IN\t+A\t")
    b = e.run("dig +time=2 +tries=1 www.example.com @192.168.10.1", at="pc", keep="status:|IN\t+A\t")
    import re
    st = lambda r: re.search(r"status: (\w+)", r.out).group(1)
    e.fact(known=st(a), unknown=st(b))


@example("10-05", env="lab", kind="fail", alert=True, cut=True, others="pass")
def c2_cut(e):
    """An office PC says the name of a known command server in its TLS hello. FAC cuts this PC from that server; others are not touched."""
    start(e, ids(True), warm="curl -s -m 3 http://203.0.113.50/", at="pc")
    e.run("echo | timeout 3 openssl s_client -connect 203.0.113.66:443 -servername malware.badcat.example", at="pc", keep="CONNECTED|errno|error|no peer")
    got = alerts(e, 9000011)
    time.sleep(1)
    line = eve(e, 9000011, "{src_ip, dest_ip, sid: .alert.signature_id, sni: .tls.sni, action: .alert.action}").out
    b = e.world.get("/api/security/blocks?target=lab")
    sets = e.run("nft list set inet fac fac_cut4", keep="elements|expires").out
    e.fact(alert=bool(got) and "badcat" in line, cut="203.0.113.66" in sets, others="pass" if e.run("curl -s -S -m 3 http://203.0.113.50/", at="pc").rc == 0 else "blocked")
    e.data["blocks"] = [{k: x.get(k) for k in ("ip", "client", "set", "reason", "sid")} for x in b["active"]]
    for x in b["active"]:
        e.world.api.delete(f"/api/security/blocks/{x['ip']}?target=lab" + (f"&client={x['client']}" if x.get("client") else ""))


@example("10-06", env="lab", kind="fail", first="blocked", server_saw=False, normal="pass", action="blocked", queue=True)
def inline(e):
    """Inline IPS: the packet waits in a queue until Suricata has decided. The very first request does not arrive."""
    assert e.world.get("/api/security/capability?refresh=true")["nfqueue"]["available"], "no NFQUEUE on this kernel"
    start(e, ids(False, mode="ips", drop_sids=[9000001], inline_scope="all"))
    first = e.run(ATTACK, at="web")
    end = time.time() + 15
    find = f"jq -c 'select(.event_type == \"alert\" and .alert.signature_id == 9000001 and .alert.action == \"blocked\") | {FIELDS}' eve.json | tail -n 1"
    while time.time() < end and "blocked" not in e.run(find, cwd=str(log(e)), hide=True).out:
        time.sleep(0.5)
    line = e.run(find, cwd=str(log(e))).out
    normal = e.run(NORMAL, at="web")
    e.fact(first="pass" if first.rc == 0 else "blocked", server_saw="fac-dmz" in first.out, action=json.loads(line)["action"] if line.strip() else None, normal="pass" if normal.rc == 0 else "blocked")
    e.fact(queue="queue" in e.run("nft list table inet fac", keep="queue").out)
