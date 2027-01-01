"""Start FAC and a separate terminal lesson, with a private /run, PID, user and network namespace.

    .venv/bin/python scripts/classroom.py

The only host network socket is bound to loopback before unshare. The browser can read the lesson
and log in, but cannot send terminal commands. Exiting PID 1 removes all lesson processes.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve()
DATA = Path("/run/class")
DEST = {"wan": "203.0.113.50", "dmz": "172.16.10.10", "fw": "203.0.113.1", "lan": "192.168.10.10"}
HELP = """probe lan wan 9000 | probe wan fw 80 | probe lan dmz 8080 | probe lan wan 80
open · again · close     HTTP/1.1 LAN → WAN :9000
off · on                 stop/start :9000
bad-route · route        LAN PC only
edit · save (or draft) · check · apply · confirm · cancel · interrupt
block · reset            block new :9000 / restore classroom baseline
shell · exit             private Lab CLI / leave lesson"""


def outer():
    if os.geteuid() == 0:
        sys.exit("Run as an ordinary user without sudo.")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    fd = listener.fileno()
    # No inherited credentials, production paths, proxies, startup hooks or service settings.
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": str(DATA),
           "PYTHONDONTWRITEBYTECODE": "1", "TERM": os.environ.get("TERM", "dumb")}
    return subprocess.call(["unshare", "-Urnmpf", "--kill-child", "--mount-proc", sys.executable,
                            str(HERE), "inside", str(fd)], env=env, pass_fds=[fd], cwd=ROOT)


def checked(*args):
    subprocess.run(args, check=True, timeout=8)


def spawn(at, *args):
    return subprocess.Popen(["ip", "netns", "exec", "fac-" + at, sys.executable,
                             str(HERE.with_name("class_http.py")), *args],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True)


def stop(p):
    if p:
        if p.poll() is None:
            p.kill()
        p.wait()
        p.stdout.close()
        p.stdin.close()


def baseline(block=False):
    from fac.defaults import default_config
    from fac.models import Policy, ServiceObject
    cfg = default_config()
    cfg.services.append(ServiceObject(name="ClassWeb", ports=["9000"]))
    rule = Policy(id=5, name="ClassWeb", src_zone="LAN", dst_zone="WAN", service=["ClassWeb"])
    cfg.policies.insert(0, rule)
    if block:
        cfg.policies.insert(0, rule.model_copy(update=dict(id=4, name="stop-new", action="drop")))
    return cfg


class Room:
    def __init__(self, app, listener):
        self.state, self.listener = app.state, listener
        self.am, self.store = app.state.am, app.state.store
        self.session = secrets.token_hex(6)
        self.held = self.last_open = self.web = self.checked = None
        self.records = []
        self.previous = self.edit = self.signature = None

    def config(self):
        with self.am.lock:
            p = self.am.pending
            return FacConfig.model_validate(p.config) if p else self.store.running("lab")

    def kernel(self):
        text = self.read("fw", "nft", "-s", "list", "table", "inet", "fac")
        if text != self.signature:
            live.forget()
            self.signature = text
        return hashlib.sha256(text.encode()).hexdigest()[:16] if text else None

    def snapshot(self):
        with self.am.lock:
            cfg, draft = self.config(), self.store.candidate()
            base = self.store.running("lab")
            p = self.am.pending
            pending = p.id if p else None
            event = self.am.last_event
            edit = self.edit
            kernel = self.kernel()
            compare = self.am.live("lab")["state"]
            records = self.records
        diff = lesson.changes(base, draft)
        return dict(active=True, session=self.session, at=time.time(), policy=lesson.version(cfg),
                    confirmed=lesson.version(base), draft=lesson.version(draft), validated=self.checked,
                    pending=pending, event=event, live=compare, kernel=kernel, editing=lesson.version(edit),
                    changes=diff, unsaved=lesson.changes(draft, edit) if edit else [], previous=self.previous, overlaps=lesson.overlaps(draft),
                    rules=[r.model_dump() for r in draft.policies], services=[r.model_dump() for r in draft.services], records=records,
                    route=self.read("lan", "ip", "route", "get", DEST["wan"]),
                    listener=self.read("wan", "ss", "-Hln", "sport", "=", ":9000"))

    @staticmethod
    def read(at, *cmd):
        r = runner.run(list(cmd), ns="fac-" + at, record=False, timeout=3)
        return r.stdout.strip() if r.ok else None

    def send(self, src, dst, port, mode="new"):
        if src not in ("lan", "wan", "dmz") or dst not in DEST or port not in ("80", "9000", "8080", "22") or src == dst:
            raise ValueError("probe <lan|wan|dmz> <wan|dmz|lan|fw> <80|9000|8080|22>")
        if mode == "again" and not self.held:
            raise ValueError("open first")
        if mode == "open" and self.held:
            raise ValueError("close first")
        key = secrets.token_hex(8)
        cfg = self.config()
        source, dest = DEST[src], DEST[dst]
        iface = lab.HOSTS["fac-" + src]["fw_if"]
        at = time.time()
        route = self.read(src, "ip", "route", "get", dest)
        signature = self.kernel()
        match = self.am.live("lab")["state"]
        before = system.get_counters(lab.FW)
        child = self.held if mode == "again" else spawn(src, dest, port)
        try:
            child.stdin.write(key + "\n")
            child.stdin.flush()
            if not select.select([child.stdout], [], [], 6)[0]:
                raise TimeoutError("client did not finish")
            result = json.loads(child.stdout.readline())
            if mode == "open" and result.get("status") == 200:
                self.held = child
        except Exception:
            self.held = None if child == self.held else self.held
            raise
        finally:
            if child != self.held:
                stop(child)
        after = system.get_counters(lab.FW)
        sport = result["sport"]
        raw = self.read("fw", "conntrack", "-L", "-p", "tcp", "--orig-src", source,
                        "--orig-dst", dest, "--sport", str(sport), "--dport", port)
        sessions = system.parse_conntrack(raw) if raw else []
        sim = self.state.predict(SimReq(src=source, dst=dest, sport=sport, dport=int(port),
                                        in_if=iface, target="lab"), cfg)
        # A single receipt for the dedicated service. Never collect HTTP bodies or shell input.
        receipt = DATA / "receipt"
        peer = json.loads(receipt.read_text()) if receipt.exists() else {}
        stable = (signature is not None and signature == self.kernel()
                  and lesson.version(cfg) == lesson.version(self.config()) and before["loaded"] and after["loaded"])
        hits = {k: v["packets"] - before["counters"].get(k, {}).get("packets", 0)
                for k, v in after["counters"].items() if v["packets"] != before["counters"].get(k, {}).get("packets", 0)}
        if any(n < 0 for n in hits.values()):
            stable = False
        reply = result.get("reply") or {}
        verified = result.get("status") == 200 and (reply.get("id") == key or reply.get("path") == "/" + key)
        rec = dict(id=key, start=at, end=time.time(), policy=lesson.version(cfg), src=src, dst=dst, port=port,
                   kernel=signature, live=match, mode=mode, opened=self.last_open if mode == "again" else None,
                   sim=sim, stable=stable, hits=hits if stable else None, route=route,
                   ct=sessions, ct_read=raw is not None, receipt=peer if peer.get("id") == key else None,
                   result=result, verified=verified)
        if mode == "open" and self.held:
            self.last_open = key
        self.records = [rec, *self.records[:5]]
        print(key, mode, source, sport, "→", dest, port, result.get("error") or result.get("status"),
              "verified", verified, "Δ", rec["hits"], flush=True)

    def command(self, cmd):
        if cmd == "shell":
            print("Private Lab shell. Type exit to return.", flush=True)
            subprocess.run(["bash", "--noprofile", "--norc"], env={**os.environ, "HISTFILE": "/dev/null", "PS1": "private Lab $ "})
        elif cmd.startswith("probe "):
            parts = cmd.split()
            if len(parts) != 4:
                raise ValueError("probe lan wan 9000")
            self.send(*parts[1:])
        elif cmd in ("open", "again"):
            self.send("lan", "wan", "9000", cmd)
        elif cmd == "close":
            stop(self.held)
            self.held = self.last_open = None
        elif cmd == "off":
            stop(self.web)
            self.web = None
        elif cmd == "on":
            if not self.web or self.web.poll() is not None:
                self.web = spawn("wan", "serve")
                for _ in range(40):
                    if self.read("wan", "ss", "-Hlnt", "sport", "=", ":9000"):
                        return
                    time.sleep(.05)
                raise RuntimeError("class server unavailable")
        elif cmd in ("route", "bad-route"):
            gateway = "192.168.10.254" if cmd == "bad-route" else "192.168.10.1"
            checked("ip", "netns", "exec", "fac-lan", "ip", "route", "replace", "default", "via", gateway)
        elif cmd in ("edit", "save", "draft", "block", "reset", "check", "apply", "cancel", "confirm", "interrupt"):
            self.policy(cmd)
        else:
            print(HELP)

    def policy(self, cmd):
        def require(result):
            if not result.get("ok"):
                raise RuntimeError(result.get("error") or result.get("errors") or "operation failed")

        with self.am.lock:
            p = self.am.pending
            if cmd in ("cancel", "confirm", "interrupt"):
                if not p or p.target != "lab":
                    raise ValueError("no pending Lab apply")
                if cmd == "interrupt":
                    self.command("close")
                    self.command("off")
                    self.listener.set_inheritable(True)
                    os.execv(sys.executable, [sys.executable, str(HERE), "resume", str(self.listener.fileno())])
                require((self.am.confirm if cmd == "confirm" else self.am.rollback)(apply_id=p.id))
                return
            if p:
                raise ValueError("confirm or cancel the pending change first")
            if cmd == "reset":
                for action in ("close", "route", "on"):
                    self.command(action)
            if cmd == "edit":
                self.edit = baseline(True)
                return
            if cmd == "save":
                if not self.edit:
                    raise ValueError("edit first")
                self.store.save_candidate(self.edit)
                self.edit = self.checked = None
                return
            if cmd in ("draft", "block", "reset"):
                self.edit = None
                self.store.save_candidate(baseline(cmd != "reset"))
                self.checked = None
                if cmd == "draft":
                    return
            cfg = self.store.candidate()
            if cmd == "check":
                require(self.am.validate(cfg, target="lab"))
                self.checked = lesson.version(cfg)
                return
            old = self.store.running("lab")
            require(self.am.apply(target="lab", confirm_timeout=20 if cmd == "apply" else 0, message="classroom"))
            self.checked = lesson.version(cfg)
            self.previous = dict(before=lesson.version(old), after=self.checked, diff=lesson.changes(old, cfg))
            if cmd == "reset":
                self.records = []


def inside(listener, resume):
    if os.getpid() != 1 or Path("/proc/self/uid_map").read_text().split()[::2] != ["0", "1"]:
        sys.exit("private namespace required")
    if not resume:
        checked("mount", "-t", "tmpfs", "tmpfs", "/run")
        DATA.mkdir(mode=0o700)
        checked("ip", "link", "set", "lo", "up")
    os.environ["FAC_DATA_DIR"] = str(DATA)
    app = create_app(DATA)
    room = app.state.classroom = Room(app, listener)
    if not resume:
        if not lab.create(DATA)["ok"]:
            sys.exit("Cannot create a private Lab")
        room.command("reset")
    else:
        room.command("on")

    @app.middleware("http")
    async def observer(request, call_next):
        if request.method not in ("GET", "HEAD") and request.url.path not in ("/api/login", "/api/logout", "/api/simulate"):
            return JSONResponse({"detail": "Classroom observer. Use the private terminal."}, status_code=403)
        return await call_next(request)

    server = uvicorn.Server(uvicorn.Config(app, log_level="error", proxy_headers=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(.05)
    if not server.started:
        sys.exit("FAC did not start")
    print(f"http://127.0.0.1:{listener.getsockname()[1]}/#/academy/lab", flush=True)
    print("admin", (DATA / "initial-admin-password").read_text().strip(), flush=True)
    print(HELP)
    while thread.is_alive():
        try:
            cmd = input("classroom> ").strip()
            if cmd == "exit":
                return
            room.command(cmd)
        except (EOFError, KeyboardInterrupt):
            return
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as e:
            print("Stopped:", e)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit(outer())
    sys.path.insert(0, str(ROOT / "backend"))
    import uvicorn
    from fastapi.responses import JSONResponse
    from fac.app import create_app, SimReq
    from fac.engine import lab, lesson, live, runner, system
    from fac.models import FacConfig
    inside(socket.socket(fileno=int(sys.argv[2])), sys.argv[1] == "resume")
