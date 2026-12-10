#!/usr/bin/env python3
"""Run FAC with a real Practice Lab without sudo, for AI Agent Boarding checks.

    .venv/bin/python tests/agent/rootless_lab.py <data-dir> [port]      # then http://127.0.0.1:<port>

FAC runs as root of an unprivileged *user + network + mount namespace* (the kernel feature bubblewrap
uses): it has its own nftables, namespaces and Suricata, and cannot reach the host firewall at all.
That network has no uplink. Two relays over unix sockets connect it: the browser port into FAC, and an
HTTPS CONNECT proxy that only reaches the provider hosts below (every host is logged to egress.log).

Differences from the installed service: root is mapped to the calling user, so dropping to
FAC_AGENT_USER cannot be exercised here (tests/backend/test_agent.py covers that logic).
"""
import os
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = ("anthropic.com", "claude.ai", "claude.com", "openai.com", "chatgpt.com")


def pump(a, b):
    try:
        while d := a.recv(65536):
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def join(a, b):
    threading.Thread(target=pump, args=(a, b), daemon=True).start()
    pump(b, a)
    a.close()
    b.close()


def serve(listener, handler):
    def loop():
        while True:
            c, _ = listener.accept()
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def unix_listener(path):
    Path(path).unlink(missing_ok=True)
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(path))
    os.chmod(path, 0o600)
    s.listen(64)
    return s


def to_unix(path):
    def h(c):
        u = socket.socket(socket.AF_UNIX)
        try:
            u.connect(str(path))
        except OSError:
            return c.close()
        join(c, u)
    return h


def outer(data: Path, port: int):
    data.mkdir(parents=True, exist_ok=True)

    def proxy(c):
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 8192:
            d = c.recv(4096)
            if not d:
                return c.close()
            head += d
        method, dst, *_ = head.split(b"\r\n")[0].decode("latin1").split(" ")
        host, _, p = dst.rpartition(":")
        ok = method == "CONNECT" and p == "443" and any(host == a or host.endswith("." + a) for a in ALLOWED) \
            and not (data / "offline").exists()  # touch this file to cut the provider off during a session
        with open(data / "egress.log", "a") as f:
            f.write(f"{'allow' if ok else 'deny'} {dst}\n")
        try:
            if not ok:
                raise OSError
            u = socket.create_connection((host, 443), 15)
            u.settimeout(None)
        except OSError:
            c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return c.close()
        c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        join(c, u)

    serve(unix_listener(data / "proxy.sock"), proxy)
    serve(socket.create_server(("127.0.0.1", port)), to_unix(data / "fac.sock"))
    p = subprocess.Popen(["unshare", "-Urmn", sys.executable, __file__, "--inner", str(data)])
    signal.signal(signal.SIGTERM, lambda *a: p.terminate())
    try:
        return p.wait()
    except KeyboardInterrupt:
        return p.wait()


def inner(data: Path):
    subprocess.run(["mount", "-t", "tmpfs", "none", "/run/netns"], stderr=subprocess.DEVNULL)
    if not os.access("/run/netns", os.W_OK):
        subprocess.run(["mount", "-t", "tmpfs", "none", "/run"], check=True)
        os.mkdir("/run/netns")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    serve(socket.create_server(("127.0.0.1", 3128)), to_unix(data / "proxy.sock"))

    def fac(c):
        try:
            t = socket.create_connection(("127.0.0.1", 8443))
        except OSError:
            return c.close()
        join(c, t)
    serve(unix_listener(data / "fac.sock"), fac)
    home = os.environ["HOME"]
    os.environ.update(HTTPS_PROXY="http://127.0.0.1:3128", FAC_DATA_DIR=str(data / "fac"), FAC_FRONTEND=str(ROOT / "frontend"),
                      FAC_AUTH="on", PYTHONDONTWRITEBYTECODE="1")
    sys.path.insert(0, str(ROOT / "backend"))
    import uvicorn
    from fac.agent import providers, session
    # only uid 0 exists in this namespace; it *is* the calling, unprivileged user outside
    me = providers.AgentUser("rootless", 0, 0, home, False)
    providers.agent_user = session.agent_user = lambda: me
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))  # uvicorn re-raises it after its own shutdown
    try:
        uvicorn.run("fac.app:create_app", factory=True, host="127.0.0.1", port=8443, log_level="warning", timeout_graceful_shutdown=3)
    finally:  # Suricata and the Lab hosts would outlive this namespace
        from fac.engine import lab
        lab.destroy(data / "fac")


if __name__ == "__main__":
    if sys.argv[1] == "--inner":
        inner(Path(sys.argv[2]))
    else:
        sys.exit(outer(Path(sys.argv[1]).resolve(), int(sys.argv[2]) if len(sys.argv) > 2 else 18443))
