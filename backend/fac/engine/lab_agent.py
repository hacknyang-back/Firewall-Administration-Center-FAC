"""Tiny helper executed *inside* lab network namespaces (standard library only).

    python3 lab_agent.py serve <name> tcp:80,tcp:443,udp:53[,dns:53]
    python3 lab_agent.py probe tcp|udp <ip> <port> [timeout]
    python3 lab_agent.py http <ip> <port> <host> <path> [user-agent] [timeout]
    python3 lab_agent.py dns <server> <name> [timeout]
    python3 lab_agent.py tls <ip> <port> <sni> [timeout]
    python3 lab_agent.py bulk <ip> <port> <seconds>        # download throughput test

``serve`` answers every TCP connection / UDP datagram with JSON containing the
peer address the server *saw* - which makes NAT visible. TCP ports speak HTTP
when the client sends an HTTP request, otherwise a single JSON line. Port
``dns:53`` is a tiny authoritative DNS server for the lab "Internet" (zone
below); non-DNS datagrams still get the JSON echo.
Each command prints one JSON object.
"""
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time

# Lab "Internet" zone (RFC 2606 reserved .example names; RFC 5737 TEST-NET-3 IPs)
ZONE = {
    "www.example.com": "203.0.113.60",
    "example.com": "203.0.113.60",
    "ads.tracker.example": "203.0.113.61",
    "video.streamcat.example": "203.0.113.62",
    "cdn.streamcat.example": "203.0.113.62",
    "chat.meowtalk.example": "203.0.113.63",
    "files.p2pshare.example": "203.0.113.64",
    "update.catos.example": "203.0.113.65",
    "malware.badcat.example": "203.0.113.66",
    "c2.badcat.example": "203.0.113.66",
}
DEFAULT_A = "203.0.113.50"
HTTP_METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"OPTI", b"PATC")


def _reply_info(name, port, proto, addr):
    return {"server": name, "port": port, "proto": proto, "seen_src": addr[0], "seen_sport": addr[1]}


def _handle_tcp(c, addr, name, port):
    try:
        c.settimeout(0.4)
        try:
            data = c.recv(4096)
        except socket.timeout:
            data = b""
        info = _reply_info(name, port, "tcp", addr)
        if data[:4] in HTTP_METHODS:
            head = data.split(b"\r\n\r\n", 1)[0].decode(errors="replace").split("\r\n")
            method, path = (head[0].split(" ") + ["", ""])[:2]
            hdr = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in head[1:])}
            info.update({"http": True, "method": method, "path": path, "host": hdr.get("host"),
                         "user_agent": hdr.get("user-agent")})
            if path.startswith("/bulk"):
                body = b"x" * (4 * 1024 * 1024)
                c.settimeout(30)        # the 0.4 s above are for reading; sendall() would give up in the middle of a slow (shaped) download
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
                          + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                return
            body = (json.dumps(info) + "\n").encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                      + str(len(body)).encode() + b"\r\nServer: fac-lab\r\nConnection: close\r\n\r\n" + body)
        elif data[:1] == b"\x16":  # TLS ClientHello: no certificate in the lab, just close
            return
        else:
            c.sendall((json.dumps(info) + "\n").encode())
    except OSError:
        pass
    finally:
        c.close()


def _tcp(name, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(128)
    while True:
        c, addr = s.accept()
        threading.Thread(target=_handle_tcp, args=(c, addr, name, port), daemon=True).start()


def parse_qname(data, off=12):
    labels = []
    while True:
        ln = data[off]
        if ln == 0:
            off += 1
            break
        labels.append(data[off + 1:off + 1 + ln].decode(errors="replace"))
        off += 1 + ln
    return ".".join(labels).lower(), off


def dns_answer(data):
    """Build a response for a standard A query (others: empty NOERROR)."""
    tid, flags, qd = struct.unpack(">HHH", data[:6])
    if qd != 1 or flags & 0x8000:
        return None
    qname, off = parse_qname(data)
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    question = data[12:off + 4]
    ip = ZONE.get(qname)
    if ip is None and qname.endswith(".example"):
        rcode, answers = 3, b""  # NXDOMAIN for unknown .example names
    else:
        rcode = 0
        ip = ip or DEFAULT_A
        answers = b""
        if qtype == 1:
            answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    an = 1 if answers else 0
    hdr = struct.pack(">HHHHHH", tid, 0x8180 | rcode, 1, an, 0, 0)
    return hdr + question + answers


def _udp(name, port, dns=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, addr = s.recvfrom(2048)
        resp = None
        if dns and len(data) > 12:
            try:
                resp = dns_answer(data)
            except (IndexError, struct.error):
                resp = None
        if resp is None:
            resp = (json.dumps(_reply_info(name, port, "udp", addr)) + "\n").encode()
        s.sendto(resp, addr)


def serve(name, spec):
    for item in spec.split(","):
        proto, port = item.split(":")
        if proto == "tcp":
            t = threading.Thread(target=_tcp, args=(name, int(port)), daemon=True)
        else:
            t = threading.Thread(target=_udp, args=(name, int(port), proto == "dns"), daemon=True)
        t.start()
    while True:
        time.sleep(3600)


def _out(res, t0):
    res["ms"] = int((time.time() - t0) * 1000)
    print(json.dumps(res))


def probe(proto, host, port, timeout=2.0):
    t0 = time.time()
    res = {"proto": proto, "dst": host, "dport": port, "ok": False, "reply": None, "error": None}
    try:
        if proto == "tcp":
            s = socket.create_connection((host, port), timeout=timeout)
            res["local"] = s.getsockname()
            s.settimeout(timeout)
            data = s.recv(2048)
            s.close()
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            s.sendto(b"fac-probe", (host, port))
            res["local"] = s.getsockname()  # also for an unanswered datagram: its conntrack entry exists
            data, _ = s.recvfrom(2048)
            s.close()
        res["ok"] = True
        try:
            res["reply"] = json.loads(data.decode().strip())
        except ValueError:
            res["reply"] = data.decode(errors="replace")[:200]
    except socket.timeout:
        res["error"] = "timeout (silently dropped?)"
    except ConnectionRefusedError:
        res["error"] = "connection refused (RST / reject or no listener)"
    except OSError as e:
        res["error"] = str(e)
    _out(res, t0)


def http(ip, port, host, path="/", ua="FAC-Lab/1.0", timeout=3.0):
    t0 = time.time()
    res = {"proto": "http", "dst": ip, "dport": port, "host": host, "path": path, "ok": False, "status": None,
           "reply": None, "error": None}
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n"
                  f"Connection: close\r\n\r\n".encode())
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        head, _, body = buf.partition(b"\r\n\r\n")
        line = head.split(b"\r\n", 1)[0].decode(errors="replace")
        res["status"] = int(line.split(" ")[1]) if line.startswith("HTTP/") else None
        res["ok"] = res["status"] == 200
        res["bytes"] = len(body)
        try:
            res["reply"] = json.loads(body.decode().strip())
        except ValueError:
            res["reply"] = None if len(body) > 300 else body.decode(errors="replace")
    except socket.timeout:
        res["error"] = "timeout (silently dropped?)"
    except ConnectionRefusedError:
        res["error"] = "connection refused (RST / reject or no listener)"
    except ConnectionResetError:
        res["error"] = "connection reset (blocked mid-stream, e.g. by IPS)"
    except OSError as e:
        res["error"] = str(e)
    _out(res, t0)


def dns_reply_matches(query, reply):
    """Is this the answer to our question (RFC 5452 section 9.1: same id, same question)?"""
    return (len(reply) >= len(query) and reply[:2] == query[:2] and bool(reply[2] & 0x80) and reply[4:6] == query[4:6]
            and reply[12:len(query)].lower() == query[12:].lower())


def dns(server, name, timeout=2.0):
    t0 = time.time()
    res = {"proto": "dns", "server": server, "name": name, "ok": False, "rcode": None, "answers": [],
           "error": None}
    q = os.urandom(2) + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\x00"
    q += struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((server, 53))  # the kernel drops what does not come from this server
            res["local"] = s.getsockname()
            s.send(q)
            while True:
                s.settimeout(max(0.001, t0 + timeout - time.time()))
                data = s.recv(2048)
                if dns_reply_matches(q, data):
                    break
                if time.time() - t0 >= timeout:
                    raise socket.timeout
        _tid, flags, _qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
        res["rcode"] = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(flags & 0xF, str(flags & 0xF))
        _q, off = parse_qname(data)
        off += 4
        for _ in range(an):
            if data[off] & 0xC0 == 0xC0:
                off += 2
            else:
                _n, off = parse_qname(data, off)
            typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if typ == 1 and rdlen == 4:
                res["answers"].append(socket.inet_ntoa(data[off:off + 4]))
            off += rdlen
        res["ok"] = res["rcode"] == "NOERROR" and bool(res["answers"])
        res["blocked"] = res["rcode"] == "NXDOMAIN" or "0.0.0.0" in res["answers"]
    except socket.timeout:
        res["error"] = "timeout (no DNS answer)"
    except OSError as e:
        res["error"] = str(e)
    _out(res, t0)


def tls(ip, port, sni, timeout=3.0):
    """Send a real TLS ClientHello with SNI (the lab server has no certificate,
    so the handshake is expected to fail *after* the SNI was on the wire)."""
    t0 = time.time()
    res = {"proto": "tls", "dst": ip, "dport": port, "sni": sni, "ok": False, "connected": False, "error": None}
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
        res["connected"] = True
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            s = ctx.wrap_socket(raw, server_hostname=sni)
            s.close()
            res["ok"] = True
        except (ssl.SSLError, OSError) as e:
            res["handshake"] = str(e)[:120]
            res["ok"] = True  # ClientHello delivered; server has no cert by design
    except socket.timeout:
        res["error"] = "timeout (silently dropped?)"
    except ConnectionRefusedError:
        res["error"] = "connection refused"
    except OSError as e:
        res["error"] = str(e)
    _out(res, t0)


def bulk(ip, port, seconds=3.0):
    """Download repeatedly for N seconds; report achieved throughput (QoS tests)."""
    t0 = time.time()
    total = 0
    err = None
    while time.time() - t0 < seconds:
        try:
            s = socket.create_connection((ip, port), timeout=3)
            s.settimeout(3)
            s.sendall(f"GET /bulk HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
            while time.time() - t0 < seconds:
                chunk = s.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
            s.close()
        except OSError as e:
            err = str(e)
            break
    dt = max(time.time() - t0, 0.001)
    _out({"proto": "bulk", "dst": ip, "dport": port, "bytes": total, "seconds": round(dt, 2),
          "mbps": round(total * 8 / dt / 1e6, 2), "ok": total > 0, "error": err}, t0)


if __name__ == "__main__":
    a = sys.argv
    cmd = a[1]
    if cmd == "serve":
        serve(a[2], a[3])
    elif cmd == "probe":
        probe(a[2], a[3], int(a[4]), float(a[5]) if len(a) > 5 else 2.0)
    elif cmd == "http":
        http(a[2], int(a[3]), a[4], a[5] if len(a) > 5 else "/", a[6] if len(a) > 6 else "FAC-Lab/1.0",
             float(a[7]) if len(a) > 7 else 3.0)
    elif cmd == "dns":
        dns(a[2], a[3], float(a[4]) if len(a) > 4 else 2.0)
    elif cmd == "tls":
        tls(a[2], int(a[3]), a[4], float(a[5]) if len(a) > 5 else 3.0)
    elif cmd == "bulk":
        bulk(a[2], int(a[3]), float(a[4]) if len(a) > 4 else 3.0)
