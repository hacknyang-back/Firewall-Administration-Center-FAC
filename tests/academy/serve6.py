"""A small server and a connection that stays open, for the examples of the academy (standard library only).

    python3 serve6.py <name> tcp:80,tcp:22         answers IPv4 and IPv6 with one line of JSON: who asked
    python3 serve6.py echo <port>                  sends back what it gets, keeps the connection
    python3 serve6.py hold <ip> <port> <fifo>      opens one connection; each line in <fifo> is sent, the answer or "timeout" is printed
"""
import json
import socket
import sys
import threading
import time


def listen(port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", port))
    s.listen(64)
    return s


def answer(c, a, name, port):
    with c:
        c.settimeout(1)
        try:
            c.recv(4096)
        except OSError:
            pass
        body = json.dumps({"server": name, "port": port, "seen_src": a[0].removeprefix("::ffff:")}) + "\n"
        c.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())


def serve(name, port):
    s = listen(port)
    while True:
        c, a = s.accept()
        threading.Thread(target=answer, args=(c, a, name, port), daemon=True).start()


def echo(port):
    s = listen(port)

    def one(c):
        while d := c.recv(4096):
            c.sendall(d)
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()


def hold(ip, port, fifo):
    s = socket.create_connection((ip, port), timeout=3)
    print("open", flush=True)
    for line in open(fifo):
        try:
            s.sendall(line.encode())
            print("answer: " + s.recv(4096).decode().strip(), flush=True)
        except OSError as e:
            print(f"no answer: {e}", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "echo":
        echo(int(sys.argv[2]))
    elif sys.argv[1] == "hold":
        hold(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    else:
        for x in sys.argv[2].split(","):
            threading.Thread(target=serve, args=(sys.argv[1], int(x.split(":")[1])), daemon=True).start()
        while True:
            time.sleep(3600)
