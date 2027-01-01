"""Private Lab only. An HTTP/1.1 service and a client which never silently reconnects."""
import http.client
import http.server
import json
import re
import socket
import sys
from pathlib import Path

RECEIPT = Path("/run/class/receipt")
HOST = "203.0.113.50"


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if not re.fullmatch("/[0-9a-f]{16}", self.path):
            return self.send_error(404)
        data = json.dumps(dict(id=self.path[1:], peer=self.client_address, local=self.connection.getsockname()))
        tmp = RECEIPT.with_suffix(".tmp")
        tmp.write_text(data)
        tmp.replace(RECEIPT)
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data.encode())


def client(dst, port):
    with socket.socket() as s:
        s.settimeout(1.6)
        s.bind(("", 0))
        connected = False
        for key in sys.stdin:
            record = {"sport": s.getsockname()[1], "id": key.strip(), "held": connected}
            try:
                if not connected:
                    s.connect((dst, int(port)))
                    connected = True
                s.sendall(f"GET /{key.strip()} HTTP/1.1\r\nHost: {dst}\r\n\r\n".encode())
                res = http.client.HTTPResponse(s)
                res.begin()
                reply = json.loads(res.read(4096))
                record.update(status=res.status, reply=reply)
            except (OSError, http.client.HTTPException, ValueError) as exc:
                record["error"] = str(exc)
            print(json.dumps(record), flush=True)
            if "error" in record:
                break


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        http.server.ThreadingHTTPServer((HOST, 9000), Handler).serve_forever()
    else:
        client(*sys.argv[1:])
