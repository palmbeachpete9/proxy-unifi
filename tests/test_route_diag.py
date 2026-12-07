"""The LAN-route diagnostic's pair download counts only a real 200 response.

Runs the script's embedded measurement against a local HTTPS server; SO_MARK
needs root, so the socket option is skipped here.
"""
import http.server
import os
import re
import ssl
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
script = open(os.path.join(ROOT, "tools", "lan-route-diag.sh")).read()
measure = re.search(r"<<'PY'\n(.*?)\nPY\n", script, re.S).group(1)

work = tempfile.mkdtemp()
cert, key = os.path.join(work, "cert.pem"), os.path.join(work, "key.pem")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                "-keyout", key, "-out", cert], check=True, capture_output=True)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = b"x" * 1000000 if self.path.startswith("/ok") else b"denied"
        self.send_response(200 if self.path.startswith("/ok") else 403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()


def run(path):
    prelude = "import socket; socket.socket.setsockopt = lambda *a: None\n"
    url = "https://localhost:%d%s" % (server.server_address[1], path)
    env = dict(os.environ, SSL_CERT_FILE=cert)
    out = subprocess.run([sys.executable, "-c", prelude + measure, url, "1"], env=env,
                         capture_output=True, text=True, timeout=60)
    return out.stdout.strip()


ok = run("/ok?bytes=1000000")
assert re.fullmatch(r"\d+", ok), ok
denied = run("/denied")
assert denied.startswith("FAILED") and "403" in denied, denied
print("ok")
