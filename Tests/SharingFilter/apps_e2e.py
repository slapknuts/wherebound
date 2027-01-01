# SPDX-FileCopyrightText: 2026 slapknuts
# SPDX-License-Identifier: GPL-3.0-only
"""The apps part with real mitmproxy. curl stands in for an app, against a made-up server on this computer.

python Tests/SharingFilter/apps_e2e.py <mitmdump> [local]

"local" captures curl the way an app is captured. On Linux that needs root and kernel 6.8.
Without it, curl is pointed at the proxy and the program name is filled in.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import http.server
import ssl

CORE = pathlib.Path(__file__).resolve().parents[2] / "Sources/WhereboundCore"
MITMDUMP, LOCAL = sys.argv[1], sys.argv[2:] == ["local"]
reached, sent = [], []


class Server(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        sent.append(self.rfile.read(int(self.headers["content-length"])).decode())
        self.do_GET()

    def do_GET(self):
        reached.append(self.headers["host"].split(":")[0])
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def main():
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        pem = d / "server.pem"
        ip = "192.0.2.10"  # nothing is there: only a captured connection gets an answer
        names = ["api.segment.io", "sync.example.com", "ads.example.net"]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=test",
                        "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in names), "-keyout", d / "key", "-out", d / "cert"], check=True, capture_output=True)
        pem.write_bytes((d / "key").read_bytes() + (d / "cert").read_bytes())
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        server.handle_error = lambda *a: None  # refused connections are expected
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def policy(**app):
            (d / "new").write_text(json.dumps({"block": True, "personal": True, "sites": {}, "companies": json.loads((CORE / "sharing-companies.json").read_text()),
                                               "apps": [{"name": "curl", "path": "curl", "places": {"example.net": False}, **app}]}))
            os.replace(d / "new", d / "policy.json")

        policy(allow=[])
        (d / "named.py").write_text(f"""
from mitmproxy import ctx
def running():
    if {LOCAL}: return
    for a in ctx.master.addons.get('scriptloader').addons:
        for f in getattr(a.ns, 'addons', []):
            if hasattr(f, 'program'): f.program = lambda client: 'curl'
def server_connect(data):
    data.server.address = ('127.0.0.1', {server.server_port})
""")
        mode = ["--mode", "local:curl"] if LOCAL else ["--mode", "regular", "--listen-host", "127.0.0.1", "--listen-port", "0"]
        proxy = subprocess.Popen([MITMDUMP, "-q", *mode, "--set", f"confdir={d / 'ca'}", "--set", f"ssl_verify_upstream_trusted_ca={d / 'cert'}", "-s", str(CORE / "sharing_filter.py"), "-s", str(d / "named.py")],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env={**os.environ, "WHEREBOUND_PART": "apps", "WHEREBOUND_CERT": "1", "WHEREBOUND_POLICY": str(d / "policy.json")})
        for first in proxy.stdout:
            print(first, end="")
            if first.startswith("{"):
                break
        port = json.loads(first)["port"]
        lines = []
        threading.Thread(target=lambda: lines.extend(proxy.stdout), daemon=True).start()

        def curl(name, *more, trust=None):
            way = [] if LOCAL else ["--proxy", f"http://127.0.0.1:{port}"]
            return subprocess.run(["curl", "-s", "-m", "4", "--noproxy", "" if not LOCAL else name, "--cacert", trust or d / "cert", *more, *way, "--resolve", f"{name}:{server.server_port}:{ip}",
                                   f"https://{name}:{server.server_port}/"], capture_output=True, text=True).stdout

        # Capture begins a moment after mitmproxy says it is ready.
        for _ in range(10):
            if curl("sync.example.com") == "ok":
                break
            time.sleep(1)
        reached.clear()
        got = {n: curl(n) for n in names}
        first = list(reached)
        # With the certificate trusted and the switch on. This "app" trusts it only when told to.
        policy(allow=["analytics"], inspect=True)
        body = ("-d", '{"email":"sam@example.com","event":"view"}', "-H", "content-type: application/json")
        inside = curl("api.segment.io", *body, trust=d / "ca/mitmproxy-ca-cert.pem")
        declined, after = curl("api.segment.io", *body), curl("api.segment.io", *body)
        proxy.stdin.close()
        ended = proxy.wait(20)
        print("ended:", ended, "answers:", got, "\nreached:", reached, "\nlines:", "".join(lines))
        assert got["sync.example.com"] == "ok", "passes with the server's own certificate, so it was not decrypted"
        assert got["api.segment.io"] == got["ads.example.net"] == "", "a listed company, and a place the user blocked"
        assert first == ["sync.example.com"]
        events = [json.loads(x) for x in lines if x.startswith("{")]
        assert (inside, declined, after) == ("ok", "", "ok"), "an app that declines the certificate works again at its next try"
        assert sent == ['{"event":"view"}', '{"email":"sam@example.com","event":"view"}'], "cleaned when decrypted, untouched when left alone"
        assert [e.get("action", e["event"]) for e in events][-8:] == ["blocked", "allowed", "blocked", "allowed", "cleaned", "allowed", "declined", "allowed"]
        # Ending at all is the point. With real capture on Linux the code also reflects its redirector being shut down.
        assert ended == 0 or LOCAL, ended
    print("OK")


main()
