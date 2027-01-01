# SPDX-FileCopyrightText: 2026 slapknuts
# SPDX-License-Identifier: GPL-3.0-only
"""Real mitmproxy and a real Chromium-type browser against made-up servers on this computer.

python Tests/SharingFilter/browser_e2e.py <browser> <mitmdump>
"""

import datetime
import http.server
import json
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CORE = pathlib.Path(__file__).resolve().parents[2] / "Sources/WhereboundCore"
BROWSER, MITMDUMP = sys.argv[1:3]
received = []


class Site(http.server.BaseHTTPRequestHandler):
    """Every made-up server. Keeps what reached it."""

    def answer(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0))).decode()
        received.append((self.headers["host"], self.path, body))
        page = b""
        if self.path.startswith("/page"):
            choice = "{necessary:true,preferences:false,statistics:true,marketing:false}"
            # The choice goes into the site's cookie, then the trackers fire on the next page.
            page = (f"<script>document.cookie='CookieConsent='+encodeURIComponent(\"{choice}\");location='/after'</script>" if self.path == "/page" else "").encode()
        if self.path == "/after":
            page = b"""<title>x</title><p id=p>waiting</p><script>
            const go = u => fetch(u, {method: 'POST', body: JSON.stringify({traits: {email: 'sam@example.com'}, event: 'view'})}).then(r => r.status, () => 'failed');
            Promise.all([go('https://ad.doubleclick.net/hit'), go('https://api.segment.io/hit'), go('https://cdn.example.net/hit')]).then(r => p.textContent = 'result ' + r)</script>"""
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.send_header("access-control-allow-origin", "*")
        self.send_header("content-length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    do_GET = do_POST = answer

    def log_message(self, *a):
        pass


def certificate(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    names = ["www.example.com", "ad.doubleclick.net", "api.segment.io", "cdn.example.net", "bank.example.org"]
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
            .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    path = folder / "server.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                     + cert.public_bytes(serialization.Encoding.PEM))
    return path


def main():
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        pem = certificate(d)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.handle_error = lambda *a: None  # refused connections are expected
        threading.Thread(target=server.serve_forever, daemon=True).start()
        (d / "here.py").write_text(f"def server_connect(data):\n    data.server.address = ('127.0.0.1', {server.server_port})\n")
        (d / "policy.json").write_text(json.dumps({"block": True, "personal": True, "sites": {"example.com": {}}, "companies": json.loads((CORE / "sharing-companies.json").read_text())}))
        args = [MITMDUMP, "-q", "--mode", "regular", "--listen-host", "127.0.0.1", "--listen-port", "0", "--set", f"confdir={d / 'ca'}", "--set", "connection_strategy=lazy",
                "--set", f"ssl_verify_upstream_trusted_ca={pem}", "-s", str(CORE / "sharing_filter.py"), "-s", str(d / "here.py")]
        proxy = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env={**os.environ, "WHEREBOUND_POLICY": str(d / "policy.json")})
        ready = json.loads(proxy.stdout.readline())
        assert ready["event"] == "ready", ready
        events = []
        threading.Thread(target=lambda: events.extend(json.loads(x) for x in proxy.stdout if x.startswith("{")), daemon=True).start()

        def visit(url):
            return subprocess.run([BROWSER, "--headless", "--no-sandbox", "--disable-gpu", f"--user-data-dir={d / 'browser'}", "--no-first-run", f"--proxy-server=http://127.0.0.1:{ready['port']}",
                                   f"--ignore-certificate-errors-spki-list={ready['key']}", "--virtual-time-budget=8000", "--dump-dom", url], capture_output=True, text=True, timeout=90).stdout

        shown = visit("https://www.example.com/page")
        visit("https://bank.example.org/page")
        proxy.stdin.close()
        assert proxy.wait(15) == 0, "the proxy stops when Wherebound goes away"
        hits = {h: b for h, p, b in received if p == "/hit"}
        print("page:", shown[shown.find("result"):][:40].split("<")[0], "\nreached:", hits, "\nevents:", events)
        assert "ad.doubleclick.net" not in hits, "advertising was not in the choice"
        assert hits["api.segment.io"] == '{"traits":{},"event":"view"}', "analytics was allowed, without the email address"
        assert "result 204,200,failed" in shown, "a server that isn't listed is not decrypted, so the browser sees its own untrusted certificate"
        assert "bank.example.org" not in [h for h, _, _ in received], "an unlisted site keeps its own certificate, which this browser refuses"
        assert [e["action"] for e in events if e["event"] == "request"].count("blocked") == 1
    print("OK")


main()
