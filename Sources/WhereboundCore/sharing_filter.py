# SPDX-FileCopyrightText: 2026 slapknuts
# SPDX-License-Identifier: GPL-3.0-only
"""Wherebound's filter for mitmproxy.

Runs in one of two ways:

- Sites: holds a website to the privacy choice made on it. For the sites the user picked, it reads
  the choice the site saved, and stops requests to advertising and analytics companies that go
  beyond it. Only the picked sites and the listed companies are decrypted.
- Apps (WHEREBOUND_PART=apps): for the Mac apps the user picked, it stops connections to companies
  and places the user did not allow. The name a connection asks for is enough, so it decrypts nothing.
  Only if the user trusted a certificate for this (WHEREBOUND_CERT=1) and switched it on for an app,
  it decrypts what that app sends to listed companies, to take personal details out.

In both:
- Wherebound starts this, writes the policy file and reads one JSON line per event from stdout.
  Events hold no web addresses, values or contents.
- When Wherebound goes away, stdin closes and the proxy stops.
"""

import base64
import hashlib
import json
import os
import re
import sys
import threading
import time
from urllib.parse import unquote, urlsplit

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from mitmproxy import ctx, http

KINDS = ("ads", "analytics")
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+(?:@|%40|%2540)[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}", re.I)
# Names trackers use for a person's details, plain or hashed.
PERSONAL = {
    "email", "e_mail", "email_address", "user_email", "hashed_email", "em", "sha256_email", "sha256_email_address",
    "phone", "phone_number", "user_phone", "ph", "sha256_phone_number",
    "first_name", "firstname", "fn", "last_name", "lastname", "ln", "full_name",
    "street", "street_address", "postal_code", "zip", "zipcode", "zp", "date_of_birth", "dob", "db",
    "latitude", "longitude",
}
# These short names mean something else outside a user-data group such as Meta's ud[em].
ONLY_IN_GROUP = {"fn", "ln", "ph", "zp", "db", "em", "zip"}
GROUPS = {"ud", "udff", "user_data", "userdata", "user", "traits", "context.traits", "identify"}
REMOVED = "removed"


def under(host, names):
    """The entry of names that host equals or is a subdomain of. The longest one wins."""
    parts = (host or "").lower().rstrip(".").split(".")
    for i in range(len(parts)):
        name = ".".join(parts[i:])
        if name in names:
            return name
    return None


# The user's saved choice. Each reader returns {"ads": bool, "analytics": bool}, or None when it can't tell.


def from_onetrust(cookies):
    fields = dict(p.partition("=")[::2] for p in unquote(cookies.get("OptanonConsent", "")).split("&"))
    groups = dict(g.partition(":")[::2] for g in unquote(fields.get("groups", "")).split(",") if ":" in g)
    # OneTrust saves defaults before anyone chose.
    chosen = "OptanonAlertBoxClosed" in cookies or fields.get("interactionCount", "0") not in ("", "0")
    if not chosen or not {"C0002", "C0004"} & groups.keys():
        return None
    return {"ads": groups.get("C0004") == "1", "analytics": groups.get("C0002") == "1"}


def from_cookiebot(cookies):
    text = unquote(cookies.get("CookieConsent", ""))
    found = dict(re.findall(r"['\"]?(statistics|marketing)['\"]?\s*:\s*(true|false)", text))
    if len(found) != 2:
        return None
    return {"ads": found["marketing"] == "true", "analytics": found["statistics"] == "true"}


def from_tcf(cookies):
    core = cookies.get("euconsent-v2", "").split(".")[0]
    try:
        raw = base64.urlsafe_b64decode(core + "=" * (-len(core) % 4))
    except ValueError:
        return None
    bits = "".join(f"{b:08b}" for b in raw)
    if len(bits) < 176 or int(bits[:6], 2) != 2:
        return None
    allowed = {i + 1 for i, b in enumerate(bits[152:176]) if b == "1"}
    # 2, 3, 4 and 7 are about advertising. 8 and 9 are about measuring content and audiences.
    return {"ads": bool(allowed & {2, 3, 4, 7}), "analytics": bool(allowed & {8, 9})}


def saved_choice(cookies):
    """If a site keeps more than one record, only what all of them allow counts."""
    found = [c for c in (read(cookies) for read in (from_onetrust, from_cookiebot, from_tcf)) if c]
    return {k: all(c[k] for c in found) for k in KINDS} if found else None


def told_google(query):
    """Google's own tags say in gcs=G1xy whether ad storage (x) and analytics storage (y) are allowed."""
    m = re.fullmatch(r"G1([01])([01])", query.get("gcs", ""))
    return {"ads": m[1] == "1", "analytics": m[2] == "1"} if m else None


# Personal details in a request that is otherwise allowed.


def is_personal(path):
    """path is the name split into its groups: ud[em] is ["ud", "em"]."""
    names = [re.sub(r"[\s\-]", "_", p.lower()) for p in path if p]
    if not names:
        return False
    last = names[-1].rsplit(".", 1)[-1]
    grouped = any(n in GROUPS for n in names[:-1]) or names[-1].startswith(("ud.", "user_data."))
    return last in PERSONAL and (grouped or last not in ONLY_IN_GROUP)


def split_name(name):
    return [p for p in re.split(r"[\[\]]+", name) if p]


def clean_pairs(pairs):
    out, n = [], 0
    for k, v in pairs:
        if v and is_personal(split_name(k)):
            n += 1
            continue
        nested = clean_json_text(v) if v[:1] in "{[" else None
        if nested:
            v, hits = nested
        else:
            v, hits = EMAIL.subn(REMOVED, v)
        n += hits
        out.append((k, v))
    return out, n


def clean_json(value, path=()):
    if isinstance(value, dict):
        out, n = {}, 0
        for k, v in value.items():
            if v not in (None, "", [], {}) and not isinstance(v, dict) and is_personal([*path, k]):
                n += 1
                continue
            out[k], hits = clean_json(v, (*path, k))
            n += hits
        return out, n
    if isinstance(value, list):
        pairs = [clean_json(v, path) for v in value]
        return [p[0] for p in pairs], sum(p[1] for p in pairs)
    if isinstance(value, str):
        return EMAIL.subn(REMOVED, value)
    return value, 0


def clean_json_text(text):
    try:
        value, n = clean_json(json.loads(text))
    except (ValueError, RecursionError):
        return None
    return (json.dumps(value, separators=(",", ":"), ensure_ascii=False) if n else text), n


def clean_multipart(request):
    """None if it holds a file or can't be read."""
    if b"filename=" in request.content:
        return None
    pairs = [(k.decode("utf-8"), v.decode("utf-8")) for k, v in request.multipart_form.items(multi=True)]
    if not pairs:
        return None
    pairs, hits = clean_pairs(pairs)
    if hits:
        request.multipart_form = [(k.encode(), v.encode()) for k, v in pairs]
    return hits


def clean(request):
    """Takes personal details out. Returns how many, and whether the body could be read."""
    query, n = clean_pairs(list(request.query.items(multi=True)))
    if n:
        request.query = query
    if "@" in request.path or "%40" in request.path:
        request.path, hits = EMAIL.subn(REMOVED, request.path)
        n += hits
    if "referer" in request.headers:
        request.headers["referer"], hits = EMAIL.subn(REMOVED, request.headers["referer"])
        n += hits
    if not request.raw_content:
        return n, True
    try:
        kind = request.headers.get("content-type", "").lower()
        if "multipart/form-data" in kind:
            hits = clean_multipart(request)
            return n + (hits or 0), hits is not None
        text = request.content.decode("utf-8")
    except ValueError:  # an unknown encoding, or not text
        return n, False
    if any(ord(c) < 32 and c not in "\r\n\t" for c in text[:4096]):
        return n, False
    done = clean_json_text(text) if text.lstrip()[:1] in ("{", "[") else None
    if done:
        text, hits = done
    elif "x-www-form-urlencoded" in kind:
        pairs, hits = clean_pairs(list(request.urlencoded_form.items(multi=True)))
        if hits:
            request.urlencoded_form = pairs
        return n + hits, True
    else:
        text, hits = EMAIL.subn(REMOVED, text)
    if hits:
        request.content = text.encode("utf-8")
    return n + hits, True


class Filter:
    def __init__(self):
        self.path = os.environ.get("WHEREBOUND_POLICY", "")
        self.stamp = None
        self.policy = None
        self.choices = {}
        self.apps = os.environ.get("WHEREBOUND_PART") == "apps"
        self.refused = set()
        self.certificate = os.environ.get("WHEREBOUND_CERT") == "1"
        self.inside = {}  # connections being decrypted: client id to (app, host)
        self.declined = set()  # (app path, host) that does not accept the certificate

    def say(self, **event):
        print(json.dumps(event), flush=True)

    # Policy

    def read_policy(self):
        """A policy that can't be read never replaces a good one."""
        try:
            s = os.stat(self.path)
            stamp = (s.st_mtime_ns, s.st_ino, s.st_size)
            if stamp == self.stamp:
                return
            self.stamp = stamp
            with open(self.path, encoding="utf-8") as f:
                p = json.load(f)
            companies = {k: {d.lower() for d in p["companies"][k]} for k in KINDS}
            sites = {}
            for name, site in p["sites"].items():
                allow = site.get("allow")  # missing means: follow the choice made on the site
                if allow is not None and not set(allow) <= set(KINDS):
                    raise ValueError("unknown kind")
                sites[name.lower()] = None if allow is None else {k: k in allow for k in KINDS}
            apps = []
            for a in p.get("apps", []):
                if not set(a["allow"]) <= set(KINDS) or not all(isinstance(v, bool) for v in a["places"].values()):
                    raise ValueError("unknown kind")
                apps.append({"name": a["name"], "path": a["path"], "allow": set(a["allow"]), "inspect": a.get("inspect") is True, "places": {k.lower(): v for k, v in a["places"].items()}})
            self.policy = {"apps": apps, "block": p["block"] is True, "personal": p["personal"] is True, "sites": sites, "companies": companies}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            self.say(event="problem", text=f"The policy could not be read ({type(e).__name__}).")

    def company(self, host):
        """(name, kind) for a listed company."""
        for k in KINDS:
            if name := under(host, self.policy["companies"][k]):
                return name, k
        return None

    def wanted(self, host):
        return bool(self.policy and host and (under(host, self.policy["sites"]) or self.company(host)))

    # Starting and stopping

    def running(self):
        self.read_policy()
        if not self.policy:
            return ctx.master.shutdown()
        ca = ctx.master.addons.get("tlsconfig").certstore.default_ca.to_cryptography()
        spki = ca.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        addrs = ctx.master.addons.get("proxyserver").listen_addrs()
        if not addrs and not self.apps:
            return ctx.master.shutdown()
        self.say(event="ready", port=addrs[0][1] if addrs else 0, key=base64.b64encode(hashlib.sha256(spki).digest()).decode())
        loop = ctx.master.event_loop

        def wait():
            while sys.stdin.buffer.read(4096):
                pass
            loop.call_soon_threadsafe(ctx.master.shutdown)

        threading.Thread(target=wait, daemon=True).start()

    # Connections and requests

    def tls_clienthello(self, data):
        self.read_policy()
        server = data.context.server.address
        if self.apps:
            host = data.client_hello.sni or (server[0] if server else "")
            client = data.context.client
            app = self.app_of(client, host)
            if not self.app_may(app, host):
                self.refused.add(client.id)
            elif self.look_inside(app, host):
                self.inside[client.id] = app, host.lower()
            else:
                data.ignore_connection = True
            return
        names = (data.client_hello.sni, server[0] if server else None)
        if not any(self.wanted(n) for n in names):
            data.ignore_connection = True

    # mitmproxy ends a connection that gets no TLS settings, before anything is sent on.

    def tls_start_client(self, data):
        if data.context.client.id in self.refused:
            data.ssl_conn = None

    def quic_start_client(self, data):
        if data.context.client.id in self.refused:
            data.settings = None

    def client_disconnected(self, client):
        self.refused.discard(client.id)
        self.inside.pop(client.id, None)

    def tls_failed_client(self, data):
        """An app that only accepts its own certificates is left alone from now on."""
        if found := self.inside.get(data.context.client.id):
            app, host = found
            self.declined.add((app["path"], host))
            self.say(event="declined", app=app["name"], host=host)

    def program(self, client):
        """The path of the program behind a connection, as the Mac reported it."""
        try:
            handler = ctx.master.addons.get("proxyserver").connections[client.id]
            return handler.transports[client].writer.get_extra_info("process_name", None) or ""
        except (KeyError, AttributeError):
            return ""

    def app_of(self, client, host):
        if not self.policy:
            return None
        path, apps = self.program(client), self.policy["apps"]
        if not path and len(apps) == 1:
            return apps[0]  # nothing else is being captured
        if not path and self.company(host):
            self.say(event="unknown", company=host, kind=self.company(host)[1])
        return next((a for a in apps if path and a["path"] in path), None)

    def look_inside(self, app, host):
        return bool(app and app["inspect"] and self.certificate and self.policy["personal"] and self.company(host)
                    and (app["path"], host.lower()) not in self.declined)

    def app_may(self, app, host):
        """Whether the app may connect there. Says what was decided."""
        if not app:
            return True
        host = host.lower().rstrip(".")
        company = self.company(host)
        place = under(host, app["places"])
        if place:
            may, why = app["places"][place], "place"
        else:
            may, why = not company or company[1] in app["allow"], "rule" if company else "other"
        block = self.policy["block"]
        self.say(event="app", time=time.time(), app=app["name"], host=host, kind=company[1] if company else None, why=why,
                 action="allowed" if may else "blocked" if block else "over")
        return may or not block

    def learn(self, site, request):
        found = saved_choice({k: v for k, v in request.cookies.items(multi=True)})
        if found and found != self.choices.get(site):
            self.choices[site] = found
            self.say(event="choice", site=site, allowed=[k for k in KINDS if found[k]])

    def site_of(self, request):
        """The picked site whose page sent this, and whether the browser said where it came from."""
        for h in ("origin", "referer"):
            host = urlsplit(request.headers.get(h, "")).hostname
            if host:
                return under(host, self.policy["sites"]), True
        return None, False

    def request(self, flow: http.HTTPFlow):
        self.read_policy()
        if not self.policy:
            return
        r = flow.request
        if self.apps:
            app = self.app_of(flow.client_conn, r.pretty_host)
            if flow.client_conn.id in self.inside:
                # Judged when it connected. One connection can carry requests to more than one name.
                if r.pretty_host.lower() != self.inside[flow.client_conn.id][1] and not self.app_may(app, r.pretty_host):
                    return self.stop(flow)
                n, readable = clean(r if self.policy["block"] else r.copy())
                if n or not readable:
                    action = ("cleaned" if self.policy["block"] else "details") if n else "unread"
                    self.say(event="app", time=time.time(), app=app["name"], host=r.pretty_host, kind=(self.company(r.pretty_host) or (None, None))[1], why="rule", action=action, details=n)
            elif not self.app_may(app, r.pretty_host):
                self.stop(flow)
            return
        own = under(r.pretty_host, self.policy["sites"])
        hit = self.company(r.pretty_host)
        if own and not hit:
            self.learn(own, r)
            # Google Analytics sent through the site's own server.
            if r.path_components[-1:] == ("collect",) and re.match(r"(G|UA)-", r.query.get("tid", "")):
                hit = (r.pretty_host.lower(), "analytics")
        if not hit:
            return
        company, kind = hit
        site, known = (own, True) if own else self.site_of(r)
        if not site:
            if not known:
                self.say(event="unknown", company=company, kind=kind)
            return
        choice, why = self.policy["sites"][site], "set"
        if choice is None:
            choice, why = self.choices.get(site), "choice"
        if choice is None:
            choice, why = told_google(r.query), "google"
        if choice is None:
            choice, why = dict.fromkeys(KINDS, False), "none"
        event = {"event": "request", "time": time.time(), "site": site, "company": company, "kind": kind, "why": why}
        if not choice[kind]:
            if self.policy["block"]:
                self.stop(flow)
            return self.say(**event, action="blocked" if self.policy["block"] else "over")
        if not self.policy["personal"]:
            return self.say(**event, action="allowed")
        # Watching must change nothing, so it looks at a copy.
        target = r if self.policy["block"] else r.copy()
        n, readable = clean(target)
        action = ("cleaned" if self.policy["block"] else "details") if n else "allowed" if readable else "unread"
        self.say(**event, action=action, details=n)

    def stop(self, flow):
        headers = {"Cache-Control": "no-store"}
        if origin := flow.request.headers.get("origin"):
            headers |= {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}
        flow.response = http.Response.make(204, b"", headers)


addons = [Filter()]
