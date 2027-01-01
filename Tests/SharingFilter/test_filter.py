# SPDX-FileCopyrightText: 2026 slapknuts
# SPDX-License-Identifier: GPL-3.0-only
"""Run with a Python that has mitmproxy: python -m unittest discover Tests/SharingFilter"""

import base64
import json
import os
import pathlib
import sys
import tempfile
import types
import unittest
from urllib.parse import quote

CORE = pathlib.Path(__file__).resolve().parents[2] / "Sources/WhereboundCore"
sys.path.insert(0, str(CORE))
import sharing_filter as f  # noqa: E402
from mitmproxy.test import tflow, tutils  # noqa: E402

COMPANIES = json.loads((CORE / "sharing-companies.json").read_text())


def onetrust(analytics, ads):
    return "OptanonConsent=" + quote(f"isGpcEnabled=0&interactionCount=1&groups=C0001:1,C0002:{analytics},C0003:0,C0004:{ads}")


def tcf(*purposes):
    bits = f"{2:06b}" + "0" * 146 + "".join("1" if i + 1 in purposes else "0" for i in range(24)) + "0" * 40
    return base64.urlsafe_b64encode(int(bits, 2).to_bytes(len(bits) // 8, "big")).decode().rstrip("=") + ".YAAA"


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.filter = f.Filter()
        self.filter.path = os.path.join(self.dir.name, "policy.json")
        self.events = []
        self.filter.say = lambda **e: self.events.append(e)
        self.policy()

    def policy(self, sites=None, block=True, personal=True, apps=()):
        p = {"block": block, "personal": personal, "sites": {n: {} if a is None else {"allow": a} for n, a in (sites or {"example.com": None}).items()}, "companies": COMPANIES, "apps": list(apps)}
        tmp = self.filter.path + ".new"
        pathlib.Path(tmp).write_text(json.dumps(p))
        os.replace(tmp, self.filter.path)

    def send(self, url, origin="https://www.example.com/page", method="GET", body=b"", **headers):
        flow = tflow.tflow(req=tutils.treq(method=method.encode(), content=body, headers=()))
        flow.request.url = url
        flow.request.headers["host"] = flow.request.host
        if origin:
            flow.request.headers["referer"] = origin
        for k, v in headers.items():
            flow.request.headers[k.replace("_", "-")] = v
        self.filter.request(flow)
        return flow

    def choose(self, cookie):
        self.send("https://www.example.com/", origin=None, cookie=cookie)

    def last(self):
        return self.events[-1]


class Choices(Base):
    def test_onetrust(self):
        read = lambda s: f.saved_choice(dict(c.split("=", 1) for c in s.split("; ")))
        self.assertEqual(read(onetrust(0, 0)), {"ads": False, "analytics": False})
        self.assertEqual(read(onetrust(1, 0)), {"ads": False, "analytics": True})
        default = onetrust(1, 1).replace("interactionCount%3D1", "interactionCount%3D0")
        self.assertIsNone(read(default), "a default is not a choice")
        self.assertEqual(read(default + "; OptanonAlertBoxClosed=2027-01-01")["ads"], True)

    def test_cookiebot(self):
        v = "{stamp:'x',necessary:true,preferences:false,statistics:true,marketing:false,ver:1}"
        self.assertEqual(f.saved_choice({"CookieConsent": quote(v)}), {"ads": False, "analytics": True})
        self.assertIsNone(f.saved_choice({"CookieConsent": "-1"}))

    def test_tcf(self):
        self.assertEqual(f.saved_choice({"euconsent-v2": tcf(1)}), {"ads": False, "analytics": False})
        self.assertEqual(f.saved_choice({"euconsent-v2": tcf(1, 8)}), {"ads": False, "analytics": True})
        self.assertEqual(f.saved_choice({"euconsent-v2": tcf(4)}), {"ads": True, "analytics": False})
        for bad in ("", "x", "AAAA", "é", "C" * 3):
            self.assertIsNone(f.saved_choice({"euconsent-v2": bad}))

    def test_two_records_must_agree(self):
        both = {"euconsent-v2": tcf(2, 3, 4, 8), "CookieConsent": "{statistics:true,marketing:false}"}
        self.assertEqual(f.saved_choice(both), {"ads": False, "analytics": True})


class Requests(Base):
    def test_follows_the_choice(self):
        self.choose(onetrust(1, 0))
        self.assertEqual(self.last(), {"event": "choice", "site": "example.com", "allowed": ["analytics"]})
        ad = self.send("https://ad.doubleclick.net/x")
        self.assertEqual((ad.response.status_code, self.last()["action"], self.last()["why"]), (204, "blocked", "choice"))
        self.assertIsNone(self.send("https://www.google-analytics.com/g/collect?v=2").response)
        self.assertEqual(self.last()["action"], "allowed")
        self.choose(onetrust(0, 0))
        self.assertIsNotNone(self.send("https://www.google-analytics.com/g/collect?v=2").response, "a changed choice counts at once")

    def test_nothing_is_allowed_before_a_choice(self):
        self.assertIsNotNone(self.send("https://ad.doubleclick.net/x").response)
        self.assertEqual(self.last()["why"], "none")

    def test_google_signal_when_no_choice_is_readable(self):
        self.assertIsNotNone(self.send("https://www.google-analytics.com/g/collect?gcs=G110").response)
        self.assertIsNone(self.send("https://www.google-analytics.com/g/collect?gcs=G101").response)
        self.assertEqual(self.last()["why"], "google")

    def test_what_the_user_set_wins(self):
        self.policy({"example.com": ["ads"]})
        self.choose(onetrust(1, 0))
        self.assertIsNone(self.send("https://ad.doubleclick.net/x").response)
        self.assertIsNotNone(self.send("https://www.google-analytics.com/g/collect").response)

    def test_other_sites_and_companies_are_left_alone(self):
        n = len(self.events)
        for url, origin in [("https://ad.doubleclick.net/x", "https://other.example.org/"), ("https://cdn.example.net/app.js", "https://www.example.com/"),
                            ("https://notdoubleclick.net/x", "https://www.example.com/"), ("https://ad.doubleclick.net/x", "https://notexample.com/")]:
            self.assertIsNone(self.send(url, origin=origin).response)
        self.assertEqual(len(self.events), n)

    def test_says_when_the_page_is_unknown(self):
        self.assertIsNone(self.send("https://ad.doubleclick.net/x", origin=None).response)
        self.assertEqual(self.last()["event"], "unknown")

    def test_analytics_through_the_sites_own_server(self):
        self.assertIsNotNone(self.send("https://data.example.com/g/collect?v=2&tid=G-ABC").response)
        self.assertIsNone(self.send("https://www.example.com/collect?id=5").response)

    def test_blocked_answer_lets_the_page_go_on(self):
        r = self.send("https://api.segment.io/v1/t", origin=None, **{"Origin": "https://www.example.com"}).response
        self.assertEqual(r.headers["Access-Control-Allow-Origin"], "https://www.example.com")

    def test_watching_changes_nothing(self):
        self.policy({"example.com": ["analytics"]}, block=False)
        self.assertIsNone(self.send("https://ad.doubleclick.net/x").response)
        self.assertEqual(self.last()["action"], "over")
        flow = self.send("https://api.segment.io/v1/t?email=sam@example.com")
        self.assertEqual(self.last()["action"], "details")
        self.assertIn("sam@example.com", flow.request.url)

    def test_events_hold_no_addresses_or_values(self):
        self.policy({"example.com": ["analytics"]})
        self.send("https://api.segment.io/v1/secret-path?email=sam@example.com&q=secret-word")
        text = json.dumps(self.events)
        for s in ("secret", "sam", "/v1"):
            self.assertNotIn(s, text)


class PersonalDetails(Base):
    def setUp(self):
        super().setUp()
        self.policy({"example.com": ["ads", "analytics"]})

    def check(self, flow, gone, kept):
        sent = flow.request.url + flow.request.content.decode()
        for g in gone:
            self.assertNotIn(g, sent)
        for k in kept:
            self.assertIn(k, sent)
        self.assertEqual(self.last()["action"], "cleaned")

    def test_query(self):
        fl = self.send("https://connect.facebook.net/tr?ud[em]=abc123&ud%5Bph%5D=555&ev=PageView&dl=https%3A%2F%2Fwww.example.com%2F%3Fe%3Dsam%40example.com&fn=callback")
        self.check(fl, ["abc123", "555", "sam"], ["PageView", "callback", "www.example.com"])

    def test_json(self):
        body = {"event": "Buy", "traits": {"email": "sam@example.com", "zip": "00000", "plan": "pro"}, "items": [{"note": "to sam@example.com"}]}
        self.check(self.send("https://api.segment.io/v1/t", method="POST", body=json.dumps(body).encode(), content_type="text/plain"), ["sam", "00000"], ["Buy", "pro"])

    def test_form(self):
        self.check(self.send("https://api.segment.io/f", method="POST", body=b"phone=555&a=1&data=%7B%22email%22%3A%22h4sh%22%2C%22b%22%3A2%7D",
                             content_type="application/x-www-form-urlencoded"), ["555", "h4sh"], ["a=1"])

    def test_multipart(self):
        body = b'--b\r\nContent-Disposition: form-data; name="ud[em]"\r\n\r\nh4sh\r\n--b\r\nContent-Disposition: form-data; name="ev"\r\n\r\nView\r\n--b--\r\n'
        self.check(self.send("https://connect.facebook.net/tr", method="POST", body=body, content_type="multipart/form-data; boundary=b"), ["h4sh"], ["View"])

    def test_untouched_when_there_is_nothing(self):
        url = "https://www.google-analytics.com/g/collect?v=2&en=page_view&a=%7E1&b"
        fl = self.send(url, method="POST", body=b'{ "a" : 1 }')
        self.assertEqual((fl.request.url, fl.request.content, self.last()["action"]), (url, b'{ "a" : 1 }', "allowed"))

    def test_unreadable_is_reported(self):
        self.send("https://api.segment.io/p", method="POST", body=b"\x00\x01\x02\xff")
        self.assertEqual(self.last()["action"], "unread")


class Apps(Base):
    def setUp(self):
        super().setUp()
        self.rule()
        self.filter.apps = True
        self.filter.program = lambda client: self.path
        self.path = "/Applications/Notes Plus.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"

    def rule(self, allow=(), block=True, inspect=False, **places):
        self.policy(block=block, apps=[{"name": "Notes Plus", "path": "/Applications/Notes Plus.app/", "allow": list(allow), "inspect": inspect,
                                        "places": {k.replace("_", "."): v for k, v in places.items()}}])

    def hello(self, sni, address="192.0.2.1"):
        d = types.SimpleNamespace(client_hello=types.SimpleNamespace(sni=sni), ignore_connection=False, ssl_conn="made", settings="made",
                                  context=types.SimpleNamespace(client=types.SimpleNamespace(id="c"), server=types.SimpleNamespace(address=(address, 443))))
        self.filter.refused.clear()
        self.filter.tls_clienthello(d)
        self.filter.tls_start_client(d)
        self.filter.quic_start_client(d)
        self.decrypted = not d.ignore_connection and d.ssl_conn == "made"
        self.assertFalse(d.ignore_connection and d.ssl_conn != "made")
        self.assertEqual(d.settings, d.ssl_conn)
        self.data = d
        return d.ssl_conn == "made"

    def test_only_necessary(self):
        self.assertFalse(self.hello("o1.ingest.sentry.io"))
        self.assertEqual({k: v for k, v in self.last().items() if k != "time"},
                         {"event": "app", "app": "Notes Plus", "host": "o1.ingest.sentry.io", "kind": "analytics", "why": "rule", "action": "blocked"})
        self.assertTrue(self.hello("sync.example.com"))
        self.assertEqual((self.last()["action"], self.last()["why"], self.last()["kind"]), ("allowed", "other", None))

    def test_allowing_a_kind_and_single_places(self):
        self.rule(allow=["analytics"], bugsnag_com=False, doubleclick_net=True, example_com=False)
        self.assertTrue(self.hello("o1.ingest.sentry.io"))
        self.assertFalse(self.hello("notify.bugsnag.com"))
        self.assertTrue(self.hello("ad.doubleclick.net"))
        self.assertFalse(self.hello("sync.example.com"))
        self.assertEqual(self.last()["why"], "place")

    def test_watching_and_other_apps(self):
        self.rule(block=False)
        self.assertTrue(self.hello("sentry.io"))
        self.assertEqual(self.last()["action"], "over")
        self.rule()
        n = len(self.events)
        self.path = "/Applications/Other.app/Contents/MacOS/Other"
        self.assertTrue(self.hello("sentry.io"))
        self.assertEqual(len(self.events), n)
        self.path = ""
        self.assertFalse(self.hello("sentry.io"), "only one app is captured, so it must be that one")

    def test_decrypts_only_with_certificate_and_switch_and_listed_company(self):
        for certificate, inspect, host, expected in [(True, True, "api.segment.io", True), (False, True, "api.segment.io", False),
                                                     (True, False, "api.segment.io", False), (True, True, "sync.example.com", False)]:
            self.rule(allow=["analytics"], inspect=inspect)
            self.filter.certificate = certificate
            self.assertTrue(self.hello(host))
            self.assertEqual(self.decrypted, expected, (certificate, inspect, host))

    def test_an_app_that_declines_the_certificate_is_left_alone(self):
        self.rule(allow=["analytics"], inspect=True)
        self.filter.certificate = True
        self.hello("api.segment.io")
        self.assertTrue(self.decrypted)
        self.filter.tls_failed_client(self.data)
        self.assertEqual(self.last(), {"event": "declined", "app": "Notes Plus", "host": "api.segment.io"})
        self.hello("api.segment.io")
        self.assertFalse(self.decrypted)

    def test_no_name_falls_back_to_the_address(self):
        self.rule(**{"192_0_2_1": False})
        self.assertFalse(self.hello(None))

    def test_unencrypted_requests(self):
        self.assertIsNotNone(self.send("http://api.segment.io/x").response)
        self.assertIsNone(self.send("http://sync.example.com/x").response)


class Policy(Base):
    def test_a_broken_policy_keeps_the_last_one(self):
        self.filter.read_policy()
        pathlib.Path(self.filter.path).write_text("{")
        self.assertIsNotNone(self.send("https://ad.doubleclick.net/x").response)
        self.assertTrue(any(e["event"] == "problem" for e in self.events))

    def test_only_picked_sites_and_companies_are_decrypted(self):
        for sni, address, passed in [("bank.example.org", "bank.example.org", True), ("www.example.com", "www.example.com", False),
                                     ("x.hotjar.com", "x.hotjar.com", False), (None, "192.0.2.1", True), (None, "example.com", False)]:
            d = types.SimpleNamespace(client_hello=types.SimpleNamespace(sni=sni), ignore_connection=False,
                                      context=types.SimpleNamespace(server=types.SimpleNamespace(address=(address, 443))))
            self.filter.tls_clienthello(d)
            self.assertEqual(d.ignore_connection, passed, address)


if __name__ == "__main__":
    unittest.main()
