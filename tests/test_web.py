import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from phishanalyser import web
from phishanalyser.analyser import scam_likelihood
from phishanalyser.virustotal import VirusTotalClient

from .test_analyser import FakeVT, vt_url_object
from phishanalyser.virustotal import url_id

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class LikelihoodTests(unittest.TestCase):
    def test_curve(self):
        self.assertEqual(scam_likelihood(0), 0)
        self.assertEqual(scam_likelihood(4), 44)
        self.assertEqual(scam_likelihood(8), 68)
        self.assertLess(scam_likelihood(100), 101)
        self.assertEqual(scam_likelihood(-3), 0)


class AnalyseRawTests(unittest.TestCase):
    def test_pasted_phish(self):
        raw = (SAMPLES / "phish_paypal.eml").read_text(encoding="utf-8")
        data = web.analyse_raw(raw, use_vt=False)
        self.assertEqual(data["verdict"], "likely phishing")
        self.assertEqual(data["likelihood"], 96)  # 22 points
        self.assertEqual(data["notes"], [])
        self.assertTrue(all(r["category"] for r in data["reasons"]))
        self.assertIn("authentication", {r["category"] for r in data["reasons"]})

    def test_windows_line_endings(self):
        raw = (SAMPLES / "legit_github.eml").read_text(encoding="utf-8").replace("\n", "\r\n")
        data = web.analyse_raw(raw, use_vt=False)
        self.assertEqual(data["likelihood"], 0)
        self.assertEqual(data["auth"]["dmarc"]["result"], "pass")

    def test_body_only_paste_gets_a_note(self):
        data = web.analyse_raw("Dear customer,\nverify now: http://198.51.100.7/login\n", use_vt=False)
        self.assertTrue(any("No email headers" in n for n in data["notes"]))
        self.assertEqual(len(data["links"]), 1)

    def test_virustotal_used_when_key_present(self):
        url = "https://github.com/settings/keys"
        fake = FakeVT({("GET", f"/urls/{url_id(url)}"): (200, vt_url_object(4))})
        factory = lambda key: VirusTotalClient(key, min_interval=0, transport=fake, sleep=lambda s: None)
        raw = (SAMPLES / "legit_github.eml").read_text(encoding="utf-8")
        with mock.patch.object(web, "_vt_key", return_value="k"):
            data = web.analyse_raw(raw, use_vt=True, vt_client_factory=factory)
        self.assertEqual(data["vt_urls"][url]["malicious"], 4)
        self.assertEqual(data["verdict"], "suspicious")

    def test_missing_key_is_explained(self):
        with mock.patch.object(web, "_vt_key", return_value=""):
            data = web.analyse_raw("From: a@b.com\nSubject: x\n\nhi", use_vt=True)
        self.assertTrue(any("VirusTotal skipped" in n for n in data["notes"]))


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), web.DashboardHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        res = conn.getresponse()
        data = res.read()
        conn.close()
        return res.status, data

    def test_serves_dashboard(self):
        status, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"PhishAnalyser", body)

    def test_analyse_endpoint(self):
        raw = (SAMPLES / "phish_paypal.eml").read_text(encoding="utf-8")
        status, body = self.request("POST", "/api/analyse", json.dumps({"email": raw}).encode(),
                                    {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["verdict"], "likely phishing")

    def test_rejects_form_posts(self):
        status, _ = self.request("POST", "/api/analyse", b"email=x",
                                 {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 415)

    def test_rejects_foreign_host(self):
        status, _ = self.request("GET", "/", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)

    def test_empty_email(self):
        status, body = self.request("POST", "/api/analyse", json.dumps({"email": "  "}).encode(),
                                    {"Content-Type": "application/json"})
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
