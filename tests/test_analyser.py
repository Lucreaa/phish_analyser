import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from phishanalyser.analyser import analyse_email, analyse_file
from phishanalyser.auth import analyse_auth, parse_authentication_results
from phishanalyser.cli import main
from phishanalyser.domains import aligned, org_domain
from phishanalyser.links import extract_links, link_indicators
from phishanalyser.parser import parse_bytes
from phishanalyser.virustotal import VirusTotalAuthError, VirusTotalClient, url_id

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
PHISH = SAMPLES / "phish_paypal.eml"
LEGIT = SAMPLES / "legit_github.eml"


def make_email(headers: str, body: str = "hello", ctype: str = "text/plain") -> bytes:
    return (headers.strip() + f"\nMIME-Version: 1.0\nContent-Type: {ctype}; charset=utf-8\n\n{body}\n").encode()


class DomainTests(unittest.TestCase):
    def test_org_domain(self):
        self.assertEqual(org_domain("mail.paypal.com"), "paypal.com")
        self.assertEqual(org_domain("a.b.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(org_domain("PayPal.com."), "paypal.com")

    def test_alignment(self):
        self.assertTrue(aligned("em.github.com", "github.com"))
        self.assertFalse(aligned("github.com.evil.io", "github.com"))
        self.assertFalse(aligned("", ""))


class ParserTests(unittest.TestCase):
    def test_parses_sample(self):
        e = parse_bytes(PHISH.read_bytes())
        self.assertEqual(e.from_domain, "paypal.com")
        self.assertEqual(e.from_display_name, "PayPal Security")
        self.assertIn("limited", e.subject)          # RFC 2047 subject decoded
        self.assertEqual(len(e.get_all("Authentication-Results")), 2)
        self.assertEqual(len(e.attachments), 1)
        self.assertEqual(e.attachments[0].filename, "Invoice_8812.pdf.html")
        self.assertTrue(any("198.51.100.23" in h for h in e.html_bodies))  # quoted-printable decoded


class AuthTests(unittest.TestCase):
    def test_parse_header_with_comments_and_quotes(self):
        h = parse_authentication_results(
            'mx.google.com; dkim=pass (2048-bit key; secure) header.i=@x.com header.s=s1; '
            'spf=softfail (google.com: transitioning) smtp.mailfrom="a@b.org"; dmarc=none header.from=x.com'
        )
        self.assertEqual(h.authserv_id, "mx.google.com")
        methods = {r.method: r for r in h.results}
        self.assertEqual(methods["dkim"].result, "pass")
        self.assertEqual(methods["spf"].properties["smtp.mailfrom"], "a@b.org")
        self.assertEqual(methods["dmarc"].result, "none")

    def test_uses_topmost_header_and_warns(self):
        auth = analyse_auth(parse_bytes(PHISH.read_bytes()))
        self.assertEqual(auth.authserv_id, "mx.corp.example")
        self.assertEqual(auth.dmarc.result, "fail")
        self.assertEqual(auth.spf.result, "fail")
        self.assertFalse(auth.spf.aligned)
        self.assertTrue(any("several servers" in w for w in auth.warnings))

    def test_trusted_authserv_id_rejects_forged_only_header(self):
        raw = make_email("""
Authentication-Results: attacker.example; spf=pass smtp.mailfrom=bank.com; dkim=pass header.d=bank.com; dmarc=pass header.from=bank.com
From: Bank <alerts@bank.com>
Subject: hi
""")
        auth = analyse_auth(parse_bytes(raw), trusted_authserv_ids=["*.outlook.com"])
        self.assertEqual(auth.dmarc.result, "missing")
        self.assertTrue(any("No Authentication-Results from a trusted server" in w for w in auth.warnings))

    def test_received_spf_fallback(self):
        raw = make_email("""
Received-SPF: softfail (domain of transitioning x@y.net) client-ip=1.2.3.4; envelope-from="x@y.net";
From: a@y.net
Subject: hi
""")
        auth = analyse_auth(parse_bytes(raw))
        self.assertEqual(auth.spf.result, "softfail")
        self.assertEqual(auth.spf.domain, "y.net")
        self.assertTrue(auth.spf.aligned)

    def test_legit_sample_passes_and_aligns(self):
        auth = analyse_auth(parse_bytes(LEGIT.read_bytes()))
        self.assertEqual((auth.spf.result, auth.dkim.result, auth.dmarc.result), ("pass", "pass", "pass"))
        self.assertTrue(auth.spf.aligned and auth.dkim.aligned)
        self.assertEqual(auth.dkim.domain, "github.com")
        self.assertEqual(auth.warnings, [])


class LinkTests(unittest.TestCase):
    def test_extracts_and_dedupes(self):
        links = extract_links(parse_bytes(PHISH.read_bytes()))
        urls = [l.url for l in links]
        self.assertIn("https://bit.ly/3xYzAbc", urls)          # trailing '.' stripped from text
        self.assertEqual(urls.count("https://bit.ly/3xYzAbc"), 1)  # text + html merged
        bitly = next(l for l in links if l.url == "https://bit.ly/3xYzAbc")
        self.assertEqual(set(bitly.sources), {"text", "html:a"})

    def test_text_mismatch(self):
        codes = {i.code for i in link_indicators("http://198.51.100.23/x", "https://www.paypal.com/signin")}
        self.assertEqual(codes, {"ip_host", "plain_http", "text_mismatch"})

    def test_same_org_text_is_not_a_mismatch(self):
        self.assertEqual(link_indicators("https://click.paypal.com/x", "www.paypal.com"), [])

    def test_userinfo_trick(self):
        codes = {i.code for i in link_indicators("https://www.microsoft.com@evil.example/login")}
        self.assertIn("userinfo", codes)

    def test_skips_non_web_links(self):
        raw = make_email("From: a@b.com\nSubject: s",
                         '<a href="mailto:x@y.com">mail</a><a href="cid:img1">i</a><a href="tel:123">t</a>',
                         ctype="text/html")
        self.assertEqual(extract_links(parse_bytes(raw)), [])


class FakeVT:
    """Records requests and serves canned VirusTotal responses."""

    def __init__(self, responses):
        self.responses = responses  # {(method, path): (status, dict)}
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        path = url.split("/api/v3", 1)[1]
        self.calls.append((method, path, headers, body))
        status, data = self.responses.get((method, path), (404, {"error": {"code": "NotFoundError"}}))
        return status, json.dumps(data).encode()


def vt_url_object(malicious, suspicious=0):
    return {"data": {"id": "abc123", "attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "harmless": 60, "undetected": 10},
        "reputation": -20, "last_analysis_date": 1795000000}}}


class VirusTotalTests(unittest.TestCase):
    def client(self, fake, **kw):
        return VirusTotalClient("k", min_interval=0, transport=fake, sleep=lambda s: None, **kw)

    def test_url_id_is_unpadded_base64url(self):
        self.assertEqual(url_id("http://a.b/"), "aHR0cDovL2EuYi8")

    def test_lookup_found_and_cached(self):
        url = "https://bit.ly/3xYzAbc"
        fake = FakeVT({("GET", f"/urls/{url_id(url)}"): (200, vt_url_object(5))})
        c = self.client(fake)
        r = c.lookup_url(url)
        c.lookup_url(url)
        self.assertTrue(r.found)
        self.assertEqual(r.malicious, 5)
        self.assertEqual(r.permalink, "https://www.virustotal.com/gui/url/abc123")
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0][2]["x-apikey"], "k")

    def test_not_found_does_not_submit_by_default(self):
        fake = FakeVT({})
        r = self.client(fake).lookup_url("https://unknown.example/")
        self.assertFalse(r.found)
        self.assertEqual([c[0] for c in fake.calls], ["GET"])

    def test_submit_and_poll(self):
        url = "https://new.example/"
        fake = FakeVT({
            ("POST", "/urls"): (200, {"data": {"id": "u-1"}}),
            ("GET", "/analyses/u-1"): (200, {"meta": {"url_info": {"id": "sha"}},
                                             "data": {"attributes": {"status": "completed",
                                                                     "stats": {"malicious": 2}}}}),
        })
        r = self.client(fake).lookup_url(url, submit=True)
        self.assertTrue(r.submitted and r.found)
        self.assertEqual(r.malicious, 2)
        self.assertEqual(r.permalink, "https://www.virustotal.com/gui/url/sha")
        self.assertIn(b"url=https%3A%2F%2Fnew.example%2F", fake.calls[1][3])

    def test_bad_key_raises(self):
        fake = FakeVT({("GET", "/files/" + "0" * 64): (401, {"error": {"message": "Wrong API key"}})})
        with self.assertRaises(VirusTotalAuthError):
            self.client(fake).lookup_file("0" * 64)

    def test_throttle_waits_between_requests(self):
        waits, now = [], [0.0]
        c = VirusTotalClient("k", min_interval=15, transport=FakeVT({}),
                             sleep=lambda s: (waits.append(s), now.__setitem__(0, now[0] + s)),
                             clock=lambda: now[0])
        c.lookup_url("https://a.example/")
        now[0] += 5
        c.lookup_url("https://b.example/")
        self.assertEqual(waits, [10])

    def test_rate_limit_retries_once(self):
        responses = iter([(429, b"{}"), (200, json.dumps(vt_url_object(0)).encode())])
        slept = []
        c = VirusTotalClient("k", min_interval=0, transport=lambda *a: next(responses), sleep=slept.append)
        self.assertTrue(c.lookup_url("https://a.example/").found)
        self.assertEqual(slept, [60])


class EndToEndTests(unittest.TestCase):
    def test_phish_is_flagged(self):
        a = analyse_file(PHISH)
        self.assertEqual(a.verdict, "likely phishing")
        texts = " ".join(r.text for r in a.reasons)
        self.assertIn("DMARC fail", texts)
        self.assertIn("Reply-To", texts)
        self.assertIn("Double extension", texts)

    def test_legit_is_low_risk(self):
        a = analyse_file(LEGIT)
        self.assertEqual(a.verdict, "low risk")
        self.assertEqual(a.score, 0)

    def test_virustotal_hits_raise_score(self):
        email = parse_bytes(LEGIT.read_bytes())
        url = "https://github.com/settings/keys"
        fake = FakeVT({("GET", f"/urls/{url_id(url)}"): (200, vt_url_object(7))})
        client = VirusTotalClient("k", min_interval=0, transport=fake, sleep=lambda s: None)
        a = analyse_email(email, vt_client=client)
        self.assertEqual(a.vt_status, "checked")
        self.assertEqual(a.vt_urls[url].malicious, 7)
        self.assertGreaterEqual(a.score, 6)

    def test_vt_max_urls_prioritises_worst_links(self):
        email = parse_bytes(PHISH.read_bytes())
        fake = FakeVT({})
        client = VirusTotalClient("k", min_interval=0, transport=fake, sleep=lambda s: None)
        a = analyse_email(email, vt_client=client, vt_max_urls=1)
        self.assertEqual(list(a.vt_urls), ["http://198.51.100.23/paypal/login.php?id=8812"])
        self.assertEqual(a.vt_skipped_urls, 4)

    def test_cli_json_and_fail_on(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([str(SAMPLES), "--no-vt", "--json", "--fail-on", "phishing"])
        self.assertEqual(code, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual({d["verdict"] for d in data}, {"likely phishing", "low risk"})
        self.assertNotIn("html_bodies", data[0]["email"])


if __name__ == "__main__":
    unittest.main()
