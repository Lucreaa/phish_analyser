"""Local dashboard: paste an email into a web page and get a scored verdict.

Run:  python -m phishanalyser.web   then open http://127.0.0.1:8765

The server listens on 127.0.0.1 only, so other machines cannot reach it. The VirusTotal
key stays on the server side (read from VT_API_KEY) and is never sent to the browser.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

from .analyser import LIKELIHOOD_SCALE, PHISHING_THRESHOLD, SUSPICIOUS_THRESHOLD, analyse_email
from .parser import parse_bytes
from .report import to_dict
from .virustotal import VirusTotalAuthError, VirusTotalClient

MAX_EMAIL_BYTES = 10 * 1024 * 1024
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


def _vt_key() -> str:
    key = os.environ.get("VT_API_KEY", "")
    if not key and sys.platform == "win32":
        # A key saved as a Windows user variable after this terminal opened isn't in os.environ yet.
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as reg:
                key, _ = winreg.QueryValueEx(reg, "VT_API_KEY")
        except OSError:
            key = ""
    return key


def analyse_raw(raw: str, use_vt: bool, vt_client_factory=None, vt_max_urls: int = 8) -> dict:
    """Analyse pasted email text and return the JSON the dashboard renders."""
    email = parse_bytes(raw.replace("\r\n", "\n").encode("utf-8"))
    notes: list[str] = []

    client = None
    if use_vt:
        key = _vt_key()
        if not key:
            notes.append("VirusTotal skipped: no VT_API_KEY is set on this computer.")
        else:
            factory = vt_client_factory or (lambda k: VirusTotalClient(k))
            client = factory(key)

    analysis = analyse_email(email, file="pasted email", vt_client=client, vt_max_urls=vt_max_urls)

    if not email.headers or not (email.from_domain or email.get("Received")):
        notes.append(
            "No email headers found, so the sender checks (SPF, DKIM, DMARC) couldn't run. Paste the full "
            "original source: Gmail: ⋮ → Show original. Outlook: File → Properties → Internet headers, "
            "or open the message and choose View → View message source."
        )

    data = to_dict(analysis)
    data["notes"] = notes
    data["scoring"] = {
        "suspicious_at": SUSPICIOUS_THRESHOLD,
        "phishing_at": PHISHING_THRESHOLD,
        "likelihood_scale": LIKELIHOOD_SCALE,
    }
    return data


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "PhishAnalyser"
    vt_client_factory = None  # tests swap in a fake

    def log_message(self, fmt, *args):  # keep the console quiet; pasted emails stay off the screen
        pass

    def _host_ok(self) -> bool:
        # Refuse requests whose Host isn't this machine (blocks DNS-rebinding tricks from web pages).
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in ALLOWED_HOSTS

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: dict) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):
        if not self._host_ok():
            return self._json(HTTPStatus.FORBIDDEN, {"error": "bad host"})
        if self.path in ("/", "/index.html"):
            page = resources.files("phishanalyser").joinpath("static/dashboard.html").read_bytes()
            return self._send(HTTPStatus.OK, page, "text/html; charset=utf-8")
        if self.path == "/api/status":
            return self._json(HTTPStatus.OK, {"vt_key": bool(_vt_key())})
        self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return self._json(HTTPStatus.FORBIDDEN, {"error": "bad host"})
        if self.path != "/api/analyse":
            return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        # Requiring JSON means another website can't post here with a plain HTML form.
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "send JSON"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length <= 0 or length > MAX_EMAIL_BYTES:
            return self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "email is empty or larger than 10 MB"})
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            raw = body["email"]
            if not isinstance(raw, str) or not raw.strip():
                raise ValueError
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            return self._json(HTTPStatus.BAD_REQUEST, {"error": "paste an email first"})
        try:
            result = analyse_raw(raw, bool(body.get("virustotal")), self.vt_client_factory)
        except VirusTotalAuthError as exc:
            return self._json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
        except Exception as exc:  # never crash the server on a weird email
            return self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"could not analyse this email: {exc}"})
        self._json(HTTPStatus.OK, result)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phishanalyser-web", description="Local phishing analysis dashboard")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true", help="don't open the page automatically")
    args = ap.parse_args(argv)

    server = ThreadingHTTPServer(("127.0.0.1", args.port), DashboardHandler)
    url = f"http://127.0.0.1:{args.port}"
    print(f"PhishAnalyser dashboard running at {url}  (Ctrl+C to stop)")
    print("VirusTotal key found." if _vt_key() else "No VT_API_KEY found: VirusTotal checks will be skipped.")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
