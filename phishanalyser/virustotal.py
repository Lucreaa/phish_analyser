"""Minimal VirusTotal API v3 client (standard library only).

Lookups (GET /urls/{id}, GET /files/{sha256}) only read existing reports and do not share
anything. Submitting (POST /urls) puts the URL into VirusTotal's public corpus, where other
customers can see it. Links in internal emails can carry tokens or personal data, so
submitting is off unless you ask for it.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

API_BASE = "https://www.virustotal.com/api/v3"
GUI_BASE = "https://www.virustotal.com/gui"

# transport(method, url, headers, body, timeout) -> (status_code, response_bytes)
Transport = Callable[[str, str, dict, bytes | None, float], tuple[int, bytes]]


class VirusTotalError(Exception):
    pass


class VirusTotalAuthError(VirusTotalError):
    """Bad or missing API key: stop making requests."""


@dataclass
class VTReport:
    target: str
    kind: str                  # "url" | "file"
    found: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int | None = None
    last_analysis_date: str | None = None
    permalink: str | None = None
    submitted: bool = False
    error: str | None = None

    @property
    def engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected


def url_id(url: str) -> str:
    """VirusTotal's URL identifier: unpadded URL-safe base64 of the URL."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _urllib_transport(method, url, headers, body, timeout):
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _iso(timestamp) -> str | None:
    if not timestamp:
        return None
    return datetime.fromtimestamp(int(timestamp), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


class VirusTotalClient:
    def __init__(
        self,
        api_key: str,
        min_interval: float = 15.0,   # free public API: 4 requests/minute
        timeout: float = 20.0,
        transport: Transport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not api_key:
            raise VirusTotalAuthError("No VirusTotal API key provided.")
        self.api_key = api_key
        self.min_interval = min_interval
        self.timeout = timeout
        self.transport = transport or _urllib_transport
        self.sleep = sleep
        self.clock = clock
        self._last_request: float | None = None
        self._cache: dict[tuple[str, str], VTReport] = {}
        self.requests_made = 0

    # -- HTTP ---------------------------------------------------------------
    def _throttle(self) -> None:
        if self._last_request is not None and self.min_interval > 0:
            wait = self.min_interval - (self.clock() - self._last_request)
            if wait > 0:
                self.sleep(wait)
        self._last_request = self.clock()

    def _request(self, method: str, path: str, form: dict | None = None) -> tuple[int, dict]:
        headers = {"x-apikey": self.api_key, "accept": "application/json"}
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers["content-type"] = "application/x-www-form-urlencoded"

        for attempt in range(2):
            self._throttle()
            self.requests_made += 1
            status, raw = self.transport(method, API_BASE + path, headers, body, self.timeout)
            if status == 429 and attempt == 0:
                self.sleep(60)  # quota exceeded: back off once, then give up
                continue
            break

        try:
            data = json.loads(raw.decode() or "{}")
        except (ValueError, UnicodeDecodeError):
            data = {}
        if status in (401, 403):
            message = data.get("error", {}).get("message", "authentication failed")
            raise VirusTotalAuthError(f"VirusTotal rejected the API key ({status}): {message}")
        return status, data

    @staticmethod
    def _error(status: int, data: dict) -> str:
        err = data.get("error", {})
        return f"HTTP {status}: {err.get('code', '')} {err.get('message', '')}".strip()

    # -- Lookups ------------------------------------------------------------
    def _report_from_object(self, target: str, kind: str, obj: dict) -> VTReport:
        attrs = obj.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return VTReport(
            target=target,
            kind=kind,
            found=True,
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            reputation=attrs.get("reputation"),
            last_analysis_date=_iso(attrs.get("last_analysis_date")),
            permalink=f"{GUI_BASE}/{kind}/{obj.get('id', target)}",
        )

    def lookup_url(self, url: str, submit: bool = False, poll_attempts: int = 4) -> VTReport:
        key = ("url", url)
        if key in self._cache:
            return self._cache[key]
        try:
            status, data = self._request("GET", f"/urls/{url_id(url)}")
            if status == 200:
                report = self._report_from_object(url, "url", data.get("data", {}))
            elif status == 404 and submit:
                report = self._submit_url(url, poll_attempts)
            elif status == 404:
                report = VTReport(url, "url", found=False)
            else:
                report = VTReport(url, "url", found=False, error=self._error(status, data))
        except VirusTotalAuthError:
            raise
        except Exception as exc:  # network errors, timeouts
            report = VTReport(url, "url", found=False, error=str(exc))
        self._cache[key] = report
        return report

    def _submit_url(self, url: str, poll_attempts: int) -> VTReport:
        status, data = self._request("POST", "/urls", form={"url": url})
        if status != 200:
            return VTReport(url, "url", found=False, error=self._error(status, data))
        analysis_id = data.get("data", {}).get("id", "")
        for _ in range(poll_attempts):
            if self.min_interval < 5:
                self.sleep(5)  # give the scan time to run; the throttle already waits otherwise
            status, data = self._request("GET", f"/analyses/{analysis_id}")
            attrs = data.get("data", {}).get("attributes", {})
            vt_id = data.get("meta", {}).get("url_info", {}).get("id")
            permalink = f"{GUI_BASE}/url/{vt_id}" if vt_id else None
            if status == 200 and attrs.get("status") == "completed":
                stats = attrs.get("stats", {})
                return VTReport(
                    url, "url", found=True, submitted=True,
                    malicious=stats.get("malicious", 0), suspicious=stats.get("suspicious", 0),
                    harmless=stats.get("harmless", 0), undetected=stats.get("undetected", 0),
                    last_analysis_date=_iso(attrs.get("date")),
                    permalink=permalink,
                )
        return VTReport(url, "url", found=False, submitted=True,
                        error="submitted; analysis not finished yet, check again later")

    def lookup_file(self, sha256: str) -> VTReport:
        key = ("file", sha256)
        if key in self._cache:
            return self._cache[key]
        try:
            status, data = self._request("GET", f"/files/{sha256}")
            if status == 200:
                report = self._report_from_object(sha256, "file", data.get("data", {}))
            elif status == 404:
                report = VTReport(sha256, "file", found=False)
            else:
                report = VTReport(sha256, "file", found=False, error=self._error(status, data))
        except VirusTotalAuthError:
            raise
        except Exception as exc:
            report = VTReport(sha256, "file", found=False, error=str(exc))
        self._cache[key] = report
        return report
