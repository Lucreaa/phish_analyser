"""Tie the checks together and turn them into a scored verdict."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path

from .auth import AuthSummary, analyse_auth
from .domains import address_domain, aligned
from .links import INDICATOR_WEIGHTS, ExtractedLink, extract_links
from .parser import Attachment, ParsedEmail, parse_file
from .virustotal import VirusTotalAuthError, VirusTotalClient, VTReport

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".pif", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
    ".ps1", ".lnk", ".iso", ".img", ".vhd", ".msi", ".jar", ".html", ".htm", ".shtml", ".svg",
    ".docm", ".xlsm", ".pptm", ".xlam", ".one", ".zip", ".rar", ".7z", ".cab",
}

PHISHING_THRESHOLD = 8
SUSPICIOUS_THRESHOLD = 4
LIKELIHOOD_SCALE = 7.0

_DOMAIN_RE = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,63})\b")


@dataclass
class Reason:
    points: int
    text: str
    category: str = ""   # "authentication" | "sender" | "links" | "attachments" | "virustotal"


def scam_likelihood(score: int) -> int:
    """Map raw points onto 0-100: 4 points (suspicious) -> 44, 8 (likely phishing) -> 68, 20 -> 94.

    A curve, not a straight line, so a pile of clues approaches 100 without passing it.
    It is a heuristic confidence, not a statistically calibrated probability.
    """
    return round(100 * (1 - math.exp(-max(score, 0) / LIKELIHOOD_SCALE)))


@dataclass
class Analysis:
    file: str
    email: ParsedEmail
    auth: AuthSummary
    links: list[ExtractedLink]
    attachments: list[Attachment]
    vt_urls: dict[str, VTReport] = field(default_factory=dict)
    vt_files: dict[str, VTReport] = field(default_factory=dict)
    vt_skipped_urls: int = 0
    vt_status: str = "disabled"
    reasons: list[Reason] = field(default_factory=list)
    score: int = 0
    likelihood: int = 0       # 0-100, see scam_likelihood()
    verdict: str = "low risk"


def _header_reasons(email: ParsedEmail) -> list[Reason]:
    reasons = []
    from_domain = email.from_domain
    if not from_domain:
        return [Reason(2, "From header has no usable address")]

    reply_domain = address_domain(email.reply_to)
    if reply_domain and not aligned(reply_domain, from_domain):
        reasons.append(Reason(2, f"Reply-To goes to {reply_domain}, not the sender's domain {from_domain}"))

    return_domain = address_domain(email.return_path)
    if return_domain and not aligned(return_domain, from_domain):
        reasons.append(Reason(1, f"Return-Path (bounce) domain {return_domain} differs from From domain {from_domain}"))

    # "PayPal Security <alerts@random-host.ru>" or "support@paypal.com <x@evil.example>"
    for shown in _DOMAIN_RE.findall(email.from_display_name):
        if not aligned(shown, from_domain):
            reasons.append(Reason(3, f"Display name mentions {shown.lower()} but the address is @{from_domain}"))
            break
    return reasons


def _auth_reasons(auth: AuthSummary) -> list[Reason]:
    reasons = []
    if auth.dmarc.result in ("fail", "permerror"):
        reasons.append(Reason(3, f"DMARC {auth.dmarc.result} for {auth.dmarc.domain or 'the From domain'}"))
    if auth.spf.result in ("fail", "permerror"):
        reasons.append(Reason(2, f"SPF {auth.spf.result}"))
    elif auth.spf.result == "softfail":
        reasons.append(Reason(1, "SPF softfail"))
    if auth.dkim.result in ("fail", "permerror"):
        reasons.append(Reason(2, f"DKIM {auth.dkim.result}"))
    if {auth.spf.result, auth.dkim.result, auth.dmarc.result} <= {"none", "missing"}:
        reasons.append(Reason(1, "No SPF, DKIM or DMARC result at all"))

    spf_ok = auth.spf.result == "pass" and auth.spf.aligned
    dkim_ok = auth.dkim.result == "pass" and auth.dkim.aligned
    if auth.dmarc.result in ("none", "missing") and not (spf_ok or dkim_ok) \
            and "pass" in (auth.spf.result, auth.dkim.result):
        reasons.append(Reason(1, "SPF/DKIM passed only for a domain unrelated to the From address"))
    return reasons


def _link_reasons(links: list[ExtractedLink]) -> list[Reason]:
    reasons = []
    for link in links:
        for ind in link.indicators:
            weight = INDICATOR_WEIGHTS.get(ind.code, 0)
            if weight:
                reasons.append(Reason(weight, f"Link {link.host}: {ind.detail}"))
    return reasons


def _attachment_reasons(attachments: list[Attachment]) -> list[Reason]:
    reasons = []
    for att in attachments:
        name = (att.filename or "").lower()
        suffixes = Path(name).suffixes
        if suffixes and suffixes[-1] in RISKY_EXTENSIONS:
            reasons.append(Reason(3, f"Risky attachment type: {att.filename}"))
        if len(suffixes) >= 2 and suffixes[-2] in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"} \
                and suffixes[-1] in RISKY_EXTENSIONS:
            reasons.append(Reason(2, f"Double extension disguises the file type: {att.filename}"))
    return reasons


def _vt_reasons(analysis: Analysis) -> list[Reason]:
    reasons = []
    for report in list(analysis.vt_urls.values()) + list(analysis.vt_files.values()):
        what = "URL " + report.target if report.kind == "url" else "Attachment " + report.target[:16] + "…"
        if report.malicious >= 3:
            reasons.append(Reason(6, f"VirusTotal: {what} flagged malicious by {report.malicious} engines"))
        elif report.malicious >= 1:
            reasons.append(Reason(3, f"VirusTotal: {what} flagged malicious by {report.malicious} engine(s)"))
        elif report.suspicious >= 1:
            reasons.append(Reason(1, f"VirusTotal: {what} flagged suspicious by {report.suspicious} engine(s)"))
    return reasons


def _run_virustotal(analysis: Analysis, client: VirusTotalClient, submit: bool, max_urls: int) -> None:
    # Check the links that already look worst first, so the quota goes where it matters.
    ranked = sorted(analysis.links, key=lambda l: -sum(INDICATOR_WEIGHTS.get(i.code, 0) for i in l.indicators))
    to_check = ranked[:max_urls] if max_urls >= 0 else ranked
    analysis.vt_skipped_urls = len(ranked) - len(to_check)
    try:
        for link in to_check:
            analysis.vt_urls[link.url] = client.lookup_url(link.url, submit=submit)
        for att in analysis.attachments:
            if att.size:
                analysis.vt_files[att.sha256] = client.lookup_file(att.sha256)
        analysis.vt_status = "checked"
    except VirusTotalAuthError as exc:
        analysis.vt_status = f"error: {exc}"


def analyse_email(
    email: ParsedEmail,
    file: str = "",
    vt_client: VirusTotalClient | None = None,
    vt_submit: bool = False,
    vt_max_urls: int = 20,
    trusted_authserv_ids: list[str] | None = None,
) -> Analysis:
    analysis = Analysis(
        file=file,
        email=email,
        auth=analyse_auth(email, trusted_authserv_ids),
        links=extract_links(email),
        attachments=email.attachments,
    )
    if vt_client is not None:
        _run_virustotal(analysis, vt_client, vt_submit, vt_max_urls)

    groups = [
        ("authentication", _auth_reasons(analysis.auth)),
        ("sender", _header_reasons(email)),
        ("links", _link_reasons(analysis.links)),
        ("attachments", _attachment_reasons(analysis.attachments)),
        ("virustotal", _vt_reasons(analysis)),
    ]
    analysis.reasons = []
    for category, reasons in groups:
        for reason in reasons:
            reason.category = category
            analysis.reasons.append(reason)
    analysis.reasons.sort(key=lambda r: -r.points)
    analysis.score = sum(r.points for r in analysis.reasons)
    analysis.likelihood = scam_likelihood(analysis.score)
    if analysis.score >= PHISHING_THRESHOLD:
        analysis.verdict = "likely phishing"
    elif analysis.score >= SUSPICIOUS_THRESHOLD:
        analysis.verdict = "suspicious"
    return analysis


def analyse_file(path: str | Path, **kwargs) -> Analysis:
    return analyse_email(parse_file(path), file=str(path), **kwargs)


__all__ = ["Analysis", "Reason", "analyse_email", "analyse_file"]
