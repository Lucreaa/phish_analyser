"""Read SPF, DKIM and DMARC verdicts from the headers the receiving mail server added.

The tool does not redo the DNS checks itself: by the time an email is reported, the
sender's DNS may have changed and the original SMTP connection details are gone. The
receiving server's Authentication-Results header (RFC 8601) is the record of what it saw.

Anyone can write an Authentication-Results header into a message before sending it, so
only the header added by *your* mail server counts. By default that is the topmost one;
pass trusted authserv-ids (e.g. "mx.google.com", "*.prod.outlook.com") to be strict.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from .domains import address_domain, aligned, normalise_domain
from .parser import ParsedEmail

_COMMENT = re.compile(r"\([^()]*\)")
_METHOD = re.compile(r"([A-Za-z0-9_.-]+)(?:/[0-9]+)?\s*=\s*([A-Za-z]+)(.*)$", re.S)
_PROP = re.compile(r'([A-Za-z0-9_-]+)\.([A-Za-z0-9_.-]+)\s*=\s*("([^"]*)"|[^\s;]+)')
_DKIM_D = re.compile(r"(?:^|;)\s*d\s*=\s*([^;\s]+)", re.I)
_KV = re.compile(r"([A-Za-z0-9_-]+)\s*=\s*(\"[^\"]*\"|[^;\s]+)")


@dataclass
class AuthResult:
    method: str
    result: str
    properties: dict[str, str] = field(default_factory=dict)


@dataclass
class AuthResultsHeader:
    authserv_id: str
    results: list[AuthResult]


@dataclass
class AuthCheck:
    mechanism: str           # "spf" | "dkim" | "dmarc"
    result: str              # pass, fail, softfail, neutral, none, temperror, permerror, missing
    domain: str = ""         # domain the result applies to
    aligned: bool | None = None  # aligned with the From domain (None = not applicable)
    source: str = ""         # which header the result came from


@dataclass
class AuthSummary:
    spf: AuthCheck
    dkim: AuthCheck
    dmarc: AuthCheck
    authserv_id: str = ""
    dkim_signature_domains: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _strip_comments(value: str) -> str:
    previous = None
    while previous != value:
        previous, value = value, _COMMENT.sub(" ", value)
    return value


def _split_semicolons(value: str) -> list[str]:
    parts, current, in_quotes = [], [], False
    for ch in value:
        if ch == '"':
            in_quotes = not in_quotes
        if ch == ";" and not in_quotes:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


def parse_authentication_results(value: str) -> AuthResultsHeader:
    parts = _split_semicolons(_strip_comments(value))
    head = parts[0].split()
    authserv_id = head[0].lower() if head else ""
    results = []
    for segment in parts[1:]:
        segment = segment.strip()
        match = _METHOD.match(segment)
        if not match:
            continue
        props: dict[str, str] = {}
        for prop in _PROP.finditer(match.group(3)):
            key = f"{prop.group(1).lower()}.{prop.group(2).lower()}"
            props.setdefault(key, prop.group(4) if prop.group(4) is not None else prop.group(3))
        results.append(AuthResult(match.group(1).lower(), match.group(2).lower(), props))
    return AuthResultsHeader(authserv_id, results)


def _parse_arc_results(value: str) -> AuthResultsHeader:
    # ARC-Authentication-Results: i=1; mx.example.com; spf=pass ...
    return parse_authentication_results(re.sub(r"^\s*i\s*=\s*\d+\s*;", "", value))


def _id_trusted(authserv_id: str, trusted: list[str]) -> bool:
    return any(fnmatch.fnmatch(authserv_id, pattern.lower()) for pattern in trusted)


def _select_headers(email: ParsedEmail, trusted: list[str] | None, warnings: list[str]):
    parsed = [parse_authentication_results(v) for v in email.get_all("Authentication-Results")]
    source = "Authentication-Results"
    if not parsed:
        arc = email.get_all("ARC-Authentication-Results")
        if arc:
            parsed = [_parse_arc_results(arc[0])]
            source = "ARC-Authentication-Results"
            warnings.append("No Authentication-Results header; fell back to the newest ARC-Authentication-Results.")
    if not parsed:
        return [], source

    if trusted:
        chosen = [h for h in parsed if _id_trusted(h.authserv_id, trusted)]
        if not chosen:
            ids = ", ".join(sorted({h.authserv_id for h in parsed}))
            warnings.append(f"No Authentication-Results from a trusted server (found: {ids}); results ignored.")
        return chosen, source

    ids = {h.authserv_id for h in parsed}
    if len(ids) > 1:
        warnings.append(
            f"Authentication-Results from several servers ({', '.join(sorted(ids))}); using the topmost "
            f"({parsed[0].authserv_id}). Lower ones may be forged by the sender. "
            "Use --trusted-authserv-id to pin your own mail server."
        )
    return [parsed[0]], source


_RESULT_RANK = {"pass": 0, "fail": 1, "softfail": 2, "permerror": 3, "temperror": 4, "neutral": 5,
                "policy": 6, "none": 7}


def _best(results: list[AuthResult]) -> AuthResult | None:
    if not results:
        return None
    return min(results, key=lambda r: _RESULT_RANK.get(r.result, 99))


def analyse_auth(email: ParsedEmail, trusted_authserv_ids: list[str] | None = None) -> AuthSummary:
    warnings: list[str] = []
    headers, source = _select_headers(email, trusted_authserv_ids, warnings)
    results = [r for h in headers for r in h.results]
    from_domain = email.from_domain

    # SPF
    spf_res = _best([r for r in results if r.method == "spf"])
    if spf_res:
        spf_domain = normalise_domain(
            address_domain(spf_res.properties.get("smtp.mailfrom", ""))
            or spf_res.properties.get("smtp.mailfrom", "")
            or spf_res.properties.get("smtp.helo", "")
        )
        spf = AuthCheck("spf", spf_res.result, spf_domain, aligned(spf_domain, from_domain) if spf_domain else None, source)
    else:
        spf = _spf_from_received_spf(email, from_domain)

    # DKIM: several signatures are normal; any aligned pass is what DMARC cares about.
    dkim_results = [r for r in results if r.method == "dkim"]
    passing = [r for r in dkim_results if r.result == "pass"]
    aligned_pass = next((r for r in passing if aligned(r.properties.get("header.d"), from_domain)), None)
    dkim_res = aligned_pass or (passing[0] if passing else _best(dkim_results))
    if dkim_res:
        d = normalise_domain(dkim_res.properties.get("header.d") or address_domain(dkim_res.properties.get("header.i", "")))
        dkim = AuthCheck("dkim", dkim_res.result, d, aligned(d, from_domain) if d else None, source)
    else:
        dkim = AuthCheck("dkim", "missing", source="")

    # DMARC
    dmarc_res = _best([r for r in results if r.method == "dmarc"])
    if dmarc_res:
        dmarc_domain = normalise_domain(dmarc_res.properties.get("header.from", from_domain))
        dmarc = AuthCheck("dmarc", dmarc_res.result, dmarc_domain, None, source)
    else:
        dmarc = AuthCheck("dmarc", "missing", from_domain, None, "")

    signature_domains = []
    for sig in email.get_all("DKIM-Signature"):
        match = _DKIM_D.search(sig)
        if match:
            signature_domains.append(normalise_domain(match.group(1)))
    if dkim.result == "missing" and signature_domains:
        warnings.append("Message carries a DKIM-Signature but no server recorded a DKIM result.")

    if not headers and spf.result == "missing":
        warnings.append("No authentication results found. Was the email exported with full headers?")

    return AuthSummary(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        authserv_id=headers[0].authserv_id if headers else "",
        dkim_signature_domains=signature_domains,
        warnings=warnings,
    )


def _spf_from_received_spf(email: ParsedEmail, from_domain: str) -> AuthCheck:
    value = email.get("Received-SPF")
    if not value:
        return AuthCheck("spf", "missing")
    stripped = _strip_comments(value).strip()
    result = stripped.split()[0].lower() if stripped else "none"
    kv = {k.lower(): v.strip('"') for k, v in _KV.findall(stripped)}
    domain = address_domain(kv.get("envelope-from", "")) or normalise_domain(kv.get("envelope-from", ""))
    return AuthCheck("spf", result, domain, aligned(domain, from_domain) if domain else None, "Received-SPF")
