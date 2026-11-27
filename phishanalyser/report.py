"""Render an Analysis as a readable text report or as JSON."""

from __future__ import annotations

import json
from dataclasses import asdict

from .analyser import Analysis
from .auth import AuthCheck


def _defang(url: str) -> str:
    """Make a URL non-clickable for pasting into tickets/chat: https://x.com -> hxxps://x[.]com"""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def _auth_line(check: AuthCheck) -> str:
    line = f"  {check.mechanism.upper():<6} {check.result.upper():<10}"
    if check.domain:
        line += f" domain={check.domain}"
    if check.aligned is not None:
        line += "  (aligned with From)" if check.aligned else "  (NOT aligned with From)"
    if check.source:
        line += f"  [{check.source}]"
    return line


def render_text(a: Analysis, defang: bool = True) -> str:
    fmt = _defang if defang else (lambda u: u)
    e = a.email
    out = []
    bar = "=" * 72
    out += [bar, f"File:        {a.file}", bar]
    out += [
        f"Subject:     {e.subject}",
        f"From:        {e.from_header}",
        f"Reply-To:    {e.reply_to or '-'}",
        f"Return-Path: {e.return_path or '-'}",
        f"Date:        {e.date or '-'}",
        f"Message-ID:  {e.message_id or '-'}",
        f"Hops:        {len(e.received)} Received header(s)",
        "",
        f"VERDICT:     {a.verdict.upper()}  (scam likelihood {a.likelihood}/100, {a.score} points)",
    ]
    for r in a.reasons:
        out.append(f"  +{r.points:<2} {r.text}")
    if not a.reasons:
        out.append("  No warning signs found.")

    out += ["", f"Authentication{' (server: ' + a.auth.authserv_id + ')' if a.auth.authserv_id else ''}:"]
    out += [_auth_line(a.auth.spf), _auth_line(a.auth.dkim), _auth_line(a.auth.dmarc)]
    if a.auth.dkim_signature_domains:
        out.append(f"  DKIM-Signature d= {', '.join(a.auth.dkim_signature_domains)}")
    for w in a.auth.warnings:
        out.append(f"  ! {w}")

    out += ["", f"Links ({len(a.links)}):"]
    for link in a.links:
        out.append(f"  - {fmt(link.url)}")
        if link.display_text:
            out.append(f"      text: {link.display_text[:100]}")
        for ind in link.indicators:
            out.append(f"      ! {ind.detail}")
        vt = a.vt_urls.get(link.url)
        if vt:
            out.append(f"      VirusTotal: {_vt_summary(vt)}")
    if not a.links:
        out.append("  none")

    out += ["", f"Attachments ({len(a.attachments)}):"]
    for att in a.attachments:
        out.append(f"  - {att.filename or '(unnamed)'}  {att.content_type}  {att.size} bytes")
        out.append(f"      sha256: {att.sha256}")
        vt = a.vt_files.get(att.sha256)
        if vt:
            out.append(f"      VirusTotal: {_vt_summary(vt)}")
    if not a.attachments:
        out.append("  none")

    out += ["", f"VirusTotal: {a.vt_status}"]
    if a.vt_skipped_urls:
        out.append(f"  {a.vt_skipped_urls} link(s) not checked (raise --vt-max-urls to include them)")
    out.append("")
    return "\n".join(out)


def _vt_summary(vt) -> str:
    if vt.error:
        return f"error ({vt.error})"
    if not vt.found:
        return "no report (never scanned; use --vt-submit to scan)"
    text = f"{vt.malicious} malicious, {vt.suspicious} suspicious / {vt.engines} engines"
    if vt.last_analysis_date:
        text += f", last scanned {vt.last_analysis_date}"
    if vt.permalink:
        text += f"  {vt.permalink}"
    return text


def to_dict(a: Analysis) -> dict:
    data = asdict(a)
    email = data.pop("email")
    data["email"] = {k: v for k, v in email.items() if k not in ("headers", "text_bodies", "html_bodies", "attachments")}
    for report in list(data["vt_urls"].values()) + list(data["vt_files"].values()):
        report["engines"] = report["malicious"] + report["suspicious"] + report["harmless"] + report["undetected"]
    return data


def render_json(analyses: list[Analysis]) -> str:
    return json.dumps([to_dict(a) for a in analyses], indent=2, ensure_ascii=False)
