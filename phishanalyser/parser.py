"""Parse an .eml file into the pieces the analyser needs."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

from .domains import address_domain

_FOLD = re.compile(r"\r?\n[ \t]+")


@dataclass
class Attachment:
    filename: str | None
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    headers: list[tuple[str, str]]
    subject: str
    from_header: str
    from_display_name: str
    from_address: str
    from_domain: str
    reply_to: str
    return_path: str
    message_id: str
    date: str
    received: list[str]
    text_bodies: list[str] = field(default_factory=list)
    html_bodies: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    def get_all(self, name: str) -> list[str]:
        """All values of a header, top (most recent) first, unfolded."""
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]

    def get(self, name: str) -> str:
        values = self.get_all(name)
        return values[0] if values else ""


def _unfold(value: str) -> str:
    return _FOLD.sub(" ", value).strip()


def _decode(value: str) -> str:
    """Decode RFC 2047 encoded words (=?utf-8?b?...?=) for display."""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def _part_text(part: Message) -> str:
    try:
        return part.get_content()  # type: ignore[attr-defined]
    except Exception:
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")


def parse_bytes(data: bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    headers = [(k, _unfold(str(v))) for k, v in msg.raw_items()]

    def first(name: str) -> str:
        lname = name.lower()
        return next((v for k, v in headers if k.lower() == lname), "")

    from_raw = first("From")
    display_name, _ = parseaddr(_decode(from_raw))
    _, from_addr = parseaddr(from_raw)

    parsed = ParsedEmail(
        headers=headers,
        subject=_decode(first("Subject")),
        from_header=_decode(from_raw),
        from_display_name=display_name,
        from_address=from_addr.lower(),
        from_domain=address_domain(from_raw),
        reply_to=_decode(first("Reply-To")),
        return_path=first("Return-Path"),
        message_id=first("Message-ID"),
        date=first("Date"),
        received=[v for k, v in headers if k.lower() == "received"],
    )

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            parsed.attachments.append(
                Attachment(
                    filename=_decode(filename) if filename else None,
                    content_type=ctype,
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
        elif ctype == "text/plain":
            parsed.text_bodies.append(_part_text(part))
        elif ctype == "text/html":
            parsed.html_bodies.append(_part_text(part))

    return parsed


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())
