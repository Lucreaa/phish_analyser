"""Pull links out of the plain-text and HTML bodies and flag the usual phishing tricks."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .domains import org_domain
from .parser import ParsedEmail

_URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'`{}|\\^\[\]]+)""")
_TRAILING = ".,;:!?)'\""
_DOMAIN_IN_TEXT = re.compile(r"(?i)(?:https?://)?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63})\b")

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in", "bl.ink",
}
UNCOMMON_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work",
    "rest", "cam", "icu", "monster", "sbs", "cfd", "support", "live",
}

# How much each indicator adds to the email's risk score.
INDICATOR_WEIGHTS = {
    "text_mismatch": 3,
    "ip_host": 2,
    "idn_host": 2,
    "userinfo": 2,
    "shortener": 1,
    "uncommon_tld": 1,
    "plain_http": 0,
}


@dataclass
class LinkIndicator:
    code: str
    detail: str


@dataclass
class ExtractedLink:
    url: str
    host: str
    sources: list[str] = field(default_factory=list)   # "text", "html:a", "html:img", "html:form" ...
    display_text: str = ""
    indicators: list[LinkIndicator] = field(default_factory=list)


class _LinkHTMLParser(HTMLParser):
    _ATTRS = {"a": "href", "area": "href", "img": "src", "form": "action", "iframe": "src", "frame": "src"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, str]] = []  # (url, anchor text, tag)
        self.text: list[str] = []
        self._anchor: tuple[str, list[str]] | None = None

    def _flush_anchor(self) -> None:
        if self._anchor:
            href, parts = self._anchor
            self.links.append((href, " ".join("".join(parts).split()), "a"))
            self._anchor = None

    def handle_starttag(self, tag, attrs):
        attr_name = self._ATTRS.get(tag)
        if not attr_name:
            return
        value = dict(attrs).get(attr_name)
        if not value:
            return
        if tag == "a":
            self._flush_anchor()
            self._anchor = (value.strip(), [])
        else:
            self.links.append((value.strip(), "", tag))

    def handle_endtag(self, tag):
        if tag == "a":
            self._flush_anchor()

    def handle_data(self, data):
        self.text.append(data)
        if self._anchor:
            self._anchor[1].append(data)

    def close(self):
        super().close()
        self._flush_anchor()


def _normalise(url: str, from_text: bool) -> str | None:
    url = url.strip()
    if from_text:  # "visit https://x.com/login." -> drop the sentence punctuation
        url = url.rstrip(_TRAILING)
    lower = url.lower()
    if lower.startswith("//"):
        url = "http:" + url
    elif lower.startswith("www."):
        url = "http://" + url
    elif not lower.startswith(("http://", "https://")):
        return None  # mailto:, tel:, cid:, data:, javascript:, relative links
    try:
        if not urlsplit(url).hostname:
            return None
    except ValueError:
        return None
    return url


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def link_indicators(url: str, display_text: str = "") -> list[LinkIndicator]:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    found: list[LinkIndicator] = []

    try:
        ipaddress.ip_address(host)
        found.append(LinkIndicator("ip_host", f"host is a bare IP address ({host})"))
    except ValueError:
        pass
    if "xn--" in host or not host.isascii():
        found.append(LinkIndicator("idn_host", f"internationalised/punycode host ({host}), possible lookalike"))
    if "@" in parts.netloc:
        found.append(LinkIndicator("userinfo", f"'@' in the address: the real destination is {host}"))
    if org_domain(host) in SHORTENERS or host in SHORTENERS:
        found.append(LinkIndicator("shortener", f"URL shortener ({host}) hides the destination"))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in UNCOMMON_TLDS:
        found.append(LinkIndicator("uncommon_tld", f"TLD .{tld} is common in phishing"))
    if parts.scheme == "http":
        found.append(LinkIndicator("plain_http", "unencrypted http link"))

    if display_text:
        shown = _DOMAIN_IN_TEXT.search(display_text)
        if shown:
            shown_host = shown.group(1).lower()
            if org_domain(shown_host) != org_domain(host):
                found.append(LinkIndicator(
                    "text_mismatch",
                    f"link text shows '{shown_host}' but it points to '{host}'",
                ))
    return found


def extract_links(email: ParsedEmail) -> list[ExtractedLink]:
    by_url: dict[str, ExtractedLink] = {}

    def add(raw: str, source: str, display_text: str = "") -> None:
        url = _normalise(raw, from_text=source in ("text", "html:text"))
        if not url:
            return
        link = by_url.get(url)
        if link is None:
            link = by_url[url] = ExtractedLink(url=url, host=_host(url))
        if source not in link.sources:
            link.sources.append(source)
        if display_text and not link.display_text:
            link.display_text = display_text

    for body in email.text_bodies:
        for match in _URL_RE.finditer(body):
            add(match.group(1), "text")

    for body in email.html_bodies:
        parser = _LinkHTMLParser()
        try:
            parser.feed(body)
            parser.close()
        except Exception:
            pass  # malformed HTML: keep whatever was collected
        for url, text, tag in parser.links:
            add(url, f"html:{tag}", text)
        for match in _URL_RE.finditer(" ".join(parser.text)):
            add(match.group(1), "html:text")

    for link in by_url.values():
        try:
            link.indicators = link_indicators(link.url, link.display_text)
        except ValueError:
            link.indicators = []
    return list(by_url.values())
