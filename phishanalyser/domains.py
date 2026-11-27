"""Small domain helpers shared by the auth and link checks."""

from __future__ import annotations

from email.utils import parseaddr

# Approximation of the Public Suffix List for the multi-label suffixes seen most often.
# Good enough for alignment checks; swap in `tldextract` if you need exact answers.
_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "nhs.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp",
    "co.za", "org.za",
    "com.br", "com.mx", "com.ar", "com.co",
    "co.in", "net.in", "org.in",
    "com.cn", "com.hk", "com.sg", "com.my", "com.tr", "com.tw",
    "co.kr", "or.kr", "co.il", "co.id", "co.th",
}


def normalise_domain(domain: str | None) -> str:
    return (domain or "").strip().strip(".").lower()


def org_domain(domain: str | None) -> str:
    """Return the organisational (registrable) domain, e.g. mail.paypal.co.uk -> paypal.co.uk."""
    d = normalise_domain(domain)
    labels = d.split(".")
    if len(labels) <= 2:
        return d
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def aligned(domain_a: str | None, domain_b: str | None) -> bool:
    """DMARC-style relaxed alignment: same organisational domain."""
    a, b = org_domain(domain_a), org_domain(domain_b)
    return bool(a) and a == b


def address_domain(value: str | None) -> str:
    """Domain part of an address header value, e.g. 'Bob <bob@x.com>' -> 'x.com'."""
    _, addr = parseaddr(value or "")
    if "@" not in addr:
        return ""
    return normalise_domain(addr.rsplit("@", 1)[1].rstrip(">"))
