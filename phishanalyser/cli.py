"""Command-line entry point: `phishanalyser suspicious.eml` or `python -m phishanalyser ...`."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .analyser import analyse_file
from .report import render_json, render_text
from .virustotal import VirusTotalAuthError, VirusTotalClient


def _collect(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            files.extend(sorted(p.rglob("*.eml")))
        else:
            files.append(p)
    return files


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="phishanalyser",
        description="Analyse .eml files for phishing: SPF/DKIM/DMARC results, sender spoofing, "
                    "suspicious links and attachments, with optional VirusTotal lookups.",
    )
    ap.add_argument("paths", nargs="+", help=".eml files or folders containing them")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a text report")
    ap.add_argument("--no-vt", action="store_true", help="skip VirusTotal even if an API key is set")
    ap.add_argument("--vt-key", help="VirusTotal API key (default: $VT_API_KEY)")
    ap.add_argument("--vt-submit", action="store_true",
                    help="submit URLs VirusTotal has never seen. This makes them visible to other VT users; "
                         "avoid for links that may carry tokens or personal data")
    ap.add_argument("--vt-interval", type=float, default=15.0,
                    help="seconds between VT requests (default 15 = free tier's 4/min; use 0 for premium)")
    ap.add_argument("--vt-max-urls", type=int, default=20,
                    help="max links to look up per email (default 20; -1 = all)")
    ap.add_argument("--trusted-authserv-id", action="append", default=[], metavar="ID",
                    help="only trust Authentication-Results from this server, e.g. mx.google.com or "
                         "'*.outlook.com' (repeatable)")
    ap.add_argument("--no-defang", action="store_true", help="show links as-is instead of hxxp://x[.]com")
    ap.add_argument("--fail-on", choices=["suspicious", "phishing"],
                    help="exit with status 1 if any email reaches this verdict (for scripts/SOAR)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Phishing subjects love emoji; don't crash on a Windows cp1252 console.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    files = _collect(args.paths)
    if not files:
        print("No .eml files found.", file=sys.stderr)
        return 2

    client = None
    key = args.vt_key or os.environ.get("VT_API_KEY", "")
    if not args.no_vt:
        if key:
            client = VirusTotalClient(key, min_interval=args.vt_interval)
        else:
            print("Note: VT_API_KEY not set, skipping VirusTotal lookups.", file=sys.stderr)

    analyses = []
    for path in files:
        if not path.is_file():
            print(f"Skipping {path}: not a file", file=sys.stderr)
            continue
        try:
            analysis = analyse_file(
                path,
                vt_client=client,
                vt_submit=args.vt_submit,
                vt_max_urls=args.vt_max_urls,
                trusted_authserv_ids=args.trusted_authserv_id or None,
            )
        except VirusTotalAuthError as exc:
            print(f"VirusTotal error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"Could not read {path}: {exc}", file=sys.stderr)
            continue
        analyses.append(analysis)
        if not args.json:
            print(render_text(analysis, defang=not args.no_defang))
        if analysis.vt_status.startswith("error") and client is not None:
            print(f"VirusTotal disabled for the rest of the run: {analysis.vt_status}", file=sys.stderr)
            client = None

    if args.json:
        print(render_json(analyses))

    if args.fail_on:
        hits = {"phishing": {"likely phishing"}, "suspicious": {"likely phishing", "suspicious"}}[args.fail_on]
        if any(a.verdict in hits for a in analyses):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
