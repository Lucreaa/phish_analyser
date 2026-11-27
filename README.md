# PhishAnalyser

A mini project to test core cyber security principles around email phishing.

Triage reported phishing emails from the command line. Give it one or more `.eml` files and it:

- **parses the email**: sender, Reply-To, Return-Path, hops, decoded subject, text/HTML bodies and attachments (with SHA-256 hashes)
- **reads the SPF, DKIM and DMARC results** your mail server recorded in `Authentication-Results` (falling back to `Received-SPF` / ARC), and checks whether the passing domains are *aligned* with the visible From address
- **pulls out every link** from plain text and HTML (`<a>`, `<img>`, `<form action>`, …) and flags lookalike tricks: link text that shows one domain but points to another, bare IP hosts, punycode, `user@host` URLs, shorteners, uncommon TLDs
- **looks up links and attachment hashes on VirusTotal** (API v3)
- adds it all up into a **scam likelihood out of 100** and a verdict: `low risk`, `suspicious` (≥4 points, 44/100) or `likely phishing` (≥8 points, 68/100), listing every reason

It uses only the Python standard library (3.10+), so there's nothing to install.

## Dashboard

```powershell
python -m phishanalyser.web
```

This opens http://127.0.0.1:8765 in your browser. Paste an email (or load an `.eml` file) and press **Analyse email**. You get a gauge from 0 to 100, every warning sign with its points, the SPF/DKIM/DMARC results, a table of links with VirusTotal results, and the attachments.

- It only listens on `127.0.0.1`, so nobody else on the network can reach it, and it rejects requests from other websites.
- Your VirusTotal key stays in Python and is never sent to the page.
- Paste the **original source** with headers (Gmail: ⋮ → *Show original*). With only the body text, the sender checks can't run and the page tells you so.

The 0-100 number is `100 × (1 − e^(−points ÷ 7))`. It climbs quickly for the first few warning signs and gets close to 100, but never reaches it. It's a rule-based confidence, not a statistically calibrated probability.

## Command line

```powershell
$env:VT_API_KEY = "your-virustotal-key"
python -m phishanalyser samples\phish_paypal.eml
python -m phishanalyser C:\reported-phish\ --json > results.json
```

Or `pip install -e .` and run `phishanalyser …`.

| Option | What it does |
| --- | --- |
| `--no-vt` | Skip VirusTotal |
| `--vt-key KEY` | API key (default `$VT_API_KEY`) |
| `--vt-interval 15` | Seconds between VT requests. Free tier allows 4/min; use `0` with a premium key |
| `--vt-max-urls 20` | Max links looked up per email (`-1` = all). The most suspicious links go first |
| `--vt-submit` | Submit URLs VT has never seen for scanning (see privacy note) |
| `--trusted-authserv-id ID` | Only trust `Authentication-Results` from your own server, e.g. `mx.google.com` or `*.outlook.com`. Repeatable |
| `--json` | Machine-readable output |
| `--no-defang` | Print links as-is instead of `hxxps://example[.]com` |
| `--fail-on phishing\|suspicious` | Exit 1 if any email reaches that verdict, for scripts and SOAR playbooks |

## Things to know

**Use the original email with full headers.** Forwarding a phish to the security mailbox replaces its headers with your own. Ask users to use the "Report phishing" button, or attach it as `.eml` ("Forward as attachment" in Outlook). In Gmail: ⋮ → *Download message*.

**Authentication results are only as trustworthy as the header that holds them.** Senders can add fake `Authentication-Results` headers to their own message. The tool uses only the topmost one (the one your server added), warns when there are others, and with `--trusted-authserv-id` ignores everything else. The sample `phish_paypal.eml` contains a forged "all pass" header to demonstrate this.

**The tool doesn't re-run SPF/DKIM itself.** By the time someone reports an email, the sending IP and the DNS records the receiver saw may have changed. The receiving server's verdict is what counts.

**VirusTotal privacy.** Lookups only read existing reports. `--vt-submit` adds the URL to VirusTotal's corpus, where other subscribers can see it. Links in targeted phishing can carry the victim's email address or a session token, so the tool doesn't submit unless you ask.

**Domain alignment** uses a built-in list of common multi-label suffixes (`co.uk`, `com.au`, …) rather than the full Public Suffix List. Good enough for triage, but rare suffixes can be misjudged.

## Development

```powershell
python -m unittest discover -s tests -t .
```

The tests cover header parsing, auth selection (including a forged header), link indicators and the VirusTotal client against a fake transport (throttling, 429 retry, bad key, submit and poll), plus an end-to-end run of the CLI on `samples/`. No network access needed.

## Layout

```
phishanalyser/
  parser.py      .eml -> ParsedEmail (headers, bodies, attachments)
  auth.py        SPF / DKIM / DMARC from Authentication-Results, alignment
  links.py       link extraction + indicators
  virustotal.py  VT v3 client (stdlib urllib, rate limited, cached)
  analyser.py    scoring and verdict
  report.py      text / JSON output
  cli.py         command line
samples/         one phishing and one legitimate email
tests/
```
