# 🩸 crimson-recon

**Offline attack-surface review for red teamers — turn evidence you already collected into a prioritised exposure summary. Zero network calls. Zero scanning.**

> ⚠️ **Authorized use only.** crimson-recon analyses evidence files collected during engagements you are authorized to perform (your own lab, a signed scope, a bug-bounty program that permits it). It never contacts a target: no sockets, no DNS lookups, no requests. What you do with its output is your responsibility.

## What it does

During an engagement you end up with scattered evidence: an nmap XML file here, a saved header block there, a DNS dump somewhere else. crimson-recon reads those local files and produces one prioritised report:

- **nmap XML parser** — hosts, open ports, services, products and versions from `-oX` output
- **Headers analyser** — flags missing security headers (HSTS, CSP, X-Frame-Options, …) and version disclosure in saved response headers
- **DNS checks** — SPF/DMARC presence and dangerous SPF `+all` in saved DNS JSON
- **Transparent scoring** — every rule is a plain, inspectable check with additive points and severity bands (info → critical); risky services (Telnet, exposed databases, RDP, SMB, …) score highest
- **Reports** — JSON for tooling, Markdown for humans, each finding with a remediation note

## Install

Requires Python 3.11+. No third-party dependencies.

```bash
git clone https://github.com/MrVempiree/crimson-recon.git
cd crimson-recon
pip install -e .
```

## Usage

```bash
# Full review from all three evidence types
crimson-recon \
  --nmap examples/nmap-sample.xml \
  --headers examples/headers-sample.txt \
  --dns examples/dns-sample.json \
  --target lab-web.example \
  --domain example.test

# JSON output
crimson-recon --nmap scan.xml --format json

# Write report files to a directory
crimson-recon --nmap scan.xml --headers headers.txt --format both --out reports/
```

Evidence flags (`--nmap`, `--headers`, `--dns`) are repeatable, so multi-host engagements merge into one report. Run `crimson-recon --help` for all options.

### Evidence formats

| Flag | Format | How you get it |
|------|--------|----------------|
| `--nmap` | nmap XML (`-oX`) | `nmap -oX scan.xml <in-scope targets>` during your authorized engagement |
| `--headers` | Raw HTTP response header text | `curl -i`, Burp Suite, or browser dev tools — saved to a file |
| `--dns` | JSON list of `{"name","type","value","ttl"}` records | Your DNS tooling's export, saved to a file |

Synthetic samples live in [`examples/`](examples/) — no real host was scanned to produce them.

## How scoring works

Points are additive and every rule is visible in [`src/crimson_recon/scoring.py`](src/crimson_recon/scoring.py):

- Risky exposed services: Telnet 40, Redis/MongoDB/RDP/VNC 25, databases/SMB/Elasticsearch 20, … Banner disclosure 2. A plain open port with no risky service and no banner scores 0 (reported once, together, as info) — ten ordinary ports no longer reach "low" on their own.
- Missing security headers: HSTS/CSP 15, X-Frame-Options 10, others 5. Present headers are scored on their **values**, not just their presence: HSTS `max-age=0` scores 15 like a missing header, a short max-age 8, missing `includeSubDomains` 5; a CSP with `'unsafe-inline'`/`'unsafe-eval'` or wildcards scores up to 15; `X-Content-Type-Options` must be `nosniff`; `Referrer-Policy: unsafe-url` scores 5 (last value wins). Duplicate headers are all scored — a weak second value cannot hide behind a strict first one.
- DNS: SPF `+all` 30, missing SPF or DMARC 15 each
- Bands: ≥80 critical, ≥50 high, ≥25 medium, ≥10 low, else info

It is a triage aid, not a verdict — confirm every finding against the live scope before reporting it.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — © Lavish Gangwar. See [LICENSE](LICENSE).
