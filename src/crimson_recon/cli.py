"""Command-line interface for crimson-recon.

Reads evidence files from disk only. There is no network code in this
package: no sockets, no DNS resolution, no HTTP requests.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .parsers import parse_dns_json, parse_headers, parse_nmap_xml
from .report import AUTHORIZED_USE_NOTE, build_report, render_json, render_markdown
from .scoring import Finding, score_dns, score_headers, score_host


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crimson-recon",
        description=(
            "Offline attack-surface review: turn locally saved evidence files "
            "(nmap XML, HTTP headers, DNS JSON) into a prioritised exposure "
            "summary with remediation notes. Makes zero network calls and "
            "performs no scanning."
        ),
        epilog=AUTHORIZED_USE_NOTE,
    )
    parser.add_argument("--version", action="version", version=f"crimson-recon {__version__}")
    parser.add_argument("--nmap", metavar="FILE", action="append", default=[],
                        help="nmap XML output file (-oX) to analyse; repeatable")
    parser.add_argument("--headers", metavar="FILE", action="append", default=[],
                        help="saved HTTP response headers text file; repeatable")
    parser.add_argument("--dns", metavar="FILE", action="append", default=[],
                        help="DNS records JSON file; repeatable")
    parser.add_argument("--target", default="web target",
                        help="label used for header findings (default: 'web target')")
    parser.add_argument("--domain", default="domain",
                        help="label used for DNS findings (default: 'domain')")
    parser.add_argument("--format", choices=["markdown", "json", "both"], default="markdown",
                        help="report format (default: markdown)")
    parser.add_argument("--out", metavar="DIR",
                        help="write report file(s) into this directory instead of stdout")
    return parser


def collect_findings(args: argparse.Namespace) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    evidence: list[str] = []
    for path in args.nmap:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        evidence.append(path)
        for host in parse_nmap_xml(text):
            findings.extend(score_host(host))
    for path in args.headers:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        evidence.append(path)
        findings.extend(score_headers(parse_headers(text), target=args.target))
    for path in args.dns:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        evidence.append(path)
        findings.extend(score_dns(parse_dns_json(text), domain=args.domain))
    return findings, evidence


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.nmap or args.headers or args.dns):
        parser.error("supply at least one evidence file: --nmap, --headers, or --dns")

    try:
        findings, evidence = collect_findings(args)
    except (OSError, ValueError) as exc:
        print(f"crimson-recon: could not read evidence: {exc}", file=sys.stderr)
        return 1

    report = build_report(findings, evidence)

    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        if args.format in ("markdown", "both"):
            (out_dir / "crimson-recon-report.md").write_text(render_markdown(report), encoding="utf-8")
        if args.format in ("json", "both"):
            (out_dir / "crimson-recon-report.json").write_text(render_json(report), encoding="utf-8")
        print(f"crimson-recon: wrote report to {out_dir} "
              f"(score {report['exposure_score']}, {report['exposure_band']})")
    else:
        if args.format == "json":
            sys.stdout.write(render_json(report))
        elif args.format == "both":
            sys.stdout.write(render_markdown(report))
            sys.stdout.write("\n")
            sys.stdout.write(render_json(report))
        else:
            sys.stdout.write(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
