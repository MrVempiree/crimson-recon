"""Report generation (JSON + Markdown) from scored findings."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .scoring import Finding, band_for, prioritise, total_score

AUTHORIZED_USE_NOTE = (
    "Authorized use only: crimson-recon analyses evidence files collected "
    "during engagements you are authorized to perform. It performs no "
    "scanning and makes no network calls."
)


def build_report(findings: list[Finding], evidence: list[str]) -> dict:
    ordered = prioritise(findings)
    total = total_score(ordered)
    counts: dict[str, int] = {}
    for f in ordered:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "tool": "crimson-recon",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "authorized_use": AUTHORIZED_USE_NOTE,
        "evidence_files": evidence,
        "exposure_score": total,
        "exposure_band": band_for(total),
        "severity_counts": counts,
        "findings": [asdict(f) for f in ordered],
    }


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2) + "\n"


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    lines.append("# crimson-recon — exposure summary")
    lines.append("")
    lines.append(f"> {report['authorized_use']}")
    lines.append("")
    lines.append(f"- **Exposure score:** {report['exposure_score']} ({report['exposure_band']})")
    lines.append(f"- **Generated:** {report['generated_at']}")
    if report["evidence_files"]:
        lines.append("- **Evidence files:** " + ", ".join(f"`{e}`" for e in report["evidence_files"]))
    lines.append("")
    if not report["findings"]:
        lines.append("No findings. The supplied evidence matched no exposure rules.")
        lines.append("")
        return "\n".join(lines)

    lines.append("## Prioritised findings")
    lines.append("")
    lines.append("| # | Severity | Points | Finding | Source |")
    lines.append("|---|----------|--------|---------|--------|")
    for i, f in enumerate(report["findings"], start=1):
        title = f["title"].replace("|", "\\|")
        lines.append(f"| {i} | {f['severity']} | {f['points']} | {title} | {f['source']} |")
    lines.append("")
    lines.append("## Details and remediation")
    lines.append("")
    for i, f in enumerate(report["findings"], start=1):
        lines.append(f"### {i}. {f['title']} [{f['severity']}, {f['points']} pts]")
        lines.append("")
        lines.append(f["detail"])
        lines.append("")
        lines.append(f"**Remediation:** {f['remediation']}")
        lines.append("")
    return "\n".join(lines)
