"""Transparent exposure scoring.

Every rule is a plain, inspectable check over already-collected evidence.
Scores are additive points; severity bands are derived from the total.
No rule performs any network activity.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .parsers import DnsRecord, HeaderSet, Host

# service name -> (points, note, remediation)
RISKY_SERVICES: dict[str, tuple[int, str, str]] = {
    "telnet": (40, "Telnet sends credentials in clear text.", "Disable Telnet; use SSH instead."),
    "ftp": (25, "FTP sends credentials and data in clear text.", "Replace FTP with SFTP/FTPS or disable it."),
    "microsoft-ds": (20, "SMB exposed — a classic lateral-movement and ransomware vector.", "Restrict SMB to trusted networks; patch and disable SMBv1."),
    "netbios-ssn": (15, "NetBIOS session service exposed.", "Block NetBIOS at the perimeter; use DNS instead of NetBIOS name services."),
    "ms-wbt-server": (25, "RDP exposed to the network.", "Put RDP behind a VPN/gateway with MFA; restrict source IPs."),
    "vnc": (25, "VNC remote desktop exposed.", "Tunnel VNC over SSH/VPN and enforce strong authentication."),
    "mysql": (20, "Database port exposed.", "Bind the database to localhost/private interfaces and firewall the port."),
    "postgresql": (20, "Database port exposed.", "Bind the database to localhost/private interfaces and firewall the port."),
    "mongodb": (25, "MongoDB exposed — historically often left unauthenticated.", "Enable authentication and restrict network access to application hosts."),
    "redis": (25, "Redis exposed — often unauthenticated by default.", "Require AUTH, bind to private interfaces, and firewall the port."),
    "elasticsearch": (20, "Elasticsearch exposed.", "Enable security features and restrict access to trusted clients."),
    "snmp": (15, "SNMP exposed; community strings may leak configuration.", "Use SNMPv3 with authPriv and restrict by ACL."),
    "ldap": (10, "LDAP exposed; directory data may be enumerable.", "Require LDAPS/bind authentication and restrict access."),
    "smtp": (5, "SMTP service present — verify it is not an open relay.", "Confirm relay restrictions and enable SPF/DKIM/DMARC."),
}

BANDS = [(80, "critical"), (50, "high"), (25, "medium"), (10, "low"), (0, "info")]


@dataclass
class Finding:
    severity: str
    points: int
    title: str
    detail: str
    remediation: str
    source: str  # "nmap" | "headers" | "dns"


def band_for(points: int) -> str:
    """Band for a total exposure score."""
    for threshold, name in BANDS:
        if points >= threshold:
            return name
    return "info"


def severity_for(points: int) -> str:
    """Severity label for a single finding, from its own points."""
    if points >= 50:
        return "critical"
    if points >= 30:
        return "high"
    if points >= 15:
        return "medium"
    if points >= 5:
        return "low"
    return "info"


def score_host(host: Host) -> list[Finding]:
    findings: list[Finding] = []
    label = host.hostname or host.address or "host"
    benign: list[Port] = []
    for port in host.open_ports:
        svc = port.service.lower()
        if svc in RISKY_SERVICES:
            points, note, fix = RISKY_SERVICES[svc]
            findings.append(
                Finding(
                    severity=severity_for(points),
                    points=points,
                    title=f"{label}: {svc} exposed on {port.portid}/{port.protocol}",
                    detail=note + (f" Banner: {port.banner}." if port.banner else ""),
                    remediation=fix,
                    source="nmap",
                )
            )
        elif port.banner:
            findings.append(
                Finding(
                    severity="info",
                    points=2,
                    title=f"{label}: service banner disclosed on {port.portid}/{port.protocol}",
                    detail=f"{svc or 'unknown'} banner reveals: {port.banner}. Version disclosure helps attackers pick exploits.",
                    remediation="Suppress version banners where the service allows it, and keep the service patched.",
                    source="nmap",
                )
            )
        else:
            # A plain open port with no risky service and no banner is not
            # evidence of exposure by itself: the old code added >=1 point
            # per port, so ten ordinary ports (e.g. a web server's usual
            # set) scored "low" with nothing actually wrong. Benign ports
            # are reported once, together, for 0 points.
            benign.append(port)
    if benign:
        ports = ", ".join(f"{p.portid}/{p.protocol}" for p in benign)
        findings.append(
            Finding(
                severity="info",
                points=0,
                title=f"{label}: {len(benign)} open port(s) with no risky service or banner ({ports})",
                detail="Open ports with no risky-service rule matched and no version banner. Confirm each one is required.",
                remediation="Close or firewall any port that is not required for the service's purpose.",
                source="nmap",
            )
        )
    return findings


def _hsts_max_age(value: str) -> int | None:
    match = re.search(r"max-age\s*=\s*\"?(\d+)\"?", value, re.IGNORECASE)
    return int(match.group(1)) if match else None


def _csp_directives(values: list[str]) -> dict[str, list[str]]:
    """CSP directives across *all* values: browsers enforce every CSP
    header, so a weak source in any one of them weakens the policy."""
    directives: dict[str, list[str]] = {}
    for value in values:
        for part in value.split(";"):
            tokens = part.strip().split()
            if not tokens:
                continue
            directives.setdefault(tokens[0].lower(), []).extend(
                t.lower() for t in tokens[1:]
            )
    return directives


def _csp_frame_ancestors_restrictive(values: list[str]) -> bool:
    """True when any CSP value's frame-ancestors blocks framing: browsers
    enforce all policies, so the most restrictive one wins."""
    directives = _csp_directives(values)
    for source in directives.get("frame-ancestors", []):
        if source in ("'none'", "'self'"):
            return True
    return False


def score_headers(header_set: HeaderSet, target: str = "web target") -> list[Finding]:
    findings: list[Finding] = []

    # --- Strict-Transport-Security: score the value, not the presence.
    # max-age=0 is no enforcement at all (as bad as missing); a short
    # max-age is partial; missing includeSubDomains is a smaller gap.
    hsts_values = header_set.get_all("strict-transport-security")
    if not hsts_values:
        findings.append(
            Finding(
                severity=severity_for(15),
                points=15,
                title=f"{target}: missing strict-transport-security header",
                detail="The saved response headers do not include strict-transport-security.",
                remediation="Add Strict-Transport-Security to force HTTPS.",
                source="headers",
            )
        )
    else:
        ages = [_hsts_max_age(v) for v in hsts_values]
        if any(a is None or a == 0 for a in ages):
            findings.append(
                Finding(
                    severity=severity_for(15),
                    points=15,
                    title=f"{target}: Strict-Transport-Security present but max-age is missing or 0",
                    detail="max-age=0 (or no max-age) means browsers will not enforce HTTPS at all.",
                    remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    source="headers",
                )
            )
        elif any(a < 31536000 for a in ages if a is not None):
            findings.append(
                Finding(
                    severity="low",
                    points=8,
                    title=f"{target}: Strict-Transport-Security max-age is short ({min(a for a in ages if a is not None)}s)",
                    detail="A max-age under one year lets the protection lapse quickly for returning visitors.",
                    remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    source="headers",
                )
            )
        elif not any("includesubdomains" in v.lower() for v in hsts_values):
            findings.append(
                Finding(
                    severity="low",
                    points=5,
                    title=f"{target}: Strict-Transport-Security lacks includeSubDomains",
                    detail="Without includeSubDomains, subdomains can still be reached over plain HTTP.",
                    remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                    source="headers",
                )
            )

    # --- Content-Security-Policy: score the directives, not the presence.
    # 'unsafe-inline' or a wildcard in script-src/default-src largely
    # defeats XSS protection, so a present-but-weak CSP must not score
    # full marks. Points are capped at the missing-header value (15).
    csp_values = header_set.get_all("content-security-policy")
    if not csp_values:
        findings.append(
            Finding(
                severity=severity_for(15),
                points=15,
                title=f"{target}: missing content-security-policy header",
                detail="The saved response headers do not include content-security-policy.",
                remediation="Add a Content-Security-Policy to limit injection impact.",
                source="headers",
            )
        )
    else:
        directives = _csp_directives(csp_values)
        issues: list[str] = []
        points = 0
        script_sources = directives.get("script-src", directives.get("default-src", []))
        if "'unsafe-inline'" in script_sources:
            issues.append("'unsafe-inline' in script-src/default-src allows inline scripts")
            points += 10
        if "'unsafe-eval'" in script_sources:
            issues.append("'unsafe-eval' in script-src/default-src allows eval()")
            points += 5
        wildcard_in = [
            name
            for name, sources in directives.items()
            if "*" in sources or any(s.startswith("*.") for s in sources)
        ]
        if wildcard_in:
            issues.append(f"wildcard source (*) in {', '.join(wildcard_in)} lets content load from anywhere")
            points += 8
        if "default-src" not in directives and "script-src" not in directives:
            issues.append("no default-src or script-src directive, so scripts are unrestricted by default")
            points += 8
        if issues:
            points = min(points, 15)
            findings.append(
                Finding(
                    severity=severity_for(points),
                    points=points,
                    title=f"{target}: Content-Security-Policy is present but weakened",
                    detail="; ".join(issues) + ".",
                    remediation="Tighten the policy: default-src 'self', no 'unsafe-inline'/'unsafe-eval', no wildcards.",
                    source="headers",
                )
            )

    # --- X-Content-Type-Options: only "nosniff" counts.
    xcto_values = header_set.get_all("x-content-type-options")
    if not xcto_values:
        findings.append(
            Finding(
                severity=severity_for(5),
                points=5,
                title=f"{target}: missing x-content-type-options header",
                detail="The saved response headers do not include x-content-type-options.",
                remediation="Add X-Content-Type-Options: nosniff.",
                source="headers",
            )
        )
    elif not any(v.strip().lower() == "nosniff" for v in xcto_values):
        findings.append(
            Finding(
                severity=severity_for(5),
                points=5,
                title=f"{target}: X-Content-Type-Options is not nosniff",
                detail=f"Value(s) {xcto_values} do not include nosniff, so browsers may MIME-sniff responses.",
                remediation="Add X-Content-Type-Options: nosniff.",
                source="headers",
            )
        )

    # --- X-Frame-Options: satisfied by a restrictive CSP frame-ancestors.
    # Otherwise the first value is what browsers honour.
    if not _csp_frame_ancestors_restrictive(csp_values):
        xfo_values = header_set.get_all("x-frame-options")
        if not xfo_values:
            findings.append(
                Finding(
                    severity=severity_for(10),
                    points=10,
                    title=f"{target}: missing x-frame-options header",
                    detail="The saved response headers do not include x-frame-options, and no CSP frame-ancestors restricts framing.",
                    remediation="Add X-Frame-Options or CSP frame-ancestors to prevent clickjacking.",
                    source="headers",
                )
            )
        elif xfo_values[0].strip().upper() not in ("DENY", "SAMEORIGIN"):
            findings.append(
                Finding(
                    severity=severity_for(10),
                    points=10,
                    title=f"{target}: X-Frame-Options value does not restrict framing",
                    detail=f"Value {xfo_values[0]!r} is not DENY or SAMEORIGIN (ALLOW-FROM is obsolete).",
                    remediation="Add X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
                    source="headers",
                )
            )

    # --- Referrer-Policy: the last value wins in browsers, so score it.
    referrer_values = header_set.get_all("referrer-policy")
    if not referrer_values:
        findings.append(
            Finding(
                severity=severity_for(5),
                points=5,
                title=f"{target}: missing referrer-policy header",
                detail="The saved response headers do not include referrer-policy.",
                remediation="Add a Referrer-Policy to limit referrer leakage.",
                source="headers",
            )
        )
    else:
        winning = referrer_values[-1].lower().split(",")[-1].strip()
        if winning == "unsafe-url":
            findings.append(
                Finding(
                    severity=severity_for(5),
                    points=5,
                    title=f"{target}: Referrer-Policy is unsafe-url",
                    detail="unsafe-url sends the full URL — including paths and query strings that may contain tokens — to every origin.",
                    remediation="Set Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
                    source="headers",
                )
            )

    # --- Permissions-Policy: present but allowing * is barely better than missing.
    pp_values = header_set.get_all("permissions-policy")
    if not pp_values:
        findings.append(
            Finding(
                severity=severity_for(5),
                points=5,
                title=f"{target}: missing permissions-policy header",
                detail="The saved response headers do not include permissions-policy.",
                remediation="Add a Permissions-Policy to disable unused browser features.",
                source="headers",
            )
        )
    elif any("=*" in v.replace(" ", "") or "=(*" in v.replace(" ", "") for v in pp_values):
        findings.append(
            Finding(
                severity="info",
                points=3,
                title=f"{target}: Permissions-Policy allows a feature for all origins (*)",
                detail="At least one feature is allowed for every origin, which gives embedded third parties broad access.",
                remediation="Scope each feature to 'self' or () instead of *.",
                source="headers",
            )
        )

    for server in header_set.get_all("server"):
        if server and any(ch.isdigit() for ch in server):
            findings.append(
                Finding(
                    severity="info",
                    points=2,
                    title=f"{target}: Server header discloses version ({server})",
                    detail="Version disclosure in the Server header helps attackers pick exploits.",
                    remediation="Remove or genericise the Server header and keep the stack patched.",
                    source="headers",
                )
            )
            break
    return findings


def score_dns(records: list[DnsRecord], domain: str = "domain") -> list[Finding]:
    findings: list[Finding] = []
    types = {r.type for r in records}
    txt_values = " ".join(r.value.lower() for r in records if r.type == "TXT")
    if records and "v=spf1" not in txt_values:
        findings.append(
            Finding(
                severity="medium",
                points=15,
                title=f"{domain}: no SPF record in saved DNS evidence",
                detail="Without SPF, other hosts can spoof mail from this domain more easily.",
                remediation="Publish an SPF TXT record listing authorised senders, ending in -all.",
                source="dns",
            )
        )
    names = " ".join(r.name.lower() for r in records)
    if records and "_dmarc" not in names and "v=dmarc1" not in txt_values:
        findings.append(
            Finding(
                severity="medium",
                points=15,
                title=f"{domain}: no DMARC record in saved DNS evidence",
                detail="Without DMARC, spoofed mail is harder for receivers to reject and report.",
                remediation="Publish a _dmarc TXT record (start with p=none for monitoring, then tighten).",
                source="dns",
            )
        )
    if "MX" in types and "v=spf1" in txt_values and "+all" in txt_values:
        findings.append(
            Finding(
                severity="high",
                points=30,
                title=f"{domain}: SPF record ends in +all (allows anyone to send)",
                detail="An SPF +all mechanism authorises every host on the internet to send mail as this domain.",
                remediation="Replace +all with -all and list only legitimate senders.",
                source="dns",
            )
        )
    return findings


def prioritise(findings: list[Finding]) -> list[Finding]:
    """Highest points first; ties broken by title for deterministic output."""
    return sorted(findings, key=lambda f: (-f.points, f.title))


def total_score(findings: list[Finding]) -> int:
    return sum(f.points for f in findings)
