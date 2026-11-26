"""Transparent exposure scoring.

Every rule is a plain, inspectable check over already-collected evidence.
Scores are additive points; severity bands are derived from the total.
No rule performs any network activity.
"""

from __future__ import annotations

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

SECURITY_HEADERS: dict[str, tuple[int, str]] = {
    "strict-transport-security": (15, "Add Strict-Transport-Security to force HTTPS."),
    "content-security-policy": (15, "Add a Content-Security-Policy to limit injection impact."),
    "x-content-type-options": (5, "Add X-Content-Type-Options: nosniff."),
    "x-frame-options": (10, "Add X-Frame-Options or CSP frame-ancestors to prevent clickjacking."),
    "referrer-policy": (5, "Add a Referrer-Policy to limit referrer leakage."),
    "permissions-policy": (5, "Add a Permissions-Policy to disable unused browser features."),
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
            findings.append(
                Finding(
                    severity="info",
                    points=1,
                    title=f"{label}: open port {port.portid}/{port.protocol} ({svc or 'unknown'})",
                    detail="Open port with no risky-service rule matched. Confirm it is required.",
                    remediation="Close or firewall any port that is not required for the service's purpose.",
                    source="nmap",
                )
            )
    return findings


def score_headers(header_set: HeaderSet, target: str = "web target") -> list[Finding]:
    findings: list[Finding] = []
    for name, (points, fix) in SECURITY_HEADERS.items():
        # X-Frame-Options is satisfied by a CSP frame-ancestors directive.
        if name == "x-frame-options":
            csp = header_set.get("content-security-policy") or ""
            if "frame-ancestors" in csp:
                continue
        if header_set.get(name) is None:
            findings.append(
                Finding(
                    severity=severity_for(points),
                    points=points,
                    title=f"{target}: missing {name} header",
                    detail=f"The saved response headers do not include {name}.",
                    remediation=fix,
                    source="headers",
                )
            )
    server = header_set.get("server")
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
