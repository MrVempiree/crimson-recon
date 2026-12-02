"""Parsers for locally saved evidence files.

Every parser works on text/bytes already on disk. Nothing here opens a
socket, resolves a name, or contacts a target.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field


@dataclass
class Port:
    portid: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""

    @property
    def banner(self) -> str:
        parts = [p for p in (self.product, self.version, self.extrainfo) if p]
        return " ".join(parts)


@dataclass
class Host:
    address: str
    hostname: str = ""
    status: str = "unknown"
    ports: list[Port] = field(default_factory=list)

    @property
    def open_ports(self) -> list[Port]:
        return [p for p in self.ports if p.state == "open"]


@dataclass
class HeaderSet:
    """Parsed HTTP response headers from a saved text file.

    ``headers`` maps each lower-cased name to *all* of its values, in the
    order seen: duplicate headers used to keep only the last value, which
    hid weak values (a second, permissive CSP behind a strict one) and
    made scoring wrong. :meth:`get` still returns one value (the last,
    as before) for convenience; :meth:`get_all` returns every value and
    is what scoring uses.
    """

    status_line: str
    headers: dict[str, list[str]]

    def get(self, name: str) -> str | None:
        values = self.headers.get(name.lower())
        return values[-1] if values else None

    def get_all(self, name: str) -> list[str]:
        return list(self.headers.get(name.lower(), []))


@dataclass
class DnsRecord:
    name: str
    type: str
    value: str
    ttl: int | None = None


def parse_nmap_xml(text: str) -> list[Host]:
    """Parse nmap XML output (-oX) into a list of Host objects."""
    root = ET.fromstring(text)
    hosts: list[Host] = []
    for host_el in root.iter("host"):
        status_el = host_el.find("status")
        status = status_el.get("state", "unknown") if status_el is not None else "unknown"

        address = ""
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                address = addr_el.get("addr", "")
                break
        if not address:
            first = host_el.find("address")
            address = first.get("addr", "") if first is not None else ""

        hostname = ""
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn = hostnames_el.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        ports: list[Port] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""
                service_el = port_el.find("service")
                service = product = version = extrainfo = ""
                if service_el is not None:
                    service = service_el.get("name", "")
                    product = service_el.get("product", "")
                    version = service_el.get("version", "")
                    extrainfo = service_el.get("extrainfo", "")
                try:
                    portid = int(port_el.get("portid", "0"))
                except ValueError:
                    portid = 0
                ports.append(
                    Port(
                        portid=portid,
                        protocol=port_el.get("protocol", "tcp"),
                        state=state,
                        service=service,
                        product=product,
                        version=version,
                        extrainfo=extrainfo,
                    )
                )
        hosts.append(Host(address=address, hostname=hostname, status=status, ports=ports))
    return hosts


def parse_headers(text: str) -> HeaderSet:
    """Parse a saved HTTP response header block (e.g. from `curl -i` or Burp).

    Accepts text with or without a leading status line. Header names are
    normalised to lowercase; repeated headers keep *all* their values, in
    order (see :class:`HeaderSet`).
    """
    lines = [ln.rstrip("\r\n") for ln in text.strip().splitlines()]
    status_line = ""
    headers: dict[str, list[str]] = {}
    for idx, line in enumerate(lines):
        if not line.strip():
            continue
        if idx == 0 and line.upper().startswith("HTTP/"):
            status_line = line.strip()
            continue
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), []).append(value.strip())
    return HeaderSet(status_line=status_line, headers=headers)


def parse_dns_json(text: str) -> list[DnsRecord]:
    """Parse DNS records from JSON.

    Accepted shapes:
    - a list of {"name", "type", "value", "ttl"?} objects
    - an object with a "records" list in that shape
    - an object mapping record type -> list of values (single unnamed host)
    """
    data = json.loads(text)
    records: list[DnsRecord] = []

    def add(name: str, rtype: str, value: str, ttl: object) -> None:
        ttl_int = ttl if isinstance(ttl, int) else None
        records.append(DnsRecord(name=name, type=rtype.upper(), value=value, ttl=ttl_int))

    if isinstance(data, dict) and isinstance(data.get("records"), list):
        data = data["records"]

    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            add(
                str(item.get("name", "")),
                str(item.get("type", "")),
                str(item.get("value", item.get("data", ""))),
                item.get("ttl"),
            )
    elif isinstance(data, dict):
        for rtype, values in data.items():
            if isinstance(values, list):
                for v in values:
                    add("", str(rtype), str(v), None)
            else:
                add("", str(rtype), str(values), None)
    return records


def hosts_to_dicts(hosts: list[Host]) -> list[dict]:
    out = []
    for host in hosts:
        d = asdict(host)
        out.append(d)
    return out
