import unittest
from pathlib import Path

from crimson_recon.parsers import parse_dns_json, parse_headers, parse_nmap_xml

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestNmapParser(unittest.TestCase):
    def setUp(self):
        self.hosts = parse_nmap_xml((EXAMPLES / "nmap-sample.xml").read_text())

    def test_two_hosts_parsed(self):
        self.assertEqual(len(self.hosts), 2)

    def test_host_fields(self):
        web = self.hosts[0]
        self.assertEqual(web.address, "192.0.2.10")
        self.assertEqual(web.hostname, "lab-web.example")
        self.assertEqual(web.status, "up")

    def test_open_ports_excludes_closed(self):
        web = self.hosts[0]
        open_ids = [p.portid for p in web.open_ports]
        self.assertEqual(open_ids, [22, 23, 80])

    def test_service_banner(self):
        ssh = self.hosts[0].ports[0]
        self.assertEqual(ssh.service, "ssh")
        self.assertEqual(ssh.banner, "OpenSSH 8.9p1")

    def test_empty_run(self):
        self.assertEqual(parse_nmap_xml("<nmaprun></nmaprun>"), [])


class TestHeadersParser(unittest.TestCase):
    def test_status_line_and_headers(self):
        hs = parse_headers((EXAMPLES / "headers-sample.txt").read_text())
        self.assertEqual(hs.status_line, "HTTP/1.1 200 OK")
        self.assertEqual(hs.get("server"), "Apache/2.4.49 (Ubuntu)")
        self.assertEqual(hs.get("X-Content-Type-Options"), "nosniff")

    def test_missing_header_returns_none(self):
        hs = parse_headers("HTTP/1.1 200 OK\nContent-Type: text/html\n")
        self.assertIsNone(hs.get("content-security-policy"))

    def test_no_status_line(self):
        hs = parse_headers("Server: nginx\nX-Test: 1\n")
        self.assertEqual(hs.status_line, "")
        self.assertEqual(hs.get("x-test"), "1")

    def test_duplicate_headers_keep_all_values(self):
        # Regression: duplicates kept only the last value, hiding weak
        # ones from scoring.
        hs = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Content-Security-Policy: default-src 'self'\n"
            "Content-Security-Policy: default-src * 'unsafe-inline'\n"
            "Server: nginx\n"
            "Server: Apache/2.4.49\n"
        )
        self.assertEqual(
            hs.get_all("content-security-policy"),
            ["default-src 'self'", "default-src * 'unsafe-inline'"],
        )
        self.assertEqual(hs.get_all("server"), ["nginx", "Apache/2.4.49"])
        self.assertEqual(hs.get("server"), "Apache/2.4.49")  # last, as before


class TestDnsParser(unittest.TestCase):
    def test_records_shape(self):
        records = parse_dns_json((EXAMPLES / "dns-sample.json").read_text())
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0].type, "A")
        self.assertEqual(records[0].ttl, 300)

    def test_type_mapping_shape(self):
        records = parse_dns_json('{"A": ["192.0.2.1"], "TXT": ["v=spf1 -all"]}')
        types = sorted(r.type for r in records)
        self.assertEqual(types, ["A", "TXT"])

    def test_list_shape(self):
        records = parse_dns_json('[{"name": "x.test", "type": "mx", "value": "10 mail.x.test"}]')
        self.assertEqual(records[0].type, "MX")
        self.assertIsNone(records[0].ttl)


if __name__ == "__main__":
    unittest.main()
