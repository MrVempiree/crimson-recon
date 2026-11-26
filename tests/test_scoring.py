import unittest
from pathlib import Path

from crimson_recon.parsers import parse_dns_json, parse_headers, parse_nmap_xml
from crimson_recon.scoring import (
    band_for,
    prioritise,
    score_dns,
    score_headers,
    score_host,
    total_score,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestBands(unittest.TestCase):
    def test_band_thresholds(self):
        self.assertEqual(band_for(0), "info")
        self.assertEqual(band_for(10), "low")
        self.assertEqual(band_for(25), "medium")
        self.assertEqual(band_for(50), "high")
        self.assertEqual(band_for(80), "critical")


class TestHostScoring(unittest.TestCase):
    def setUp(self):
        self.hosts = parse_nmap_xml((EXAMPLES / "nmap-sample.xml").read_text())

    def test_telnet_is_top_finding(self):
        findings = prioritise(score_host(self.hosts[0]))
        self.assertIn("telnet", findings[0].title)
        self.assertEqual(findings[0].points, 40)

    def test_database_and_redis_flagged(self):
        findings = score_host(self.hosts[1])
        titles = " ".join(f.title for f in findings)
        self.assertIn("mysql", titles)
        self.assertIn("redis", titles)
        self.assertEqual(total_score(findings), 45)

    def test_closed_ports_ignored(self):
        findings = score_host(self.hosts[0])
        self.assertNotIn("443", " ".join(f.title for f in findings))


class TestHeaderScoring(unittest.TestCase):
    def test_missing_headers_flagged(self):
        hs = parse_headers((EXAMPLES / "headers-sample.txt").read_text())
        findings = score_headers(hs, target="lab-web.example")
        titles = " ".join(f.title for f in findings)
        self.assertIn("strict-transport-security", titles)
        self.assertIn("content-security-policy", titles)
        # nosniff is present in the sample, so it must not be flagged
        self.assertNotIn("x-content-type-options", titles)

    def test_server_version_flagged(self):
        hs = parse_headers((EXAMPLES / "headers-sample.txt").read_text())
        findings = score_headers(hs)
        self.assertTrue(any("Server header" in f.title for f in findings))

    def test_csp_frame_ancestors_satisfies_frame_options(self):
        hs = parse_headers(
            "HTTP/1.1 200 OK\nContent-Security-Policy: frame-ancestors 'none'\n"
        )
        findings = score_headers(hs)
        self.assertFalse(any("x-frame-options" in f.title for f in findings))

    def test_fully_hardened_headers_score_zero(self):
        hs = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Strict-Transport-Security: max-age=31536000\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\n"
            "X-Content-Type-Options: nosniff\n"
            "Referrer-Policy: no-referrer\n"
            "Permissions-Policy: geolocation=()\n"
            "Server: nginx\n"
        )
        self.assertEqual(score_headers(hs), [])


class TestDnsScoring(unittest.TestCase):
    def test_spf_plus_all_and_missing_dmarc(self):
        records = parse_dns_json((EXAMPLES / "dns-sample.json").read_text())
        findings = score_dns(records, domain="example.test")
        titles = " ".join(f.title for f in findings)
        self.assertIn("+all", titles)
        self.assertIn("DMARC", titles)
        # SPF exists, so the "no SPF" finding must not fire
        self.assertNotIn("no SPF", titles)

    def test_no_spf_no_dmarc(self):
        records = parse_dns_json('[{"name": "x.test", "type": "A", "value": "192.0.2.1"}]')
        findings = score_dns(records, domain="x.test")
        self.assertEqual(len(findings), 2)

    def test_healthy_dns_scores_zero(self):
        records = parse_dns_json(
            '[{"name": "x.test", "type": "TXT", "value": "v=spf1 mx -all"},'
            ' {"name": "_dmarc.x.test", "type": "TXT", "value": "v=DMARC1; p=reject"}]'
        )
        self.assertEqual(score_dns(records, domain="x.test"), [])


if __name__ == "__main__":
    unittest.main()
