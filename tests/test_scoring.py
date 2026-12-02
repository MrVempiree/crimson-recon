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

    def test_ten_benign_ports_score_zero_not_low(self):
        # Regression: every open port added >=1 point, so ten ordinary
        # ports reached the "low" band with nothing actually wrong.
        from crimson_recon.parsers import Host, Port

        ports = [
            Port(portid=8000 + i, protocol="tcp", state="open", service="http-alt")
            for i in range(10)
        ]
        host = Host(address="192.0.2.99", hostname="plain.example", ports=ports)
        findings = score_host(host)
        self.assertEqual(total_score(findings), 0)
        self.assertEqual(band_for(total_score(findings)), "info")
        self.assertEqual(len(findings), 1)  # one aggregate note, 0 points
        self.assertEqual(findings[0].points, 0)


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
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\n"
            "X-Content-Type-Options: nosniff\n"
            "Referrer-Policy: no-referrer\n"
            "Permissions-Policy: geolocation=()\n"
            "Server: nginx\n"
        )
        self.assertEqual(score_headers(hs), [])

    def test_hsts_max_age_zero_scores_like_missing(self):
        # Presence-only scoring gave max-age=0 full marks. It is no
        # enforcement at all, so it scores the missing-header 15.
        hs = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Strict-Transport-Security: max-age=0\n"
            "Content-Security-Policy: default-src 'self'\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: no-referrer\n"
            "Permissions-Policy: geolocation=()\n"
        )
        findings = score_headers(hs)
        hsts = [f for f in findings if "Strict-Transport-Security" in f.title]
        self.assertEqual(len(hsts), 1)
        self.assertEqual(hsts[0].points, 15)

    def test_hsts_short_max_age_scores_partial(self):
        hs = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Strict-Transport-Security: max-age=86400; includeSubDomains\n"
            "Content-Security-Policy: default-src 'self'\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: no-referrer\n"
            "Permissions-Policy: geolocation=()\n"
        )
        findings = score_headers(hs)
        hsts = [f for f in findings if "Strict-Transport-Security" in f.title]
        self.assertEqual(len(hsts), 1)
        self.assertEqual(hsts[0].points, 8)

    def test_csp_unsafe_inline_is_flagged_not_full_marks(self):
        hs = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: no-referrer\n"
            "Permissions-Policy: geolocation=()\n"
        )
        findings = score_headers(hs)
        csp = [f for f in findings if "Content-Security-Policy" in f.title]
        self.assertEqual(len(csp), 1)
        self.assertGreater(csp[0].points, 0)
        self.assertIn("unsafe-inline", csp[0].detail)

    def test_duplicate_headers_all_values_are_scored(self):
        # A strict first CSP must not hide a permissive second one, and a
        # sound first HSTS must not hide a max-age=0 second one.
        hs = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "Strict-Transport-Security: max-age=0\n"
            "Content-Security-Policy: default-src 'self'\n"
            "Content-Security-Policy: default-src * 'unsafe-inline'\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: no-referrer\n"
            "Permissions-Policy: geolocation=()\n"
        )
        findings = score_headers(hs)
        self.assertTrue(any("Strict-Transport-Security" in f.title for f in findings))
        self.assertTrue(any("Content-Security-Policy" in f.title for f in findings))

    def test_referrer_policy_last_value_wins(self):
        # "unsafe-url, strict-origin" is fine: the last policy wins in
        # browsers. "strict-origin, unsafe-url" is not.
        good = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "Content-Security-Policy: default-src 'self'\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: unsafe-url, strict-origin\n"
            "Permissions-Policy: geolocation=()\n"
        )
        self.assertFalse(any("Referrer-Policy" in f.title for f in score_headers(good)))
        bad = parse_headers(
            "HTTP/1.1 200 OK\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "Content-Security-Policy: default-src 'self'\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: strict-origin, unsafe-url\n"
            "Permissions-Policy: geolocation=()\n"
        )
        self.assertTrue(any("Referrer-Policy" in f.title for f in score_headers(bad)))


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
