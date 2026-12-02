import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from crimson_recon.cli import main
from crimson_recon.report import build_report, render_json, render_markdown
from crimson_recon.scoring import Finding

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def sample_findings():
    return [
        Finding("info", 2, "banner disclosed", "detail a", "fix a", "nmap"),
        Finding("high", 40, "telnet exposed", "detail b", "fix b", "nmap"),
    ]


class TestReport(unittest.TestCase):
    def test_findings_prioritised_and_scored(self):
        report = build_report(sample_findings(), ["a.xml"])
        self.assertEqual(report["exposure_score"], 42)
        self.assertEqual(report["findings"][0]["title"], "telnet exposed")
        self.assertEqual(report["severity_counts"]["high"], 1)

    def test_json_round_trip(self):
        report = build_report(sample_findings(), [])
        parsed = json.loads(render_json(report))
        self.assertEqual(parsed["tool"], "crimson-recon")
        self.assertIn("Authorized use only", parsed["authorized_use"])

    def test_markdown_contains_remediation(self):
        md = render_markdown(build_report(sample_findings(), ["a.xml"]))
        self.assertIn("## Prioritised findings", md)
        self.assertIn("**Remediation:** fix b", md)
        self.assertIn("`a.xml`", md)

    def test_empty_report(self):
        md = render_markdown(build_report([], []))
        self.assertIn("No findings", md)


class TestCli(unittest.TestCase):
    def test_cli_markdown_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([
                "--nmap", str(EXAMPLES / "nmap-sample.xml"),
                "--headers", str(EXAMPLES / "headers-sample.txt"),
                "--dns", str(EXAMPLES / "dns-sample.json"),
            ])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("exposure summary", out)
        self.assertIn("telnet", out)

    def test_cli_json_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--dns", str(EXAMPLES / "dns-sample.json"), "--format", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertGreater(parsed["exposure_score"], 0)

    def test_cli_writes_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = main([
                "--nmap", str(EXAMPLES / "nmap-sample.xml"),
                "--format", "both",
                "--out", tmp,
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((Path(tmp) / "crimson-recon-report.md").exists())
            self.assertTrue((Path(tmp) / "crimson-recon-report.json").exists())

    def test_cli_missing_file_returns_error(self):
        rc = main(["--nmap", "/nonexistent/evidence.xml"])
        self.assertEqual(rc, 1)

    def test_cli_requires_evidence(self):
        with self.assertRaises(SystemExit):
            main([])

    def test_module_entry_point(self):
        # python -m crimson_recon must work (the package ships __main__.py).
        import runpy
        import sys

        saved_argv = sys.argv
        sys.argv = ["crimson-recon", "--help"]
        try:
            with self.assertRaises(SystemExit) as ctx:
                runpy.run_module("crimson_recon", run_name="__main__")
            self.assertEqual(ctx.exception.code, 0)
        finally:
            sys.argv = saved_argv


if __name__ == "__main__":
    unittest.main()
