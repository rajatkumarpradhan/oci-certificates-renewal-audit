import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from certaudit.cli import EXIT_CLEAN, EXIT_FINDINGS, EXIT_INPUT_ERROR, main

HERE = Path(__file__).resolve().parent.parent
SAMPLE = str(HERE / "samples" / "certificates.json")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def clean_estate():
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(
        {
            "as_of": "2027-01-01",
            "renewal_lead_days": 30,
            "certificates": [
                {
                    "name": "api-tls",
                    "issuer": "Example CA",
                    "not_before": "2026-12-01",
                    "not_after": "2027-06-01",
                    "key_algorithm": "RSA",
                    "key_bits": 2048,
                    "auto_renew": True,
                    "in_use": True,
                    "chain_complete": True,
                }
            ],
        },
        handle,
    )
    handle.close()
    return handle.name


class SampleRunTests(unittest.TestCase):
    def test_the_sample_exits_two_on_high(self):
        code, out, _ = run(SAMPLE, "--fail-on", "high")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("CRT001", out)

    def test_the_sample_exits_zero_without_a_gate(self):
        code, out, _ = run(SAMPLE)
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("7 finding(s)", out)

    def test_the_header_counts_what_is_due(self):
        _, out, _ = run(SAMPLE)
        self.assertIn("1 expired, 1 expiring within 30 days", out)

    def test_the_table_lists_the_unmanaged_certificate(self):
        _, out, _ = run(SAMPLE)
        self.assertIn("no automatic renewal: api-tls", out)

    def test_json_output_parses(self):
        _, out, _ = run(SAMPLE, "--json")
        payload = json.loads(out)
        self.assertEqual(payload["counts"]["high"], 2)
        self.assertEqual(payload["expired"], ["legacy-soap"])

    def test_a_clean_estate_exits_zero_with_a_gate(self):
        code, out, _ = run(clean_estate(), "--fail-on", "low")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("no findings", out)


class ErrorTests(unittest.TestCase):
    def test_a_missing_file_exits_one(self):
        code, _, err = run("/tmp/definitely-not-here-certificates.json")
        self.assertEqual(code, EXIT_INPUT_ERROR)
        self.assertIn("error:", err)

    def test_invalid_json_exits_one(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("{not json")
        handle.close()
        code, _, err = run(handle.name)
        self.assertEqual(code, EXIT_INPUT_ERROR)
        self.assertIn("not valid JSON", err)


if __name__ == "__main__":
    unittest.main()
