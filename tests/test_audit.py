import unittest
from datetime import date
from pathlib import Path

from certaudit.audit import MAX_LIFETIME_DAYS, MIN_EC_BITS, MIN_RSA_BITS, audit
from certaudit.inventory import Certificate, Estate, load_estate

HERE = Path(__file__).resolve().parent.parent
AS_OF = date(2027, 1, 1)


def cert(name="api-tls", not_after="2027-06-01", not_before="2026-06-01", bits=2048, alg="RSA",
         auto=True, in_use=True, chain=True):
    return Certificate(name, "Example CA", date.fromisoformat(not_before), date.fromisoformat(not_after),
                       alg, bits, auto, in_use, chain)


def estate(certificates=None, lead=30):
    return Estate(AS_OF, lead, tuple(certificates if certificates is not None else [cert()]))


def codes(result):
    return sorted({finding.code for finding in result.findings})


class CleanTests(unittest.TestCase):
    def test_a_clean_estate_has_no_findings(self):
        result = audit(estate())
        self.assertEqual(result.findings, ())
        self.assertEqual(result.counts, {"low": 0, "medium": 0, "high": 0})

    def test_nothing_is_unmanaged(self):
        self.assertEqual(audit(estate()).unmanaged, ())

    def test_the_soonest_expiry_is_named(self):
        result = audit(estate([cert("a", "2027-09-01"), cert("b", "2027-03-01")]))
        self.assertEqual(result.soonest, "b")


class ExpiryTests(unittest.TestCase):
    def test_an_expired_certificate_is_high(self):
        result = audit(estate([cert("old", not_after="2026-12-01")]))
        self.assertIn("CRT001", codes(result))
        self.assertEqual([f.severity for f in result.findings if f.code == "CRT001"], ["high"])

    def test_expiring_inside_the_lead_without_renewal_is_high(self):
        result = audit(estate([cert("soon", not_after="2027-01-20", auto=False)]))
        self.assertIn("CRT002", codes(result))

    def test_expiring_inside_the_lead_with_renewal_is_fine(self):
        result = audit(estate([cert("soon", not_after="2027-01-20", auto=True)]))
        self.assertNotIn("CRT002", codes(result))

    def test_expiring_inside_twice_the_lead_without_renewal_is_medium(self):
        result = audit(estate([cert("later", not_after="2027-02-10", auto=False)]))
        self.assertIn("CRT007", codes(result))
        self.assertEqual([f.severity for f in result.findings if f.code == "CRT007"], ["medium"])

    def test_far_away_expiry_without_renewal_is_not_flagged(self):
        result = audit(estate([cert("later", not_before="2026-12-01", not_after="2027-09-01", auto=False)]))
        self.assertEqual(result.findings, ())

    def test_an_expired_certificate_does_not_also_report_the_lead(self):
        result = audit(estate([cert("old", not_after="2026-12-01", auto=False)]))
        self.assertNotIn("CRT002", codes(result))

    def test_unmanaged_lists_the_manual_certificates(self):
        result = audit(estate([cert("a", auto=False), cert("b", auto=True)]))
        self.assertEqual(result.unmanaged, ("a",))

    def test_no_live_certificate_has_no_soonest(self):
        self.assertIsNone(audit(estate([cert("old", not_after="2026-12-01")])).soonest)


class KeyTests(unittest.TestCase):
    def test_a_short_rsa_key_is_medium(self):
        result = audit(estate([cert(bits=1024)]))
        self.assertIn("CRT003", codes(result))

    def test_a_short_ec_key_is_medium(self):
        result = audit(estate([cert(alg="EC", bits=192)]))
        self.assertIn("CRT003", codes(result))

    def test_an_ec_key_at_the_floor_is_fine(self):
        result = audit(estate([cert(alg="EC", bits=MIN_EC_BITS)]))
        self.assertNotIn("CRT003", codes(result))

    def test_the_floors_are_the_documented_ones(self):
        self.assertEqual(MIN_RSA_BITS, 2048)
        self.assertEqual(MIN_EC_BITS, 256)

    def test_an_incomplete_chain_is_medium(self):
        result = audit(estate([cert(chain=False)]))
        self.assertIn("CRT004", codes(result))

    def test_a_long_lifetime_is_low(self):
        result = audit(estate([cert(not_before="2026-01-01", not_after="2028-01-01")]))
        self.assertIn("CRT006", codes(result))
        self.assertEqual([f.severity for f in result.findings if f.code == "CRT006"], ["low"])

    def test_a_short_lifetime_is_fine(self):
        result = audit(estate([cert(not_before="2026-12-01", not_after="2027-06-01")]))
        self.assertNotIn("CRT006", codes(result))

    def test_the_max_lifetime_is_398_days(self):
        self.assertEqual(MAX_LIFETIME_DAYS, 398)

    def test_an_unused_certificate_is_low(self):
        result = audit(estate([cert(in_use=False)]))
        self.assertIn("CRT005", codes(result))


class ReportTests(unittest.TestCase):
    def test_counts_group_the_findings(self):
        result = audit(estate([cert(not_after="2026-12-01")]))
        self.assertEqual(result.counts["high"], 1)

    def test_at_or_above_keeps_the_floor(self):
        result = audit(estate([cert(not_after="2026-12-01")]))
        self.assertTrue(all(f.severity == "high" for f in result.at_or_above("high")))

    def test_findings_are_sorted_by_severity(self):
        result = audit(estate([cert(not_after="2026-12-01", in_use=False, bits=1024)]))
        order = [f.severity for f in result.findings]
        self.assertEqual(order, sorted(order, key=lambda s: {"high": 0, "medium": 1, "low": 2}[s]))

    def test_the_dictionary_carries_the_certificates(self):
        payload = audit(estate()).as_dict()
        self.assertEqual(payload["as_of"], "2027-01-01")
        self.assertEqual(payload["certificates"][0]["name"], "api-tls")
        self.assertEqual(payload["findings"], [])

    def test_the_sample_reports_the_expected_findings(self):
        result = audit(load_estate(HERE / "samples" / "certificates.json"))
        self.assertEqual(codes(result), ["CRT001", "CRT002", "CRT003", "CRT004", "CRT005", "CRT006"])
        self.assertEqual(result.counts, {"low": 3, "medium": 2, "high": 2})


if __name__ == "__main__":
    unittest.main()
