import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from certaudit.inventory import Certificate, Estate, InventoryError, load_estate

HERE = Path(__file__).resolve().parent.parent


def write(payload):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(payload, handle)
    handle.close()
    return handle.name


def base():
    return {
        "as_of": "2027-01-01",
        "renewal_lead_days": 30,
        "certificates": [
            {
                "name": "api-tls",
                "issuer": "Example CA",
                "not_before": "2026-04-01",
                "not_after": "2027-06-01",
                "key_algorithm": "RSA",
                "key_bits": 2048,
                "auto_renew": True,
                "in_use": True,
                "chain_complete": True,
            }
        ],
    }


class SampleTests(unittest.TestCase):
    def test_reads_the_sample(self):
        estate = load_estate(HERE / "samples" / "certificates.json")
        self.assertEqual(len(estate.certificates), 5)
        self.assertEqual(estate.renewal_lead_days, 30)

    def test_lookup_finds_and_misses(self):
        estate = load_estate(HERE / "samples" / "certificates.json")
        self.assertEqual(estate.certificate("api-tls").key_bits, 2048)
        self.assertIsNone(estate.certificate("nothing"))

    def test_expired_and_expiring_are_split(self):
        estate = load_estate(HERE / "samples" / "certificates.json")
        self.assertEqual([item.name for item in estate.expired], ["legacy-soap"])
        self.assertEqual([item.name for item in estate.expiring], ["api-tls"])

    def test_defaults_are_read(self):
        payload = base()
        del payload["renewal_lead_days"]
        payload["certificates"][0].pop("issuer")
        payload["certificates"][0].pop("chain_complete")
        estate = load_estate(write(payload))
        self.assertEqual(estate.renewal_lead_days, 30)
        self.assertEqual(estate.certificates[0].issuer, "unknown")
        self.assertTrue(estate.certificates[0].chain_complete)

    def test_today_is_used_when_no_date_is_given(self):
        payload = base()
        del payload["as_of"]
        self.assertEqual(load_estate(write(payload), today=date(2027, 1, 3)).as_of, date(2027, 1, 3))

    def test_the_estate_is_a_record(self):
        self.assertIsInstance(load_estate(write(base())), Estate)
        self.assertIsInstance(load_estate(write(base())).certificates[0], Certificate)


class DerivedTests(unittest.TestCase):
    def test_days_left_is_the_gap(self):
        estate = load_estate(write(base()))
        self.assertEqual(estate.certificates[0].days_left(date(2027, 1, 1)), 151)

    def test_lifetime_is_the_window(self):
        estate = load_estate(write(base()))
        self.assertEqual(estate.certificates[0].lifetime_days(), 426)

    def test_a_certificate_ending_today_is_expired(self):
        certificate = load_estate(write(base())).certificates[0]
        self.assertTrue(certificate.expired(certificate.not_after))


class RefusalTests(unittest.TestCase):
    def assert_refused(self, payload, fragment):
        with self.assertRaises(InventoryError) as caught:
            load_estate(write(payload))
        self.assertIn(fragment, str(caught.exception))

    def test_a_missing_certificate_list_is_refused(self):
        payload = base()
        del payload["certificates"]
        self.assert_refused(payload, "certificates")

    def test_an_empty_certificate_list_is_refused(self):
        payload = base()
        payload["certificates"] = []
        self.assert_refused(payload, "non-empty certificates")

    def test_a_duplicate_certificate_is_refused(self):
        payload = base()
        payload["certificates"].append(dict(payload["certificates"][0]))
        self.assert_refused(payload, "appears twice")

    def test_an_expiry_before_the_start_is_refused(self):
        payload = base()
        payload["certificates"][0]["not_after"] = "2026-01-01"
        self.assert_refused(payload, "expires before it starts")

    def test_a_bad_date_is_refused(self):
        payload = base()
        payload["certificates"][0]["not_after"] = "1 June 2027"
        self.assert_refused(payload, "is not a date")

    def test_a_zero_key_size_is_refused(self):
        payload = base()
        payload["certificates"][0]["key_bits"] = 0
        self.assert_refused(payload, "at least 1")

    def test_a_fractional_key_size_is_refused(self):
        payload = base()
        payload["certificates"][0]["key_bits"] = 2048.5
        self.assert_refused(payload, "whole number")

    def test_a_text_flag_is_refused(self):
        payload = base()
        payload["certificates"][0]["auto_renew"] = "yes"
        self.assert_refused(payload, "true or false")

    def test_a_lead_above_a_year_is_refused(self):
        payload = base()
        payload["renewal_lead_days"] = 400
        self.assert_refused(payload, "not a lead time")

    def test_a_zero_lead_is_refused(self):
        payload = base()
        payload["renewal_lead_days"] = 0
        self.assert_refused(payload, "at least 1")

    def test_a_blank_name_is_refused(self):
        payload = base()
        payload["certificates"][0]["name"] = " "
        self.assert_refused(payload, "non-empty string")

    def test_a_certificate_that_is_not_an_object_is_refused(self):
        payload = base()
        payload["certificates"] = ["api-tls"]
        self.assert_refused(payload, "must be a JSON object")

    def test_a_top_level_list_is_refused(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("[]")
        handle.close()
        with self.assertRaises(InventoryError):
            load_estate(handle.name)

    def test_invalid_json_is_refused(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("{not json")
        handle.close()
        with self.assertRaises(InventoryError):
            load_estate(handle.name)

    def test_a_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_estate("/tmp/definitely-not-here-certificates.json")


if __name__ == "__main__":
    unittest.main()
