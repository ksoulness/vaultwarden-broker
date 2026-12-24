"""Scrubber tests: every known encoding of a secret is removed."""

from __future__ import annotations

import base64
import json
import sys
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vaultbroker.inject.scrub import (  # noqa: E402
    MIN_SCRUB_LEN,
    REDACTED,
    Scrubber,
    build_variants,
    scrub_text,
)

# A secret with URL-special, JSON-special and Base64-relevant characters.
SECRET = 's3cr3t"va\\lue+/=a&b%zz'


class VariantTests(unittest.TestCase):
    def test_all_four_families_are_present(self) -> None:
        variants = build_variants([SECRET])
        self.assertIn(SECRET, variants)
        self.assertIn(urllib.parse.quote(SECRET, safe=""), variants)
        self.assertIn(urllib.parse.quote_plus(SECRET, safe=""), variants)
        self.assertIn(base64.b64encode(SECRET.encode()).decode(), variants)
        self.assertIn(base64.urlsafe_b64encode(SECRET.encode()).decode(), variants)
        self.assertIn(json.dumps(SECRET)[1:-1], variants)

    def test_variants_are_deduplicated_and_sorted_longest_first(self) -> None:
        variants = build_variants([SECRET, SECRET])
        self.assertEqual(len(variants), len(set(variants)))
        self.assertEqual(variants, sorted(variants, key=len, reverse=True))

    def test_secrets_shorter_than_the_minimum_are_not_scrubbed(self) -> None:
        self.assertEqual(build_variants(["abc"]), [])
        self.assertGreaterEqual(MIN_SCRUB_LEN, 8)

    def test_empty_input_is_safe(self) -> None:
        self.assertEqual(build_variants([""]), [])
        self.assertEqual(scrub_text("hello", []), "hello")


class ScrubberTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scrubber = Scrubber([SECRET])

    def test_raw_variant(self) -> None:
        self.assertEqual(self.scrubber.scrub(f"value={SECRET} end"), f"value={REDACTED} end")

    def test_url_quoted_variant(self) -> None:
        quoted = urllib.parse.quote(SECRET, safe="")
        self.assertEqual(self.scrubber.scrub(f"url={quoted}"), f"url={REDACTED}")

    def test_url_quote_plus_variant(self) -> None:
        quoted = urllib.parse.quote_plus(SECRET, safe="")
        self.assertEqual(self.scrubber.scrub(f"q={quoted}"), f"q={REDACTED}")

    def test_base64_variant(self) -> None:
        encoded = base64.b64encode(SECRET.encode()).decode()
        self.assertNotIn(encoded, self.scrubber.scrub(f"b64={encoded}"))

    def test_base64_without_padding(self) -> None:
        encoded = base64.b64encode(SECRET.encode()).decode().rstrip("=")
        self.assertNotIn(encoded, self.scrubber.scrub(f"b64={encoded}"))

    def test_base64_urlsafe_variant(self) -> None:
        encoded = base64.urlsafe_b64encode(SECRET.encode()).decode()
        self.assertNotIn(encoded, self.scrubber.scrub(f"b64u={encoded}"))

    def test_json_escaped_variant(self) -> None:
        escaped = json.dumps(SECRET)[1:-1]
        self.assertEqual(self.scrubber.scrub('{"t": "' + escaped + '"}'), '{"t": "' + REDACTED + '"}')

    def test_redaction_counter_is_incremented(self) -> None:
        self.scrubber.scrub(SECRET)
        self.assertGreaterEqual(self.scrubber.redactions, 1)

    def test_longest_variant_wins(self) -> None:
        short = "AAAAAAAAAAAA"
        long = "AAAAAAAAAAAA-with-suffix"
        out = Scrubber([short, long]).scrub(long)
        self.assertEqual(out, REDACTED)

    def test_multiple_secrets(self) -> None:
        other = "another-secret-value-0001"
        scrubber = Scrubber([SECRET, other])
        out = scrubber.scrub(f"{SECRET} and {other}")
        self.assertEqual(out, f"{REDACTED} and {REDACTED}")

    def test_none_and_empty(self) -> None:
        self.assertEqual(self.scrubber.scrub(None), "")
        self.assertEqual(self.scrubber.scrub(""), "")

    def test_bytes_helper(self) -> None:
        self.assertEqual(self.scrubber.scrub_bytes(SECRET.encode()), REDACTED)


if __name__ == "__main__":
    unittest.main()
