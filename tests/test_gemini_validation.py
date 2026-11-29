import json
import unittest

from conftest import ROOT  # noqa: F401
from core.pipeline import parse_gemini_classification

VALID = {"WEB-EXPLOITATION", "CRYPTOGRAPHY", "MISC", "UNCATEGORIZED"}
IDS = {"a1", "a2", "a3"}


class TestGeminiValidation(unittest.TestCase):
    def test_valid_json(self):
        raw = json.dumps([{"id": "a1", "category": "CRYPTOGRAPHY"},
                          {"id": "a2", "category": "UNCATEGORIZED"}])
        assignments, inconclusive, errors = parse_gemini_classification(raw, IDS, VALID)
        self.assertEqual(assignments, {"a1": "CRYPTOGRAPHY"})
        self.assertEqual(inconclusive, ["a2"])
        self.assertEqual(errors, [])

    def test_fenced_json(self):
        raw = "```json\n" + json.dumps([{"id": "a1", "category": "WEB-EXPLOITATION"}]) + "\n```"
        assignments, _, errors = parse_gemini_classification(raw, IDS, VALID)
        self.assertEqual(assignments, {"a1": "WEB-EXPLOITATION"})
        self.assertEqual(errors, [])

    def test_dict_wrapper(self):
        raw = json.dumps({"items": [{"id": "a1", "category": "MISC"}]})
        assignments, _, _ = parse_gemini_classification(raw, IDS, VALID)
        self.assertEqual(assignments, {"a1": "MISC"})

    def test_unknown_id_rejected(self):
        raw = json.dumps([{"id": "zz", "category": "CRYPTOGRAPHY"},
                          {"id": "a1", "category": "CRYPTOGRAPHY"}])
        assignments, _, errors = parse_gemini_classification(raw, IDS, VALID)
        self.assertEqual(assignments, {"a1": "CRYPTOGRAPHY"})
        self.assertTrue(any("unknown id" in e for e in errors))

    def test_invalid_category_rejected(self):
        raw = json.dumps([{"id": "a1", "category": "PWN"}])
        assignments, _, errors = parse_gemini_classification(raw, IDS, VALID)
        self.assertEqual(assignments, {})
        self.assertTrue(errors)

    def test_missing_id_rejected(self):
        raw = json.dumps([{"category": "CRYPTOGRAPHY"}])
        assignments, _, errors = parse_gemini_classification(raw, IDS, VALID)
        self.assertEqual(assignments, {})
        self.assertTrue(errors)

    def test_duplicate_id_rejected(self):
        raw = json.dumps([{"id": "a1", "category": "CRYPTOGRAPHY"},
                          {"id": "a1", "category": "MISC"}])
        assignments, _, errors = parse_gemini_classification(raw, IDS, VALID)
        self.assertEqual(assignments, {"a1": "CRYPTOGRAPHY"})
        self.assertTrue(any("duplicate" in e for e in errors))

    def test_malformed_and_empty(self):
        for raw in ["not json at all", "", None, "[]", "{}"]:
            assignments, inconclusive, errors = parse_gemini_classification(raw, IDS, VALID)
            if raw in ("[]",):
                self.assertEqual(assignments, {})
            else:
                self.assertTrue(errors or assignments == {})

    def test_non_list_rejected(self):
        assignments, _, errors = parse_gemini_classification('{"a": 1}', IDS, VALID)
        self.assertEqual(assignments, {})
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
