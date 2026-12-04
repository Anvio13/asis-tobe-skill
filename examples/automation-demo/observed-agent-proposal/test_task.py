"""Synthetic, offline regression checks for the candidate validator."""

import pathlib
import subprocess
import sys
import unittest


CANDIDATE = pathlib.Path(__file__).with_name("task.py")


class CandidateTests(unittest.TestCase):
    def check_input(self, document, expected_code, expected_stderr):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(CANDIDATE)],
            input=document,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, expected_code)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, expected_stderr)

    def test_zero_regression(self):
        self.check_input('{"quantity": 0, "test_id": "TEST-001"}', 0, "")

    def test_nonnegative_json_integers(self):
        cases = ['{"quantity": -0}', '{"quantity": 1}',
                 '{"quantity": 12345678901234567890}',
                 '{"quantity": ' + '9' * 5000 + '}']
        for document in cases:
            with self.subTest(document=document[:80]):
                self.check_input(document, 0, "")

    def test_invalid_quantity_values(self):
        cases = [
            '{"quantity": -1}', '{"quantity": -42}',
            '{"quantity": true}', '{"quantity": false}',
            '{"quantity": 0.0}', '{"quantity": 1.0}',
            '{"quantity": 0.5}', '{"quantity": 1e0}',
            '{"quantity": "0"}', '{"quantity": null}',
            '{"quantity": []}', '{"quantity": {}}', '{}',
        ]
        for document in cases:
            with self.subTest(document=document):
                self.check_input(document, 2, "INVALID_QUANTITY\n")

    def test_non_object_documents(self):
        for document in ['[]', 'null', 'true', '0', '"TEST"']:
            with self.subTest(document=document):
                self.check_input(document, 2, "INVALID_QUANTITY\n")

    def test_invalid_json(self):
        for document in ['', '{', '{"quantity": 1} extra', '{"quantity": +1}']:
            with self.subTest(document=document):
                self.check_input(document, 2, "INVALID_JSON\n")


if __name__ == "__main__":
    unittest.main()
