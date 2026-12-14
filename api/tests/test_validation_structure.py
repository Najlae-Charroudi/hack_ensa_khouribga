"""Tests du premier contrôle d'ingestion, sans base ni services externes."""

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.domain.validation import InvalidStructure, validate_structure


def batch_fixture():
    event = {
        "log_id": "4ad5cfbc-1d74-4d1c-b08d-b22fd293056a",
        "timestamp": "2026-01-15T10:00:00Z", "source_type": "ssh",
        "source_node": "node-04", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1",
        "subject_id": "subject-1", "actor": "user-1", "action": "login",
        "status": 401, "free_text": "masked later", "event_type": "normal",
    }
    return {
        "batch_id": "89b8a6a0-c8c0-417c-8814-db98eab7658c",
        "created_at": "2026-01-15T10:00:00Z", "source_module": "generator",
        "public_key": "A" * 80, "payload_hash": "0" * 64, "signature": "A" * 80,
        "pow_challenge": "challenge", "pow_nonce": 0, "pow_difficulty": 6,
        "logs": [event],
    }


def body(batch):
    return json.dumps(batch).encode()


class ValidationStructureTests(unittest.TestCase):
    def test_valid_structure_preserves_envelope(self):
        batch = batch_fixture()
        self.assertEqual(validate_structure(body(batch)), batch)

    def test_invalid_json_and_nonfinite_values(self):
        for raw in (b'{', b'\xff', b'NaN', b'{"logs": Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(InvalidStructure):
                validate_structure(raw)

    def test_required_and_additional_fields(self):
        for target, field, remove in (("batch", "signature", True), ("batch", "extra", False),
                                      ("event", "status", True), ("event", "extra", False)):
            batch = batch_fixture()
            obj = batch if target == "batch" else batch["logs"][0]
            if remove:
                del obj[field]
            else:
                obj[field] = 1
            with self.subTest(target=target, field=field), self.assertRaises(InvalidStructure):
                validate_structure(body(batch))

    def test_event_count_boundaries(self):
        for count, expected in ((0, False), (1, True), (500, True), (501, False)):
            batch = batch_fixture()
            batch["logs"] = [copy.deepcopy(batch["logs"][0]) for _ in range(count)]
            with self.subTest(count=count):
                if expected:
                    validate_structure(body(batch))
                else:
                    with self.assertRaises(InvalidStructure):
                        validate_structure(body(batch))

    def test_bad_types_and_values(self):
        for target, key, value in (
            ("batch", "pow_nonce", True), ("batch", "pow_difficulty", 7),
            ("batch", "payload_hash", "A" * 64), ("batch", "created_at", "2026-01-01"),
            ("event", "status", True), ("event", "source_type", "other"),
            ("event", "log_id", "not-a-uuid"), ("event", "timestamp", "2026-99-01T00:00:00Z"),
        ):
            batch = batch_fixture()
            (batch if target == "batch" else batch["logs"][0])[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(InvalidStructure):
                validate_structure(body(batch))

    def test_error_does_not_echo_sensitive_content(self):
        batch = batch_fixture()
        batch["logs"][0]["free_text"] = "sensitive-value"
        batch["pow_nonce"] = -1
        with self.assertRaises(InvalidStructure) as caught:
            validate_structure(body(batch))
        self.assertNotIn("sensitive-value", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
