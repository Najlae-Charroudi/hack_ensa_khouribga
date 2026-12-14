"""Tests des primitives privacy isolées, sans services."""

import json
import os
import sys
import unittest
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib
from app.domain.privacy_crypto import (
    CryptoAuthenticationError, decrypt_sensitive_fields, encrypt_sensitive_fields,
    pseudonymize_subject, redact_secrets, sanitize_event, unwrap_subject_key, wrap_subject_key,
)
from tests.test_validation_structure import batch_fixture


class PrivacyTests(unittest.TestCase):
    def test_pseudonym_uses_official_hmac(self):
        self.assertEqual(pseudonymize_subject("subject-1", "test-key"),
                         hklib.pseudonym("test-key", "subject-1", 16))
        self.assertNotEqual(pseudonymize_subject("subject-1", "test-key"),
                            pseudonymize_subject("subject-1", "other-key"))

    def test_empty_hmac_key_rejected(self):
        with self.assertRaises(ValueError):
            pseudonymize_subject("subject-1", "")

    def test_redacts_supported_secret_types(self):
        text = ("password=hunter42 Bearer abc.xyz cookie=session123 "
                "api_key=examplekey AKIA1234567890ABCDEF")
        result, counts = redact_secrets(text)
        for secret in ("hunter42", "abc.xyz", "session123", "examplekey", "AKIA1234567890ABCDEF"):
            self.assertNotIn(secret, result)
        self.assertEqual(counts, {"password": 1, "token": 1, "cookie": 1, "key": 2})

    def test_redacts_multiline_private_key(self):
        result, counts = redact_secrets("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----")
        self.assertEqual(result, "[SECRET:key]")
        self.assertEqual(counts["key"], 1)

    def test_index_omits_raw_identifiers_and_free_text(self):
        event = batch_fixture()["logs"][0]
        event["free_text"] = "unrecognized confidential string"
        sanitized, _ = sanitize_event(event, "test-key")
        serialized = json.dumps(sanitized)
        for raw in (event["src_ip"], event["dst_ip"], event["subject_id"],
                    event["actor"], event["free_text"]):
            self.assertNotIn(raw, serialized)
        self.assertEqual(sanitized["content_masked"], "[REDACTED]")

    def test_key_wrap_roundtrip_and_context_authentication(self):
        key = os.urandom(32)
        wrapped = wrap_subject_key(key, master_key="test-master", subject_pseudo="subject-pseudo")
        self.assertEqual(len(wrapped), 64)
        self.assertEqual(wrapped[:4], b"HKW1")
        self.assertNotEqual(wrapped, wrap_subject_key(key, master_key="test-master", subject_pseudo="subject-pseudo"))
        self.assertEqual(unwrap_subject_key(wrapped, master_key="test-master", subject_pseudo="subject-pseudo"), key)
        with self.assertRaises(CryptoAuthenticationError):
            unwrap_subject_key(wrapped, master_key="test-master", subject_pseudo="wrong-subject")
        with self.assertRaises(CryptoAuthenticationError):
            unwrap_subject_key(wrapped, master_key="wrong-master", subject_pseudo="subject-pseudo")

    def test_sensitive_fields_roundtrip_and_tampering(self):
        event = batch_fixture()["logs"][0]
        fields = {name: event[name] for name in ("src_ip", "dst_ip", "subject_id", "actor")}
        batch_id = UUID(batch_fixture()["batch_id"])
        log_id = UUID(event["log_id"])
        key = os.urandom(32)
        envelope = encrypt_sensitive_fields(fields, subject_key=key, batch_id=batch_id,
                                            log_id=log_id, subject_pseudo="pseudo")
        self.assertEqual(decrypt_sensitive_fields(envelope, subject_key=key, batch_id=batch_id,
                                                  log_id=log_id, subject_pseudo="pseudo"), fields)
        self.assertNotIn(event["src_ip"], json.dumps(envelope))
        with self.assertRaises(CryptoAuthenticationError):
            decrypt_sensitive_fields(envelope, subject_key=key, batch_id=batch_id,
                                     log_id=log_id, subject_pseudo="other")
        with self.assertRaises(CryptoAuthenticationError):
            decrypt_sensitive_fields(envelope, subject_key=os.urandom(32), batch_id=batch_id,
                                     log_id=log_id, subject_pseudo="pseudo")

    def test_rejects_unexpected_envelope_and_fields(self):
        key = os.urandom(32)
        ident = UUID("89b8a6a0-c8c0-417c-8814-db98eab7658c")
        with self.assertRaises(ValueError):
            encrypt_sensitive_fields({"password": "must-not-be-stored"}, subject_key=key,
                                     batch_id=ident, log_id=ident, subject_pseudo="pseudo")
        with self.assertRaises(ValueError):
            decrypt_sensitive_fields({"v": True, "nonce_b64": "", "ciphertext_and_tag_b64": ""},
                                     subject_key=key, batch_id=ident, log_id=ident, subject_pseudo="pseudo")


if __name__ == "__main__":
    unittest.main()
