"""Tests locaux des formats d'archive et de manifeste v1 proposés."""

import json
import os
import sys
import unittest
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.domain.archive import build_archive, build_manifest
from app.domain.merkle import build_merkle_batch
from app.domain.privacy_crypto import decrypt_sensitive_fields, pseudonymize_subject
from tests.test_validation_structure import batch_fixture


class ArchiveTests(unittest.TestCase):
    def test_archive_is_encrypted_and_manifest_contains_original_leaves(self):
        batch = batch_fixture()
        event = batch["logs"][0]
        event["free_text"] = "password=very-secret"
        key = os.urandom(32)
        pseudo = pseudonymize_subject(event["subject_id"], "hmac-key")
        archive, counts = build_archive(
            batch_id=UUID(batch["batch_id"]), created_at=batch["created_at"], source_module=batch["source_module"],
            logs=batch["logs"], hmac_key="hmac-key", subject_keys={pseudo: key},
        )
        for value in (event["src_ip"], event["dst_ip"], event["subject_id"], event["actor"], "very-secret"):
            self.assertNotIn(value, archive.data.decode())
        parsed = json.loads(archive.data)
        sensitive = decrypt_sensitive_fields(parsed["events"][0]["sensitive"], subject_key=key,
                                             batch_id=UUID(batch["batch_id"]), log_id=UUID(event["log_id"]),
                                             subject_pseudo=pseudo)
        self.assertEqual(sensitive["subject_id"], event["subject_id"])
        self.assertEqual(counts["password"], 1)
        merkle = build_merkle_batch(batch["logs"])
        manifest = build_manifest(batch_id=UUID(batch["batch_id"]), created_at=batch["created_at"],
                                  source_module=batch["source_module"], payload_hash="1" * 64,
                                  merkle=merkle, object_sha256=archive.sha256,
                                  key_fingerprint="2" * 64, custody_hash="3" * 64)
        contents = json.loads(manifest.data)
        self.assertEqual(contents["leaves"], list(merkle.leaves))
        self.assertEqual(contents["object_sha256"], archive.sha256)

    def test_missing_subject_key_fails_before_persistence(self):
        batch = batch_fixture()
        with self.assertRaises(KeyError):
            build_archive(batch_id=UUID(batch["batch_id"]), created_at=batch["created_at"],
                          source_module=batch["source_module"], logs=batch["logs"], hmac_key="key", subject_keys={})
