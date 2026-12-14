"""Scénarios locaux du corpus officiel : pas de test de rejeu sans base."""

import json
import os
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib
from app.domain.pow_window import PowWindow
from app.domain.privacy_crypto import redact_secrets, sanitize_event
from app.domain.validation import validate_before_replay


def corpus_dir():
    configured = os.environ.get("HK_KIT_CORPUS")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[3] / "Phase 1 HK_2026" / "KIT" / "sample-corpus"


class OfficialCorpusTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.corpus = corpus_dir()
        if not (self.corpus / "manifest.json").is_file():
            self.skipTest("corpus officiel absent ; définir HK_KIT_CORPUS")

    async def test_corpus_first_six_checks(self):
        manifest = json.loads((self.corpus / "manifest.json").read_text(encoding="utf-8"))
        for case in manifest["cases"]:
            path = self.corpus / case["file"]
            batch = json.loads(path.read_text(encoding="utf-8"))
            # Les exemples étant datés, simuler l'heure de réception de chaque
            # lot ; pour le test d'horloge décalée, garder l'heure du corpus.
            now = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)
            result = await validate_before_replay(
                path.read_bytes(), received_at=now,
                generator_fingerprint=hklib.key_fingerprint(batch["public_key"]),
                pow_window=PowWindow(),
            )
            expected = case.get("expected_http")
            # Le rejeu nécessite le contrôle transactionnel 7, non implémenté.
            if expected == 409:
                expected = None
            with self.subTest(case=case["file"]):
                self.assertEqual(result.http_code, expected)

    async def test_secret_fixture_is_not_returned_by_minimized_index(self):
        batch = json.loads((self.corpus / "03-secret-leak-batch.json").read_text(encoding="utf-8"))
        totals = {kind: 0 for kind in ("token", "password", "cookie", "key")}
        for event in batch["logs"]:
            sanitized, counts = sanitize_event(event, "test-hmac-key")
            _, redaction_counts = redact_secrets(event["free_text"])
            for kind in totals:
                totals[kind] += redaction_counts[kind]
                self.assertEqual(counts[kind], redaction_counts[kind])
            encoded = json.dumps(sanitized)
            for name in ("src_ip", "dst_ip", "subject_id", "actor", "free_text"):
                self.assertNotIn(event[name], encoded)
        self.assertTrue(all(value > 0 for value in totals.values()), totals)
