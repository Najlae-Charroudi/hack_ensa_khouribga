"""Contrôles 1 à 6 avec lots et signatures créés pour chaque test."""

import base64
import copy
import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib
from app.domain.pow_window import PowWindow
from app.domain.validation import validate_before_replay
from tests.test_validation_structure import batch_fixture


class ValidationPipelineTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.now = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.batch = batch_fixture()
        public = self.private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.batch["public_key"] = base64.b64encode(public).decode()
        self.batch["payload_hash"] = hklib.payload_hash(self.batch["logs"])
        self.batch["signature"] = base64.b64encode(
            self.private.sign(hklib.canonical_json(self.batch["logs"]), ec.ECDSA(hashes.SHA256()))
        ).decode()
        self.fingerprint = hklib.key_fingerprint(self.batch["public_key"])
        self.solve()

    def solve(self):
        self.batch["pow_nonce"] = 0
        while not hklib.pow_ok(self.batch["pow_challenge"], self.batch["payload_hash"], self.batch["pow_nonce"], 6):
            self.batch["pow_nonce"] += 1

    async def validate(self, batch=None, fingerprint=None, window=None):
        return await validate_before_replay(
            json.dumps(self.batch if batch is None else batch).encode(),
            received_at=self.now,
            generator_fingerprint=self.fingerprint if fingerprint is None else fingerprint,
            pow_window=window or PowWindow(),
        )

    async def test_valid_is_not_yet_acceptance(self):
        result = await self.validate()
        self.assertEqual(result.batch, self.batch)
        self.assertIsNone(result.cause)
        self.assertEqual(result.required_difficulty, 6)

    async def test_pow_precedes_hash_and_is_counted_when_rejected(self):
        batch = copy.deepcopy(self.batch)
        batch["payload_hash"] = "0" * 64
        batch["pow_nonce"] = 0
        while hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], 6):
            batch["pow_nonce"] += 1
        window = PowWindow()
        result = await self.validate(batch, window=window)
        self.assertEqual((result.cause, result.http_code), ("pow", 429))
        self.assertEqual((await window.snapshot()).events, 1)

    async def test_hash_precedes_key(self):
        self.batch["logs"][0]["action"] = "changed"
        result = await self.validate(fingerprint="0" * 64)
        self.assertEqual((result.cause, result.http_code), ("hash", 422))

    async def test_key_precedes_signature(self):
        self.batch["signature"] = "A" * 80
        result = await self.validate(fingerprint="0" * 64)
        self.assertEqual((result.cause, result.http_code), ("key", 403))

    async def test_signature_precedes_clock(self):
        self.batch["signature"] = "A" * 80
        self.batch["created_at"] = (self.now - timedelta(minutes=5)).isoformat()
        result = await self.validate()
        self.assertEqual((result.cause, result.http_code), ("signature", 403))

    async def test_clock_boundaries_in_both_directions(self):
        for seconds, expected in ((-120, "clock"), (-119, None), (119, None), (120, "clock")):
            self.batch["created_at"] = (self.now + timedelta(seconds=seconds)).isoformat()
            with self.subTest(seconds=seconds):
                self.assertEqual((await self.validate()).cause, expected)

    async def test_structure_first(self):
        del self.batch["signature"]
        result = await self.validate(fingerprint="0" * 64)
        self.assertEqual((result.cause, result.http_code), ("structure", 422))

    async def test_server_difficulty_overrides_client_field(self):
        # Le lot courant fait dépasser 20 000 : un nonce à 6 bits mais pas 8
        # doit être rejeté, même si le client annonce une difficulté de 6.
        window = PowWindow(clock=lambda: 0.0)
        for _ in range(40):
            await window.record(500)
        nonce = 0
        while not (hklib.pow_ok(self.batch["pow_challenge"], self.batch["payload_hash"], nonce, 6)
                   and not hklib.pow_ok(self.batch["pow_challenge"], self.batch["payload_hash"], nonce, 8)):
            nonce += 1
        self.batch["pow_nonce"] = nonce
        result = await self.validate(window=window)
        self.assertEqual((result.cause, result.http_code, result.required_difficulty), ("pow", 429, 8))


if __name__ == "__main__":
    unittest.main()
