"""Preuves Merkle indépendantes de PostgreSQL et MinIO."""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib
from app.domain.merkle import MerkleBatch, build_merkle_batch, build_merkle_proof
from tests.test_validation_structure import batch_fixture


class MerkleDomainTests(unittest.TestCase):
    def test_odd_leaf_proofs_and_order(self):
        logs = []
        for i in range(5):
            event = copy.deepcopy(batch_fixture()["logs"][0])
            event["action"] = f"event-{i}"
            logs.append(event)
        batch = build_merkle_batch(logs)
        for index in range(len(logs)):
            proof = build_merkle_proof(batch, index)
            self.assertTrue(proof["valid"])
            self.assertTrue(hklib.verify_merkle_proof(proof["leaf_hash"], proof["siblings"], batch.root))
        self.assertNotEqual(build_merkle_batch(list(reversed(logs))).root, batch.root)

    def test_single_leaf_and_no_original_data(self):
        logs = batch_fixture()["logs"]
        batch = build_merkle_batch(logs)
        proof = build_merkle_proof(batch, 0)
        self.assertEqual(proof["siblings"], [])
        self.assertTrue(proof["valid"])
        self.assertNotIn(logs[0]["src_ip"], str(proof))

    def test_rejects_bad_input_and_tampered_root(self):
        with self.assertRaises(ValueError):
            build_merkle_batch([])
        batch = build_merkle_batch(batch_fixture()["logs"])
        for index in (-1, 1, True):
            with self.subTest(index=index), self.assertRaises(ValueError):
                build_merkle_proof(batch, index)
        with self.assertRaises(ValueError):
            build_merkle_proof(MerkleBatch(batch.leaves, "0" * 64), 0)
