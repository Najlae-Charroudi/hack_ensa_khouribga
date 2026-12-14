import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.domain import integrity_service


class FakeCursor:
    def __init__(self, row=None):
        self.row = row
    async def fetchone(self):
        return self.row
    async def __aenter__(self):
        return self
    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeConn:
    def __init__(self):
        self.execs = []
    async def execute(self, sql, params=None):
        self.execs.append((sql, params))
        return FakeCursor((1,))
    def cursor(self):
        # used by audit_repo.append_audit_event in real code; not needed here because we monkeypatch
        return FakeCursor((1,))


class StoredObj:
    def __init__(self, data, version_id="v1"):
        self.data = data
        self.version_id = version_id


class FakeMinioStore:
    def __init__(self, objects):
        self.objects = objects  # (node,key)->bytes
        self.restores = []
    async def read_object(self, store, node, key, version_id=None):
        # function-style signature (store first)
        data = self.objects[(node, key)]
        return StoredObj(data, version_id or "v1")
    async def restore_n1_from_n2(self, store, key, *, expected_sha256, version_id=None):
        self.restores.append((key, expected_sha256, version_id))
        # simulate restore by copying n2 to n1
        src = self.objects.get(("n2", key))
        if src is None:
            return False
        self.objects[("n1", key)] = src
        return type("R", (), {"version_id": "v2"})()


class IntegrityServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_blocked_without_store(self):
        async def fake_fetch(conn, limit=100):
            return []
        orig = integrity_service.integrity_repo.fetch_custody_for_integrity
        integrity_service.integrity_repo.fetch_custody_for_integrity = fake_fetch
        try:
            res = await integrity_service.verify_custody_rows(object(), minio_store=None)
        finally:
            integrity_service.integrity_repo.fetch_custody_for_integrity = orig
        self.assertEqual(res["status"], "blocked")

    async def test_detects_corrupt_and_restores_flat_shape(self):
        good = b"archive-bytes"
        bad = b"tampered"
        row = {"seq": 1, "batch_id": "b1", "storage": {"n1": {"key": "archives/b1.json", "sha256": __import__('hashlib').sha256(good).hexdigest(), "version_id": "v1"}, "n2": {"key": "archives/b1.json", "sha256": __import__('hashlib').sha256(good).hexdigest(), "version_id": "v1"}}}
        async def fake_fetch(conn, limit=100):
            return [row]
        incidents = []
        async def fake_create(conn, **kw):
            incidents.append(kw); return {"id": 99}
        async def fake_resolve(conn, incident_id, status="restored"):
            incidents.append({"resolved": incident_id, "status": status})
        async def fake_audit(conn, **kw):
            return {"seq": 1}
        origs = (integrity_service.integrity_repo.fetch_custody_for_integrity, integrity_service.integrity_repo.create_integrity_incident, integrity_service.integrity_repo.resolve_integrity_incident, integrity_service.audit_repo.append_audit_event)
        integrity_service.integrity_repo.fetch_custody_for_integrity = fake_fetch
        integrity_service.integrity_repo.create_integrity_incident = fake_create
        integrity_service.integrity_repo.resolve_integrity_incident = fake_resolve
        integrity_service.audit_repo.append_audit_event = fake_audit
        store = FakeMinioStore({("n1","archives/b1.json"): bad, ("n2","archives/b1.json"): good})
        conn = FakeConn()
        try:
            res = await integrity_service.verify_custody_rows(conn, minio_store=store, limit=10)
        finally:
            (integrity_service.integrity_repo.fetch_custody_for_integrity, integrity_service.integrity_repo.create_integrity_incident, integrity_service.integrity_repo.resolve_integrity_incident, integrity_service.audit_repo.append_audit_event) = origs
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["corrupt"], 1)
        self.assertEqual(res["restored"], 1)
        self.assertTrue(store.restores)
        self.assertTrue(any("UPDATE custody SET integrity_status='restored'" in s for s,_ in conn.execs))

    async def test_nodes_shape_archive_and_manifest(self):
        good_a = b"a"
        good_m = b"m"
        row = {"seq": 2, "batch_id": "b2", "storage": {"nodes": {"n1": {"archive": {"key": "archives/b2.json", "sha256": __import__('hashlib').sha256(good_a).hexdigest()}, "manifest": {"key": "manifests/b2.json", "sha256": __import__('hashlib').sha256(good_m).hexdigest()}, "status": "ok"}, "n2": {"archive": {"key": "archives/b2.json", "sha256": __import__('hashlib').sha256(good_a).hexdigest()}, "manifest": {"key": "manifests/b2.json", "sha256": __import__('hashlib').sha256(good_m).hexdigest()}, "status": "ok"}}}}
        async def fake_fetch(conn, limit=100):
            return [row]
        async def fake_create(conn, **kw):
            return {"id": 1}
        async def fake_resolve(conn, incident_id, status="restored"):
            return None
        async def fake_audit(conn, **kw):
            return {"seq": 1}
        origs = (integrity_service.integrity_repo.fetch_custody_for_integrity, integrity_service.integrity_repo.create_integrity_incident, integrity_service.integrity_repo.resolve_integrity_incident, integrity_service.audit_repo.append_audit_event)
        integrity_service.integrity_repo.fetch_custody_for_integrity = fake_fetch
        integrity_service.integrity_repo.create_integrity_incident = fake_create
        integrity_service.integrity_repo.resolve_integrity_incident = fake_resolve
        integrity_service.audit_repo.append_audit_event = fake_audit
        store = FakeMinioStore({("n1","archives/b2.json"): good_a, ("n1","manifests/b2.json"): good_m, ("n2","archives/b2.json"): good_a, ("n2","manifests/b2.json"): good_m})
        conn = FakeConn()
        try:
            res = await integrity_service.verify_custody_rows(conn, minio_store=store, limit=10)
        finally:
            (integrity_service.integrity_repo.fetch_custody_for_integrity, integrity_service.integrity_repo.create_integrity_incident, integrity_service.integrity_repo.resolve_integrity_incident, integrity_service.audit_repo.append_audit_event) = origs
        self.assertEqual(res["checked"], 2)
        self.assertEqual(res["corrupt"], 0)


if __name__ == "__main__":
    unittest.main()
