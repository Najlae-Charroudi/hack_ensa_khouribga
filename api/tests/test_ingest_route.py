"""Tests isolés de la route, sans lancement de serveur."""

import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import UUID

from starlette.requests import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.domain.ingest_service import IngestResult
from app.domain.pow_window import PowWindow
from app.main import app, ingest_batch


def request_for(data):
    body = json.dumps(data).encode()
    sent = False
    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}
    scope = {"type": "http", "method": "POST", "path": "/ingest/batch", "headers": [],
             "client": ("127.0.0.1", 1234), "app": app}
    return Request(scope, receive)


class IngestRouteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        app.state.settings = SimpleNamespace(hmac_key="hmac", master_key="master", generator_key_fingerprint="f" * 64)
        app.state.db = object()
        app.state.pow_window = PowWindow()

    async def test_pending_does_not_claim_archived(self):
        batch_id = UUID("89b8a6a0-c8c0-417c-8814-db98eab7658c")
        result = IngestResult("pending", batch_id, None, 202, 6)
        with patch("app.main.ingest_batch_service", AsyncMock(return_value=result)):
            response = await ingest_batch(request_for({"logs": [{}]}))
        self.assertEqual(response.status_code, 202)
        self.assertEqual(json.loads(response.body), {"status": "pending", "batch_id": str(batch_id)})

    async def test_rejection_and_internal_failure_do_not_echo_request(self):
        result = IngestResult("rejected", None, "pow", 429, 6)
        with patch("app.main.ingest_batch_service", AsyncMock(return_value=result)):
            response = await ingest_batch(request_for({"logs": ["sensitive"]}))
        self.assertEqual(response.status_code, 429)
        self.assertNotIn(b"sensitive", response.body)
        with patch("app.main.ingest_batch_service", AsyncMock(side_effect=RuntimeError("private-value"))):
            response = await ingest_batch(request_for({"logs": ["sensitive"]}))
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(b"private-value", response.body)

    async def test_oversized_body_is_not_passed_to_service(self):
        result = IngestResult("rejected", None, "structure", 422, None)
        service = AsyncMock(return_value=result)
        with patch("app.main.MAX_BATCH_BODY_BYTES", 8), patch("app.main.ingest_batch_service", service):
            response = await ingest_batch(request_for({"logs": ["sensitive"]}))
        self.assertEqual(response.status_code, 422)
        self.assertEqual(service.await_args.args[0], b"")
