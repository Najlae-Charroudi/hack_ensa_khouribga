"""Adaptateur MinIO asynchrone : lecture, copie idempotente et restauration.

L'appelant est responsable du verrou de réplication par lot. Les verrous en
mémoire ne constituent pas une garantie d'exclusion sur un stockage WORM.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from minio.error import S3Error

from app import hklib


Node = Literal["n1", "n2", "n3"]
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class StorageUnavailable(Exception):
    pass


class ObjectNotFound(Exception):
    pass


class IntegrityMismatch(Exception):
    pass


class ObjectConflict(Exception):
    pass


@dataclass(frozen=True)
class StoredObject:
    data: bytes = field(repr=False)
    version_id: str | None = None


@dataclass(frozen=True)
class ObjectWriteResult:
    version_id: str | None
    sha256: str
    already_present: bool


@dataclass(frozen=True)
class MinioStore:
    clients: dict[str, Any] = field(repr=False)
    bucket: str = "logs"

    async def read_object(self, node: Node, key: str, *, version_id: str | None = None) -> StoredObject:
        return await read_object(self, node, key, version_id=version_id)

    async def put_object_idempotent(self, node: Node, key: str, data: bytes, *, expected_sha256: str) -> ObjectWriteResult:
        return await put_object_idempotent(self, node, key, data, expected_sha256=expected_sha256)

    async def verify_object(self, node: Node, key: str, *, expected_sha256: str, version_id: str | None = None) -> bool:
        return await verify_object(self, node, key, expected_sha256=expected_sha256, version_id=version_id)

    async def restore_n1_from_n2(self, key: str, *, expected_sha256: str) -> ObjectWriteResult:
        return await restore_n1_from_n2(self, key, expected_sha256=expected_sha256)


def _validate(store: MinioStore, node: str, key: str) -> None:
    if node not in ("n1", "n2", "n3") or node not in store.clients or not isinstance(key, str) or not key:
        raise ValueError("invalid storage node or key")


def _digest(data: bytes, expected: str) -> bool:
    if not isinstance(expected, str) or not _HASH.fullmatch(expected):
        raise ValueError("invalid expected SHA-256")
    return hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected)


def _read_sync(client: Any, bucket: str, key: str, version_id: str | None) -> StoredObject:
    response = None
    try:
        response = client.get_object(bucket, key, version_id=version_id)
        data = response.read()
        return StoredObject(data, response.headers.get("x-amz-version-id"))
    except S3Error as exc:
        if exc.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion"):
            raise ObjectNotFound("object not found") from None
        raise StorageUnavailable("storage request failed") from None
    except Exception:
        raise StorageUnavailable("storage request failed") from None
    finally:
        if response is not None:
            response.close()
            response.release_conn()


async def read_object(store: MinioStore, node: Node, key: str, *, version_id: str | None = None) -> StoredObject:
    _validate(store, node, key)
    return await asyncio.to_thread(_read_sync, store.clients[node], store.bucket, key, version_id)


async def verify_object(store: MinioStore, node: Node, key: str, *, expected_sha256: str,
                        version_id: str | None = None) -> bool:
    obj = await read_object(store, node, key, version_id=version_id)
    return _digest(obj.data, expected_sha256)


def _put_sync(client: Any, bucket: str, key: str, data: bytes) -> str | None:
    try:
        result = client.put_object(bucket, key, io.BytesIO(data), len(data), content_type="application/json")
        return result.version_id
    except Exception:
        raise StorageUnavailable("storage write failed") from None


async def put_object_idempotent(store: MinioStore, node: Node, key: str, data: bytes, *,
                                expected_sha256: str) -> ObjectWriteResult:
    """Refuse tout contenu existant différent ; pas de PUT pour un rejeu identique."""
    _validate(store, node, key)
    if not isinstance(data, bytes) or not _digest(data, expected_sha256):
        raise IntegrityMismatch("local object hash mismatch")
    try:
        existing = await read_object(store, node, key)
    except ObjectNotFound:
        existing = None
    if existing is not None:
        if not _digest(existing.data, expected_sha256):
            raise ObjectConflict("existing object differs from trusted hash")
        return ObjectWriteResult(existing.version_id, expected_sha256, True)
    version_id = await asyncio.to_thread(_put_sync, store.clients[node], store.bucket, key, data)
    written = await read_object(store, node, key, version_id=version_id)
    if not _digest(written.data, expected_sha256):
        raise IntegrityMismatch("stored object hash mismatch")
    return ObjectWriteResult(version_id or written.version_id, expected_sha256, False)


async def restore_n1_from_n2(store: MinioStore, key: str, *, expected_sha256: str) -> ObjectWriteResult:
    """Valide N2 avant toute écriture, puis crée et vérifie une nouvelle version N1."""
    source = await read_object(store, "n2", key)
    if not _digest(source.data, expected_sha256):
        raise IntegrityMismatch("restore source hash mismatch")
    version_id = await asyncio.to_thread(_put_sync, store.clients["n1"], store.bucket, key, source.data)
    restored = await read_object(store, "n1", key, version_id=version_id)
    if not _digest(restored.data, expected_sha256):
        raise IntegrityMismatch("restored object hash mismatch")
    return ObjectWriteResult(version_id or restored.version_id, expected_sha256, False)


async def read_manifest(store: MinioStore, *, node: Node, key: str, expected_sha256: str) -> dict[str, Any]:
    """Lit le manifeste v1 et vérifie ses octets, ses feuilles et sa racine."""
    obj = await read_object(store, node, key)
    if not _digest(obj.data, expected_sha256):
        raise IntegrityMismatch("manifest hash mismatch")
    try:
        manifest = json.loads(obj.data)
        fields = {"format_version", "batch_id", "created_at", "source_module", "payload_hash", "merkle_root",
                  "leaves", "object_sha256", "event_count", "key_fingerprint", "custody_hash"}
        if not isinstance(manifest, dict) or manifest.keys() != fields or type(manifest["format_version"]) is not int or manifest["format_version"] != 1:
            raise ValueError("invalid manifest")
        leaves = manifest["leaves"]
        if (not isinstance(leaves, list) or not 1 <= len(leaves) <= 500
                or type(manifest["event_count"]) is not int or len(leaves) != manifest["event_count"]
                or any(not isinstance(item, str) or not _HASH.fullmatch(item) for item in leaves)):
            raise ValueError("invalid manifest leaves")
        for name in ("payload_hash", "merkle_root", "object_sha256", "key_fingerprint", "custody_hash"):
            if not isinstance(manifest[name], str) or not _HASH.fullmatch(manifest[name]):
                raise ValueError("invalid manifest hash")
        if not all(isinstance(manifest[name], str) and manifest[name] for name in ("batch_id", "created_at", "source_module")):
            raise ValueError("invalid manifest metadata")
        if hklib.merkle_root([bytes.fromhex(item) for item in leaves]) != manifest["merkle_root"]:
            raise IntegrityMismatch("manifest Merkle root mismatch")
        return manifest
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError, KeyError, ValueError, RecursionError):
        raise ValueError("invalid manifest") from None


async def read_archived_event(store: MinioStore, *, node: Node, key: str,
                              expected_sha256: str, leaf_index: int) -> dict[str, Any]:
    """Lit un événement de l'archive uniquement après vérification de ses octets."""
    if type(leaf_index) is not int or leaf_index < 0:
        raise ValueError("invalid leaf index")
    obj = await read_object(store, node, key)
    if not _digest(obj.data, expected_sha256):
        raise IntegrityMismatch("archive hash mismatch")
    try:
        archive = json.loads(obj.data)
        if (not isinstance(archive, dict) or type(archive.get("format_version")) is not int
                or archive["format_version"] != 1 or not isinstance(archive.get("events"), list)
                or leaf_index >= len(archive["events"]) or not isinstance(archive["events"][leaf_index], dict)):
            raise ValueError("invalid archive")
        return archive["events"][leaf_index]
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError, RecursionError):
        raise ValueError("invalid archive") from None
