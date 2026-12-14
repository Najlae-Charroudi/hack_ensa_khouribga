"""Adaptateur MinIO asynchrone : lecture, copie idempotente et restauration.

L'appelant est responsable du verrou de réplication par lot. Les verrous en
mémoire ne constituent pas une garantie d'exclusion sur un stockage WORM.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from minio.error import S3Error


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
