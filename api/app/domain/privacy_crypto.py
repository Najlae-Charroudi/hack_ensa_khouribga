"""Primitives de minimisation et de chiffrement, sans persistance.

Les règles de détection sont une défense partielle, pas une preuve d'absence
de secret ou de donnée personnelle dans un texte libre. Le format d'archive et
le chiffrement par sujet nécessitent encore un contrat et des tests intégrés.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from functools import lru_cache
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app import hklib


_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )?PRIVATE KEY-----",
    re.IGNORECASE,
)
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_ASSIGNMENT = re.compile(
    r"(?<!\[)\b(?P<name>password|passwd|pwd|token|access_token|api[_-]?key|secret|cookie|session(?:id|_id)?)"
    r"\s*(?:=|:)\s*(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;]+)",
    re.IGNORECASE,
)


def pseudonymize_subject(value: str, hmac_key: str) -> str:
    """Pseudonyme officiel HMAC-SHA256 tronqué à 16 caractères hex."""
    if not hmac_key:
        raise ValueError("HMAC key must not be empty")
    return hklib.pseudonym(hmac_key, value, 16)


def redact_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Masque des formes connues et retourne les compteurs par catégorie."""
    counts = {kind: 0 for kind in ("token", "password", "cookie", "key")}
    # Préfiltre exact : aucune règle ne peut correspondre sans l'un de ces
    # marqueurs. Évite quatre scans regex sur les textes sans secret probable.
    lowered = text.lower()
    if ("private key" not in lowered and "bearer" not in lowered and "akia" not in lowered
            and "asia" not in lowered and "=" not in text and ":" not in text):
        return text, counts

    def replace_pattern(pattern: re.Pattern[str], kind: str, value: str) -> str:
        def replace(_match: re.Match[str]) -> str:
            counts[kind] += 1
            return f"[SECRET:{kind}]"
        return pattern.sub(replace, value)

    text = replace_pattern(_PRIVATE_KEY, "key", text)
    text = replace_pattern(_BEARER, "token", text)
    text = replace_pattern(_AWS_KEY, "key", text)

    def replace_assignment(match: re.Match[str]) -> str:
        name = match.group("name").lower().replace("-", "_")
        if name in ("password", "passwd", "pwd"):
            kind = "password"
        elif name in ("cookie", "session", "sessionid", "session_id"):
            kind = "cookie"
        elif name in ("api_key", "apikey", "secret"):
            kind = "key"
        else:
            kind = "token"
        counts[kind] += 1
        return f"[SECRET:{kind}]"

    return _ASSIGNMENT.sub(replace_assignment, text), counts


def sanitize_event(event: dict[str, Any], hmac_key: str) -> tuple[dict[str, Any], dict[str, int]]:
    """Produit un index minimisé ; aucun champ personnel original n'est retourné.

    Par sécurité les textes libres contrôlés par le client ne sont pas conservés
    dans cet index : les regex servent au comptage et non à garantir leur sûreté.
    Les champs techniques peuvent eux aussi nécessiter une politique de
    minimisation supplémentaire avant persistance.
    """
    if not hmac_key:
        raise ValueError("HMAC key must not be empty")
    _, counts = redact_secrets(event["free_text"])
    sanitized = {
        "log_id": event["log_id"],
        "timestamp": event["timestamp"],
        "source_type": event["source_type"],
        "status": event["status"],
        "event_type": event["event_type"],
        "src_ip_pseudo": pseudonymize_subject(event["src_ip"], hmac_key),
        "dst_ip_pseudo": pseudonymize_subject(event["dst_ip"], hmac_key),
        "subject_pseudo": pseudonymize_subject(event["subject_id"], hmac_key),
        "actor_pseudo": pseudonymize_subject(event["actor"], hmac_key),
        "content_masked": "[REDACTED]",
    }
    return sanitized, counts


class CryptoAuthenticationError(ValueError):
    """Enveloppe corrompue ou contexte de déchiffrement incorrect."""


@lru_cache(maxsize=4)
def _wrapping_key(master_key: str) -> bytes:
    if not isinstance(master_key, str) or not master_key:
        raise ValueError("master key must not be empty")
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=b"HK2026:subject-wrap:salt:v1", info=b"HK2026:subject-wrap:kek:v1",
    ).derive(master_key.encode("utf-8"))


def _wrap_aad(subject_pseudo: str) -> bytes:
    return hklib.canonical_json({"purpose": "hk2026-subject-key", "subject_pseudo": subject_pseudo, "v": 1})


def wrap_subject_key(subject_key: bytes, *, master_key: str, subject_pseudo: str) -> bytes:
    """Enveloppe v1 : magie HKW1, nonce 12 octets, ciphertext et tag 16 octets."""
    if not isinstance(subject_key, bytes) or len(subject_key) != 32 or not subject_pseudo:
        raise ValueError("invalid subject key or pseudonym")
    nonce = os.urandom(12)
    return b"HKW1" + nonce + AESGCM(_wrapping_key(master_key)).encrypt(nonce, subject_key, _wrap_aad(subject_pseudo))


def unwrap_subject_key(wrapped_key: bytes, *, master_key: str, subject_pseudo: str) -> bytes:
    """Déchiffre une clé v1 ; une clé supprimée doit être rejetée par le repository."""
    if not isinstance(wrapped_key, bytes) or len(wrapped_key) != 64 or wrapped_key[:4] != b"HKW1" or not subject_pseudo:
        raise ValueError("invalid wrapped key")
    try:
        return AESGCM(_wrapping_key(master_key)).decrypt(wrapped_key[4:16], wrapped_key[16:], _wrap_aad(subject_pseudo))
    except InvalidTag:
        raise CryptoAuthenticationError("wrapped key authentication failed") from None


_SENSITIVE_FIELDS = frozenset({"src_ip", "dst_ip", "subject_id", "actor"})


def _sensitive_aad(batch_id: UUID, log_id: UUID, subject_pseudo: str) -> bytes:
    if (not isinstance(batch_id, UUID) or not isinstance(log_id, UUID)
            or not isinstance(subject_pseudo, str) or not subject_pseudo):
        raise ValueError("invalid encryption context")
    # Format binaire fixe, authentifié tel quel : pas de JSON par événement.
    return b"HK2026:event-sensitive:v1\x00" + batch_id.bytes + log_id.bytes + subject_pseudo.encode("utf-8")


def encrypt_sensitive_fields(
    fields: dict[str, str], *, subject_key: bytes, batch_id: UUID, log_id: UUID, subject_pseudo: str,
    cipher: AESGCM | None = None,
) -> dict[str, Any]:
    """Chiffre uniquement les quatre champs personnels autorisés, avec AAD.

    `cipher` peut être réutilisé pour un même sujet pendant un lot, mais reste
    local au lot : aucune clé de sujet n'est conservée en cache global.
    """
    if not isinstance(fields, dict) or fields.keys() != _SENSITIVE_FIELDS or not all(isinstance(v, str) for v in fields.values()):
        raise ValueError("invalid sensitive fields")
    if not isinstance(subject_key, bytes) or len(subject_key) != 32:
        raise ValueError("invalid subject key")
    nonce = os.urandom(12)
    if cipher is None:
        cipher = AESGCM(subject_key)
    ciphertext = cipher.encrypt(nonce, hklib.canonical_json(fields), _sensitive_aad(batch_id, log_id, subject_pseudo))
    return {"v": 1, "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_and_tag_b64": base64.b64encode(ciphertext).decode("ascii")}


def decrypt_sensitive_fields(
    envelope: dict[str, Any], *, subject_key: bytes, batch_id: UUID, log_id: UUID, subject_pseudo: str,
) -> dict[str, str]:
    """Déchiffre une enveloppe après contrôle d'autorisation par l'appelant."""
    if (not isinstance(envelope, dict) or envelope.keys() != {"v", "nonce_b64", "ciphertext_and_tag_b64"}
            or type(envelope["v"]) is not int or envelope["v"] != 1):
        raise ValueError("invalid encrypted envelope")
    if not isinstance(subject_key, bytes) or len(subject_key) != 32:
        raise ValueError("invalid subject key")
    try:
        nonce = base64.b64decode(envelope["nonce_b64"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext_and_tag_b64"], validate=True)
        if len(nonce) != 12 or len(ciphertext) < 16:
            raise ValueError("invalid encrypted envelope")
        plaintext = AESGCM(subject_key).decrypt(nonce, ciphertext, _sensitive_aad(batch_id, log_id, subject_pseudo))
        fields = json.loads(plaintext)
    except InvalidTag:
        raise CryptoAuthenticationError("encrypted data authentication failed") from None
    except (binascii.Error, TypeError, UnicodeError, json.JSONDecodeError):
        raise ValueError("invalid encrypted envelope") from None
    if not isinstance(fields, dict) or fields.keys() != _SENSITIVE_FIELDS or not all(isinstance(v, str) for v in fields.values()):
        raise ValueError("invalid decrypted fields")
    return fields
