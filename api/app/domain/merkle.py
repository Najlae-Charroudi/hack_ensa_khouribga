"""Préparation des preuves Merkle à partir des événements originaux.

Les fonctions ne stockent pas les événements reçus ; seul le résultat de
hachage doit être conservé après que la politique privacy a été appliquée.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app import hklib


_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


@dataclass(frozen=True)
class MerkleBatch:
    leaves: tuple[str, ...]
    root: str


def build_merkle_batch(logs: list[dict[str, Any]]) -> MerkleBatch:
    """Calcule les feuilles et la racine sur les événements reçus, dans l'ordre."""
    if not 1 <= len(logs) <= 500:
        raise ValueError("expected between 1 and 500 events")
    leaves = hklib.merkle_leaves(logs)
    return MerkleBatch(tuple(leaf.hex() for leaf in leaves), hklib.merkle_root(leaves))


def build_merkle_proof(batch: MerkleBatch, index: int) -> dict[str, Any]:
    """Retourne une preuve vérifiée, sans les données originales de l'événement."""
    if type(index) is not int or not 0 <= index < len(batch.leaves):
        raise ValueError("invalid leaf index")
    if not batch.leaves or len(batch.leaves) > 500 or not _HEX.fullmatch(batch.root):
        raise ValueError("invalid Merkle batch")
    if any(not _HEX.fullmatch(leaf) for leaf in batch.leaves):
        raise ValueError("invalid Merkle leaf")
    leaves = [bytes.fromhex(leaf) for leaf in batch.leaves]
    if hklib.merkle_root(leaves) != batch.root:
        raise ValueError("Merkle root mismatch")
    siblings = hklib.merkle_proof(leaves, index)
    return {
        "leaf_hash": batch.leaves[index],
        "siblings": siblings,
        "root": batch.root,
        "valid": hklib.verify_merkle_proof(batch.leaves[index], siblings, batch.root),
    }
