"""Verrou de session partagé par tous les écrivains d'un même lot."""

from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Literal
from uuid import UUID


class ReplicationLockLost(Exception):
    """Le verrou de session n'est plus détenu ; aucun état ne doit être confirmé."""


@dataclass(frozen=True)
class ReplicationLease:
    connection: Any = field(repr=False)
    key: str

    async def assert_held(self) -> None:
        """Vérifie la propriété du verrou dans la transaction appelante."""
        cursor = await self.connection.execute(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' "
            "AND pid = pg_backend_pid() AND granted AND objsubid = 1 "
            "AND classid::bigint = ((hashtextextended(%s, 0) >> 32) & 4294967295) "
            "AND objid::bigint = (hashtextextended(%s, 0) & 4294967295))",
            (self.key, self.key),
        )
        row = await cursor.fetchone()
        if not row or row[0] is not True:
            raise ReplicationLockLost("replication lock is no longer held")


@asynccontextmanager
async def try_replication_lock(pool: Any, batch_id: UUID) -> AsyncIterator[ReplicationLease | Literal[False]]:
    """Réserve une connexion pendant les écritures, sans transaction ouverte.

    L'appelant ne doit pas écrire si le verrou n'est pas acquis. Une perte de
    connexion pendant une écriture rend son résultat incertain ; les retries
    doivent relire les objets. Cette primitive seule ne détecte pas activement
    une perte de connexion pendant un appel réseau et ne remplace pas la
    vérification des objets, ni une coordination des écrivains externes.
    """
    conn = await pool.getconn()
    acquired = False
    reusable = False
    try:
        cursor = await conn.execute(
            "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
            (f"hk-replication:{batch_id}",),
        )
        row = await cursor.fetchone()
        acquired = bool(row and row[0])
        # Un verrou de session survit au commit ; aucune transaction SQL ne
        # doit rester ouverte durant les appels MinIO de l'appelant.
        await conn.commit()
        yield ReplicationLease(conn, f"hk-replication:{batch_id}") if acquired else False
        reusable = True
    finally:
        if acquired:
            try:
                cursor = await conn.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                    (f"hk-replication:{batch_id}",),
                )
                row = await cursor.fetchone()
                await conn.commit()
                if not row or row[0] is not True:
                    reusable = False
            except BaseException:
                reusable = False
                raise
            finally:
                if not reusable:
                    await conn.close()
                await pool.putconn(conn)
        else:
            if not reusable:
                await conn.close()
            await pool.putconn(conn)
