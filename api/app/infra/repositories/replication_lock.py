"""Verrou de session partagé par tous les écrivains d'un même lot."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from uuid import UUID


@asynccontextmanager
async def try_replication_lock(pool: Any, batch_id: UUID) -> AsyncIterator[bool]:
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
        yield acquired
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
