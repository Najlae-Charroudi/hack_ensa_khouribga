"""API HK 2026 : point de départ fourni par l'organisation.

Ce qui MARCHE déjà :
  - lecture des variables d'environnement du jury (classe Settings) ;
  - connexion à TimescaleDB (pool asynchrone `app.state.db`) ;
  - connexion aux trois MinIO (`app.state.minio["n1" | "n2" | "n3"]`, bucket `logs` déjà créé) ;
  - déclaration des 14 métriques obligatoires et des métriques de tableau de bord (module `metrics`) ;
  - GET /health et GET /metrics ;
  - mise à jour de hk_storage_healthy toutes les 5 s ;
  - métriques alimentées automatiquement : requêtes HTTP par route et code (hk_http_*),
    hk_build_info, et toutes les 10 s depuis la base : hk_custody_chain_length,
    hk_privacy_subjects, hk_integrity_incidents_open.

Ce qui reste à coder par l'équipe : toutes les routes qui répondent 501 (voir SUJET.md, partie
indiquée dans chaque route) et l'alimentation des métriques marquées « À ALIMENTER ».
Vous pouvez réorganiser ce fichier comme vous voulez, sans renommer les métriques.
Les calculs communs (signature, PoW, Merkle, chaîne de garde, pseudonyme) sont dans `app/hklib.py`.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg_pool import AsyncConnectionPool
from urllib3 import PoolManager, Timeout

from app.domain.ingest_service import ingest_batch as ingest_batch_service
from app.domain.pow_window import PowWindow
from app.domain.storage_service import replication_stats, storage_status as collect_storage_status
from app.domain.audit_chain import build_audit_payload, compute_audit_hash
from app.domain.integrity_logic import verify_custody_chain
from app.infra.minio_store import MinioStore
from app.infra.repositories.forensics_repo import list_custody_chain
from app.routes import audit, forensics, integrity, privacy
from app.workers import start_workers, stop_workers

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
# Les champs du contrat limitent déjà la taille d'un lot valide ; ce plafond
# évite de charger arbitrairement en mémoire un corps non conforme.
MAX_BATCH_BODY_BYTES = 32 * 1024 * 1024


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "5")))


MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


# --- les 14 métriques obligatoires (noms exacts, ne pas renommer) ----------------

class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- métriques de tableau de bord (contracts/metrics-dashboard.txt) ---------------
    # Alimentées par le socle :
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    # À ALIMENTER par l'équipe :
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    # Tableau de bord : les compteurs démarrent à 0. hk_chain_valid n'est PAS initialisé :
    # tant que l'équipe ne le calcule pas, Grafana affiche « pas de mesure » plutôt qu'un faux 1.
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        app.state.storage_health[node] = bool(ok)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        app.state.storage_health[node] = False
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
            replication = await replication_stats(app.state.db)
            for node in NODES:
                metrics.replication_pending.labels(node=node).set(replication[node]["pending"])
                metrics.replication_lag.labels(node=node).set(replication[node]["lag"])
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)


async def pow_watch(app: FastAPI) -> None:
    """Expire la fenêtre même en l'absence de nouvelles requêtes."""
    while True:
        snapshot = await app.state.pow_window.snapshot()
        metrics.pow_window_events.set(snapshot.events)
        metrics.pow_difficulty.set(snapshot.difficulty)
        await asyncio.sleep(0.5)


def _verify_audit_rows(rows: list[tuple]) -> bool:
    """Recalcule sur le contenu réellement relu de PostgreSQL."""
    previous = "0" * 64
    try:
        for at, action, role, case_id, reason, result, details, stored_previous, stored_current in rows:
            if stored_previous != previous:
                return False
            payload = build_audit_payload(at=at, action=action, role=role, case_id=case_id,
                                          reason=reason, result=result, details=details)
            if compute_audit_hash(previous, payload) != stored_current:
                return False
            previous = stored_current
    except (TypeError, ValueError):
        return False
    return True


async def chain_watch(app: FastAPI) -> None:
    """Ne publie une validité qu'après un recalcul complet des deux chaînes."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                custody = await list_custody_chain(conn)
                cur = await conn.execute(
                    "SELECT at, action, role, case_id, reason, result, details, previous_hash, current_hash "
                    "FROM audit_log ORDER BY seq ASC"
                )
                audit = await cur.fetchall()
            custody_valid, audit_valid = await asyncio.gather(
                asyncio.to_thread(verify_custody_chain, custody), asyncio.to_thread(_verify_audit_rows, audit),
            )
            metrics.chain_valid.labels(chain="custody").set(int(custody_valid))
            metrics.chain_valid.labels(chain="audit").set(int(audit_valid))
        except Exception:
            # Une DB inaccessible ne signifie ni chaîne valide ni invalide.
            pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.pow_window = PowWindow()
    app.state.storage_health = {}
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=10, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password, secure=False,
                    http_client=PoolManager(timeout=Timeout(connect=1, read=2), retries=False))
        for node in NODES
    }
    app.state.minio_store = MinioStore(app.state.minio, bucket=BUCKET)
    app.state.metrics = metrics
    _init_label_sets()
    watchers = [asyncio.create_task(storage_watch(app)), asyncio.create_task(db_watch(app)),
                asyncio.create_task(pow_watch(app)), asyncio.create_task(chain_watch(app))]
    start_workers(app)
    yield
    await stop_workers(app)
    for watcher in watchers:
        watcher.cancel()
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)
app.include_router(integrity.router)
app.include_router(forensics.router)
app.include_router(privacy.router)
app.include_router(audit.router)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    parts: list[bytes] = []
    body_size = 0
    too_large = False
    async for chunk in request.stream():
        body_size += len(chunk)
        if body_size > MAX_BATCH_BODY_BYTES:
            too_large = True
            parts.clear()
            break
        parts.append(chunk)
    # Un corps trop volumineux suit le rejet structurel normal, avec preuve de
    # rejet minimale et sans rétention du contenu fourni.
    raw = b"" if too_large else b"".join(parts)
    start = time.perf_counter()
    received_at = datetime.now(timezone.utc)
    # Comptage défensif : aucune valeur du lot ne doit être journalisée.
    try:
        data = json.loads(raw)
        logs = data.get("logs") if isinstance(data, dict) else None
        count = len(logs) if isinstance(logs, list) and len(logs) <= 500 else 0
    except (ValueError, UnicodeError, RecursionError):
        count = 0
    if count:
        metrics.logs_received.inc(count)
    try:
        settings = request.app.state.settings
        outcome = await ingest_batch_service(
            raw, received_at=received_at,
            client_ip=request.client.host if request.client else "",
            pool=request.app.state.db, hmac_key=settings.hmac_key, master_key=settings.master_key,
            generator_fingerprint=settings.generator_key_fingerprint, pow_window=request.app.state.pow_window,
        )
        snapshot = await request.app.state.pow_window.snapshot()
        metrics.pow_window_events.set(snapshot.events)
        metrics.pow_difficulty.set(snapshot.difficulty)
        if outcome.required_difficulty is not None:
            metrics.pow_validations.labels(result="rejected" if outcome.cause == "pow" else "accepted").inc()
        if outcome.cause is not None:
            metrics.batches.labels(result="rejected").inc()
            metrics.rejections.labels(cause=outcome.cause).inc()
            return JSONResponse({"detail": "invalid batch", "cause": outcome.cause}, status_code=outcome.http_code)
        metrics.batches.labels(result="accepted").inc()
        metrics.logs_accepted.inc(count)
        metrics.ingestion_seconds.observe(time.perf_counter() - start)
        for kind, amount in outcome.redactions.items():
            metrics.secret_redactions.labels(kind=kind).inc(amount)
        wakeup = getattr(request.app.state, "replication_wakeup", None)
        if wakeup is not None:
            wakeup.set()
        return JSONResponse({"status": "pending", "batch_id": str(outcome.batch_id)}, status_code=202)
    except Exception:
        # Ne pas journaliser l'exception ou des valeurs issues du lot.
        return JSONResponse({"detail": "ingestion unavailable"}, status_code=503)


@app.get("/storage/status")
async def storage_status(request: Request):
    try:
        return await collect_storage_status(request.app.state.db, request.app.state.minio, bucket=BUCKET)
    except Exception:
        return JSONResponse({"detail": "storage status unavailable"}, status_code=503)
