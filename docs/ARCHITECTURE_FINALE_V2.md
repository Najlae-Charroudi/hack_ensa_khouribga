# ARCHITECTURE FINALE V2 — Chronique de confiance

**Projet :** HK 2026 — Phase 1 « Chronique de confiance : prouver sans surveiller »  
**Statut :** Référence technique unique pour l’implémentation (équipe dev)  
**Date :** 2026-12-14  
**Sources consolidées :** `docs/ARCHITECTURE_REVIEW.md`, `docs/ARCHITECTURE_PROPOSITION_EQUIPE.md`, audit technique statique, sujet/règlement officiels, KIT réel (`KIT-20261214T124630Z-1-001.zip` / `KIT/socle`).

> **Avertissement de preuve** : ce document est une architecture cible validée par analyse statique. Il ne constitue pas une preuve runtime. Toute conformité finale doit être démontrée par tests (boot offline, corpus, concurrence, panne N2, corruption N1, charge, preflight/validator).

---

## 1. Résumé exécutif et verdict architectural

### Verdict
**GO conditionnel à l’implémentation** avec le protocole de cette V2.  
**NO-GO** pour toute implémentation qui : (a) prétend rollback MinIO via SQL, (b) sérialise custody par simple `SELECT ... FOR UPDATE` sur la dernière ligne, (c) ancre l’intégrité sur N1 seul, (d) écrit un lot refusé en DB/MinIO, (e) laisse PII/secrets en clair, (f) dépend d’état mémoire non durable pour l’acceptation/réplication.

### Décision finale
Construire un **monolithe modulaire FastAPI (1 seul processus API)** réutilisant le socle KIT, avec **2 workers asyncio internes idempotents** (intégrité, rattrapage/réplication). **PostgreSQL/TimescaleDB** est la source de vérité métier (acceptation, custody, audit, états de réplication, incidents, clés sujet). **MinIO N1/N2/N3** stocke les objets archivés nettoyés/chiffrés et manifestes ; N2/N3 sont WORM COMPLIANCE. La concurrence custody/audit est sérialisée par **`pg_advisory_xact_lock` transactionnel**. `hklib.py` est réutilisé sans réécriture.

### Ce que cette V2 conserve / corrige
- **Conservé de la Review** : ordre des 7 contrôles, codes HTTP, découpage modulaire, métriques, contrat d’endpoints, détails d’implémentation.
- **Conservé de la Proposition** : refus du rollback distribué DB→MinIO, advisory lock, prudence multi-process/async, préservation du socle, réalisme sur preuves.
- **Corrigé** : atomicité par phases + machine d’états persistée, custody/audit append sérialisé, intégrité ancrée hors N1, migration 002 supprimée par défaut, arborescence alignée sur le KIT réel, auth/contrats/export explicités, tension N2 explicitement arbitrée.

---

## 2. Exigences officielles et matrice de conformité

### 2.1 Exigences officielles (source: SUJET/REGLEMENT/KIT)

| ID | Exigence officielle | Source | Priorité |
|---|---|---|---|
| E-01 | Build/run offline: `docker compose build --pull=false && up -d --pull never`, réseau coupé | SUJET §règles, REGLEMENT | Bloquant |
| E-02 | `/health` healthy < 5 min; expose état `hot,n1,n2,n3` | SUJET §1/Annexe | Bloquant |
| E-03 | 7 contrôles ingestion dans l’ordre exact; codes 422/429/422/403/403/422/409 | SUJET §2 | Bloquant |
| E-04 | Lot refusé: **aucune trace** dans `events`, `custody`, MinIO; une ligne minimale `rejections` | SUJET §2/règles | Bloquant |
| E-05 | Rejeu `batch_id` déjà accepté => 409 | SUJET §2 | Bloquant |
| E-06 | PoW sur `payload_hash` annoncé; digest `SHA256(challenge:payload_hash:nonce)`; difficulté serveur 6 si fenêtre 1s <= 20000 événements (lot courant inclus), sinon 8; publier `hk_pow_difficulty` | SUJET §2 | Bloquant |
| E-07 | Signature ECDSA P-256/SHA-256 DER sur octets du tableau `logs` canonique; fingerprint SHA-256 DER SPKI | SUJET §2 | Bloquant |
| E-08 | Minimisation, pseudonymisation HMAC `HK_HMAC_KEY` (`src_ip,dst_ip,subject_id,actor`), masquage secrets avant tout stockage; compter redactions | SUJET §3 | Bloquant |
| E-09 | PII archivées chiffrées par clé sujet, clé sujet chiffrée par `HK_MASTER_KEY` | SUJET §3 | Bloquant |
| E-10 | Objet archivé = lot nettoyé/chiffré, jamais lot reçu en clair; nom conseillé `batches/<batch_id>.json` | SUJET §3 | Bloquant |
| E-11 | Écritures N1/N2/N3 terminées en < 5 s; exposer lag/writes/pending | SUJET §3 | Bloquant |
| E-12 | N1 versionné; N2/N3 WORM Object Lock COMPLIANCE 365j | SUJET §1/§3, socle | Bloquant |
| E-13 | Merkle: feuilles SHA256(canonical_json(event reçu)) ordre logs; impair=duplication dernier; parent SHA256(gauche||droite) bytes; root hex minuscule | SUJET §3 | Bloquant |
| E-14 | Custody: 1 maillon/lot accepté; hash `SHA256(previous_hash:batch_id:payload_hash:merkle_root:created_at:source_module:pow_nonce:pow_difficulty)`; genesis 64 zéros; pas de branche | SUJET §3 | Bloquant |
| E-15 | Intégrité: vérif périodique <=10s; relire N1; SHA256; comparer au hash attendu depuis custody/manifeste N2, **jamais N1**; détection <15s | SUJET §4 | Bloquant |
| E-16 | Corruption: incident `integrity_incidents` + `audit_log`, restauration auto depuis N2 (nouvelle version N1), incident clos | SUJET §4 | Bloquant |
| E-17 | Si N2 tombe: ingestion continue sans 5xx; `hk_storage_healthy{node="n2"}` passe à 0; au retour objets manquants recopiés/vérifiés <2 min | SUJET §4 | Bloquant |
| E-18 | Forensics `GET /forensics/search`: exige `X-HK-Role=investigator`, `X-HK-Case-ID` non vide, `X-HK-Reason` 20-300; sinon 403 + audit | SUJET §5 | Bloquant |
| E-19 | Résultat masqué par défaut, 100 max/page; déchiffrement seulement avec `X-HK-Approval-A/B`; export massif limité (403 ou 429) | SUJET §5 | Bloquant |
| E-20 | Preuve forensique conforme `forensic-proof.schema.json` (log, merkle_proof, custody) | SUJET §5/contrat | Bloquant |
| E-21 | `audit_log` chaîné `SHA256(previous_hash + contenu de la ligne)`; aucune PII en clair | SUJET §5 | Bloquant |
| E-22 | `POST /privacy/erase/{subject_id}`: Bearer `HK_JURY_TOKEN` + 2 approbations; détruire clé sujet (`wrapped_key=NULL`, `destroyed_at`); ne toucher ni WORM ni hash ni custody; preuve sans PII; `hk_privacy_erasure_total` | SUJET §5 | Bloquant |
| E-23 | `/storage/status` conforme `storage-status.schema.json` | SUJET §3/contrat | Bloquant |
| E-24 | 14 métriques required + 15 dashboard exposées; dashboard alimenté | SUJET §Dashboard/contrats | Bloquant |
| E-25 | Budget 4 vCPU / 6 Gio; ports API/Grafana seulement; labels rôles conservés | SUJET/compose | Bloquant |
| E-26 | Archive remise sans `.env`, venv, données, clé privée; ZIP+SHA256 | REGLEMENT §5 | Bloquant |

### 2.2 Matrice de conformité (cible V2)

| Exigence | Module V2 responsable | Mécanisme | Test de preuve |
|---|---|---|---|
| E-01,E-25 | Dockerfile/compose conservés | Pas de dépendance réseau; wheels locales | build offline + up |
| E-03-E-05 | `domain/validation.py`, `domain/ingest_service.py`, `repositories/*` | pipeline ordonné; transaction claim unique | corpus 8 cas + JSON cassé + double POST |
| E-06 | `domain/pow_window.py`, `validation.py` | fenêtre glissante lockée, lot courant inclus | rampe >20k ev/s |
| E-07,E-13,E-14 | `hklib.py` | fonctions officielles | `pytest api/tests/test_hklib.py` + recalcul |
| E-08,E-09 | `domain/privacy_crypto.py` | sanitize+HMAC+AES-GCM avant persist | scan DB/MinIO/logs |
| E-10-E-12,E-23 | `infra/minio_store.py`, `storage_service.py` | objet déterministe, manifeste, status schéma | vérif MinIO + schema |
| E-15-E-17 | `domain/integrity_service.py`, `workers.py` | hash hors N1, resync idempotent | corruption N1 + panne N2 |
| E-18-E-22 | `domain/forensics_service.py`, `erasure_service.py`, `audit_chain.py` | auth centralisée, double approbation, audit chaîné | tests 403/approvals/erase |
| E-24 | `metrics_def.py` + instrumentation | compteurs/gauges/histos réels | scrape `/metrics` sur scénarios |

---
## 3. Comparaison des deux architectures initiales

### 3.1 Points conservés

| Élément conservé | Source | Justification |
|---|---|---|
| Monolithe modulaire FastAPI | Review + Proposition | Simple, compatible socle, budget 4 vCPU/6 Gio |
| Réutilisation `hklib.py`, socle, compose, monitoring | Les deux | Réduit risque et garantit compatibilité vecteurs/offline |
| Ordre strict des 7 contrôles + codes HTTP | Review | Exigence officielle explicite |
| PostgreSQL source de vérité, MinIO N1/N2/N3 | Les deux | Aligné schéma/compose/sujet |
| Custody chaînée + audit chaîné séparé | Les deux | Traçabilité/preuve |
| Crypto-erasure par clé sujet | Les deux | Exigence P5 |
| Pas de rollback distribué DB->MinIO | Proposition | Correct techniquement (WORM/MinIO non transactionnel) |
| Advisory lock transactionnel | Proposition | Seul choix robuste pour chaîne vide + concurrence |
| Prudence multi-process / état partagé | Proposition | Fenêtre PoW 1s et verrous locaux sinon incohérents |

### 3.2 Points corrigés

| Point corrigé | Problème initial | Correction V2 |
|---|---|---|
| Atomicité ingestion | Review: “rollback DB si MinIO échoue” | Protocole par phases: claim DB transactionnel -> écritures MinIO idempotentes -> états réplication -> reprise worker |
| Sérialisation custody | Review: `FOR UPDATE` dernière ligne | `pg_advisory_xact_lock` transactionnel (custody) et lock distinct (audit) |
| Intégrité | Risque implicite d’ancrage N1 | Hash attendu = custody DB / manifeste N2; jamais N1 |
| Migration 002 | Review: `002_additional_tables.sql` par défaut | **Aucune migration 002 par défaut**; seulement index additif si prouvé nécessaire |
| Arborescence | Review omet fichiers socle | Arborescence basée sur `KIT/socle` réel + ajouts minimaux |
| Tension N2 down / <5s | Les deux flous | Décision explicite: N1+DB obligatoires pour accepter; N2 asynchrone si N2 down avec pending durable et rattrapage <2 min; N3 préféré synchrone (WORM) mais si indispo => pending durable (voir §11) |
| Auth/contrats | Incomplets | Contrats exacts sujet/schemas + auth centralisée + export limité |
| Audit hash | Formule Review non conforme | `SHA256(previous_hash + contenu_canonique_ligne)`; contenu canonique documenté |

### 3.3 Points écartés

| Point écarté | Raison |
|---|---|
| Microservices / service queue séparé | Budget/complexité inutiles |
| Queue en mémoire comme source de vérité | Perte sur crash, incompatible reprise |
| Migration 002 par défaut | Non justifiée; risque exporteurs |
| Réécriture `hklib.py` / monitoring / init_storage | Régression et non-conformité |
| Exposition DB/MinIO/Grafana admin | Interdit par sujet |
| “Accepted” si aucune écriture durable locale | Violates durabilité/preuve |

---

## 4. Architecture globale finale

### 4.1 Décision

- **Style** : Modular Monolith.
- **API** : FastAPI, 1 process uvicorn (`--host 0.0.0.0 --port 8080`), pas de multi-worker gunicorn par défaut.
- **Workers internes** : 2 boucles asyncio dans le même process:
  - `integrity_worker` : vérification périodique + traitement incidents.
  - `replication_worker` : rattrapage N2/N3/pending + mise à jour métriques réplication.
- **Source de vérité** : PostgreSQL/TimescaleDB (métadonnées, acceptation, custody, audit, incidents, clés sujet, états réplication).
- **Stockage objet** : MinIO N1 (warm, versionné), N2/N3 (cold, WORM COMPLIANCE, rétention 365j).
- **Sérialisation** : `pg_advisory_xact_lock` (clé fixe custody; clé fixe audit).
- **Crypto/lib** : `hklib.py` + `cryptography` (AES-GCM/HKDF ou enveloppe simple via Fernet-like AES-GCM explicite).

### 4.2 Justification

Le jury évalue un système offline, budgeté, avec pannes et concurrence. Un monolithe modulaire minimise la latence inter-services et les états distribués. Les verrous/compteurs en mémoire sont acceptables uniquement pour optimisation locale (fenêtre PoW) car il n’y a qu’un process API; la vérité d’acceptation/réplication reste en DB.

## 5. Diagramme Mermaid des composants

```mermaid
flowchart LR
  C[Client / Générateur / Jury] -->|HTTP :19443| API[FastAPI Monolith]
  subgraph APP[API process]
    R[Routes] --> S[Domain Services]
    S --> V[Validation + Privacy/Crypto]
    S --> REPO[Repositories SQL]
    S --> STO[MinIO Store Adapter]
    W1[Integrity Worker] --> S
    W2[Replication Worker] --> S
  end

  REPO --> PG[(TimescaleDB hot)]
  STO --> N1[(MinIO N1 warm versionné)]
  STO --> N2[(MinIO N2 cold WORM)]
  STO --> N3[(MinIO N3 cold WORM)]

  API -->|/metrics| PROM[Prometheus]
  EXP1[postgres-exporter] --> PG
  EXP2[blackbox/cadvisor/node-exporter/minio metrics] --> PROM
  PROM --> G[Grafana jury/wargame]
```

```mermaid
sequenceDiagram
  autonumber
  participant J as Jury/Client
  participant A as API
  participant D as Domain
  participant P as PostgreSQL
  participant M as MinIO N1/N2/N3
  J->>A: POST /ingest/batch
  A->>D: parse + validate (7 contrôles)
  alt rejet
    D->>P: INSERT rejection proof
    D-->>A: 4xx/422/429
  else accepté
    D->>P: BEGIN + advisory_xact_lock(custody)
    D->>P: claim batch + insert custody/events + replication_state=pending
    D->>P: COMMIT
    D->>M: put object/manifests idempotents (N1,N3,N2)
    D->>P: update replication_state per node
    D-->>A: 202 accepted
  end
```
## 6. Arborescence exacte du projet (basée sur le KIT réel)

### 6.1 Base officielle (à conserver)
La base de travail est la copie de `KIT/socle` produite par `KIT/scripts/creer-equipe.py` (ne pas recréer une arborescence parallèle).

```text
HK2026_<team>/                         # copie de KIT/socle
├── .dockerignore                      # OFFICIEL conserver
├── .gitignore                         # OFFICIEL conserver
├── .env.example                       # OFFICIEL conserver (noms HK_* exacts)
├── docker-compose.yml                 # OFFICIEL conserver (labels/budget/ports)
├── README.md                          # Documentation de l'équipe
├── PREUVES.md                         # Preuves constatées par l'équipe
├── preuves/                           # captures/exports/preuves
├── api/
│   ├── Dockerfile                     # OFFICIEL conserver
│   ├── requirements.txt               # OFFICIEL conserver (pas de dep réseau)
│   ├── app/
│   │   ├── __init__.py                # OFFICIEL conserver
│   │   ├── main.py                    # OFFICIEL point d’entrée (à refactorer prudemment)
│   │   ├── hklib.py                   # OFFICIEL conserver INCHANGÉ
│   │   ├── init_storage.py            # OFFICIEL conserver INCHANGÉ
│   │   ├── settings.py                # AJOUT (extraction Settings)
│   │   ├── metrics_def.py             # AJOUT (métriques + labels)
│   │   ├── deps.py                    # AJOUT (DB/minio/auth/contexte)
│   │   ├── workers.py                 # AJOUT (2 workers)
│   │   ├── routes/
│   │   │   ├── __init__.py
│   │   │   ├── ingest.py
│   │   │   ├── storage.py
│   │   │   ├── integrity.py
│   │   │   ├── forensics.py
│   │   │   ├── privacy.py
│   │   │   └── audit.py
│   │   ├── domain/
│   │   │   ├── __init__.py
│   │   │   ├── models.py
│   │   │   ├── errors.py
│   │   │   ├── validation.py
│   │   │   ├── pow_window.py
│   │   │   ├── privacy_crypto.py
│   │   │   ├── audit_chain.py
│   │   │   ├── ingest_service.py
│   │   │   ├── storage_service.py
│   │   │   ├── integrity_service.py
│   │   │   ├── forensics_service.py
│   │   │   └── erasure_service.py
│   │   └── infra/
│   │       ├── __init__.py
│   │       ├── minio_store.py
│   │       └── repositories/
│   │           ├── __init__.py
│   │           ├── events_repo.py
│   │           ├── custody_repo.py
│   │           ├── rejections_repo.py
│   │           ├── audit_repo.py
│   │           ├── incidents_repo.py
│   │           └── subject_keys_repo.py
│   └── tests/
│       ├── test_hklib.py              # OFFICIEL conserver
│       ├── test_validation.py         # AJOUT équipe
│       ├── test_privacy_crypto.py     # AJOUT équipe
│       └── test_audit_chain.py        # AJOUT équipe
├── db/
│   └── migrations/
│       └── 001_socle.sql              # OFFICIEL conserver INCHANGÉ
├── monitoring/                        # OFFICIEL conserver INCHANGÉ
└── vendor/                            # OFFICIEL conserver INCHANGÉ
```

### 6.2 Fichiers explicitement non modifiés
- `api/app/hklib.py`
- `api/app/init_storage.py`
- `api/app/__init__.py` (sauf nécessité absolue; de préférence non)
- `api/tests/test_hklib.py`
- `db/migrations/001_socle.sql`
- `monitoring/**` (y compris `monitoring/grafana/jury/`)
- `vendor/**`
- contrats/corpus/vecteurs/scripts du KIT (ils restent côté KIT, pas copiés dans le rendu)

### 6.3 Règle migration
**Aucune migration 002 par défaut.** Les tables 001 couvrent le MVP. Si un besoin bloquant apparaît (ex: index), migration additive unique `002_indexes_optional.sql` testée sur base neuve, sans toucher aux colonnes lues par postgres-exporter.

---

## 7. Responsabilités des modules

| Module | Responsabilité | Entrées | Sorties | Erreurs/Comportement |
|---|---|---|---|---|
| `main.py` | Composition app, lifespan, middleware, `/health`, `/metrics`, inclusion routers, start/stop workers | env, app.state | app FastAPI | ne contient pas de logique crypto métier |
| `settings.py` | Lecture `HK_*` | env | objet Settings immuable | valeurs manquantes -> défauts sûrs locaux, mais jury injecte les siennes |
| `metrics_def.py` | Déclaration 14+15 métriques + init labels | aucun | registre métriques | `hk_chain_valid` non initialisé à 1 |
| `deps.py` | Dépendances FastAPI (db, minio, auth, client_ip) | Request/app.state | objets contexte | auth failures -> exceptions mappées 401/403 |
| `routes/*` | HTTP uniquement: parsing, auth, appel service, mapping code JSON | requête HTTP | JSONResponse | pas d’accès SQL direct complexe |
| `domain/validation.py` | 7 contrôles P2 dans l’ordre | batch brut + now + settings + compteur fenêtre | `ValidatedBatch` ou `Rejection` | premier échec uniquement |
| `domain/pow_window.py` | Fenêtre glissante 1s | timestamps/tailles lots | difficulté, compteur fenêtre | protégé par `asyncio.Lock` |
| `domain/privacy_crypto.py` | Redaction, pseudonymisation, chiffrement sujet, wrap/unwrap clé | event, secret master, hmac key | event sanitisé, clés enveloppées | jamais de secret en clair retourné/loggé |
| `domain/ingest_service.py` | Orchestration ingestion atomique côté DB | ValidatedBatch | résultat accepté/rejeté | aucune écriture métier sur rejet |
| `domain/integrity_service.py` | Vérif/réparation/rattrapage | DB+MinIO | incidents/statut | idempotent, lock |
| `domain/forensics_service.py` | Recherche/preuve masquée/déchiffrement contrôlé | query+headers | preuve conforme schéma | refus audités |
| `domain/erasure_service.py` | Crypto-effacement/statut | subject_id+headers | preuve/status | idempotent, sans PII |
| `domain/audit_chain.py` | Construction hash chaîne audit | entrée canonique + previous_hash | entrée chaînée | format canonique stable |
| `infra/minio_store.py` | put/get/stat/list/copy objets & manifests | bytes/keys | metadata sha256/version | `to_thread`, erreurs typées |
| `infra/repositories/*` | SQL paramétré, transactions, locks | connexions | lignes/domain objects | pas de SQL dans routes |
| `workers.py` | Boucles périodiques + arrêt propre | app.state | tâches async | exceptions loggées sans payload sensible |

### Interfaces internes (à geler avant code)

```python
# domain/models.py (signatures indicatives)
class RejectionCause(str, Enum):
    structure='structure'; pow='pow'; hash='hash'; key='key'; signature='signature'; clock='clock'; replay='replay'

@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    cause: RejectionCause | None = None
    http_code: int | None = None
    batch: dict | None = None  # normalisé

# domain/validation.py
def validate_batch(raw_body: bytes | dict, *, received_at: datetime, client_ip: str, settings: Settings, pow_window: PowWindow) -> ValidationResult: ...

# domain/privacy_crypto.py
def pseudonymize_subject(value: str, hmac_key: str) -> str: ...
def sanitize_event(event: dict, hmac_key: str) -> tuple[dict, dict[str,int]]: ...  # event_sanitized, redaction_counts
def encrypt_sensitive_fields(event: dict, subject_key: bytes) -> dict: ...
def ensure_subject_key(conn, subject_pseudo: str, master_key: bytes) -> tuple[bytes, bool]: ...  # key, created

# domain/ingest_service.py
async def ingest_batch(raw_body: bytes, *, client_ip: str, ctx: AppContext) -> IngestOutcome: ...

# domain/integrity_service.py
async def run_integrity_once(ctx: AppContext, *, trigger: str) -> IntegrityReport: ...

# domain/audit_chain.py
def build_audit_entry(previous_hash: str, payload: dict) -> dict: ...  # adds payload_canonical/current_hash
```

Convention d’erreurs: `DomainError(code='invalid_signature', http=403, cause='signature', safe_message='invalid batch')`. Les routes ne renvoient jamais de stacktrace ni contenu batch.
## 8. Architecture des données et rôle de chaque table

### 8.1 Tables officielles (001_socle.sql — conserver)

| Table | Rôle | Colonnes clés / contraintes | Règles |
|---|---|---|---|
| `events` | Hot store 24h, événements acceptés minimisés/pseudonymisés/masqués | `received_at` (hypertable), `log_id`, `batch_id`, `event_ts`, `src_ip_pseudo`, `dst_ip_pseudo`, `subject_pseudo`, `actor_pseudo`, `content_masked`, `leaf_index`, `leaf_hash` | Aucune PII/secret en clair. Rétention 24h (policy). |
| `custody` | Maillon par lot accepté | `batch_id UNIQUE`, `previous_hash UNIQUE`, `current_hash UNIQUE`, `merkle_root`, `payload_hash`, `storage JSONB`, `integrity_status`, `last_verified_at` | Append-only logique. Jamais de mise à jour sauf champs statut intégrité/storage/vérification. |
| `rejections` | Preuve minimale de refus | `at, batch_id, sender_pseudo, cause, http_code` | Pas de contenu de lot. `batch_id` peut être NULL si non extractible. |
| `audit_log` | Journal chaîné sensible | `action, role, case_id, reason, result, details JSONB, previous_hash, current_hash UNIQUE` | Aucune PII. Append-only. |
| `integrity_incidents` | Incidents corruption/restauration | `batch_id, node, object_key, expected_sha256, found_sha256, status, detected_at, resolved_at` | `status`: open/restored/failed. |
| `subject_keys` | Clés sujet pour crypto-effacement | `subject_pseudo PK, wrapped_key BYTEA NULL, created_at, destroyed_at` | `wrapped_key=NULL` après erase. Aucune identité claire. |

### 8.2 Usage du champ `custody.storage` (JSONB, déjà prévu)

Format recommandé (compatible schéma interne, pas exposé publiquement tel quel) :

```json
{
  "n1": {"key":"batches/<batch_id>.json","version_id":"...","sha256":"<hex>","status":"ok","synced_at":"..."},
  "n2": {"key":"batches/<batch_id>.json","version_id":null,"sha256":"<hex>","status":"pending|ok|failed","synced_at":null},
  "n3": {"key":"batches/<batch_id>.json","version_id":null,"sha256":"<hex>","status":"ok","synced_at":"..."}
}
```

Règle: `sha256` est le hash des octets archivés exacts. `status` sert au rattrapage. Les updates sont idempotents.

### 8.3 Aucune nouvelle table par défaut
La V2 n’ajoute pas de table. Les états de réplication/rattrapage sont portés par `custody.storage` + métriques. (Si un blocage réel apparaît, migration additive index-only possible, validée sur base neuve.)

---

## 9. Contrats API et comportement des endpoints

> Les chemins et sémantiques ci-dessous sont **officiels** (SUJET/Annexe). Les corps de réponse non imposés par schéma sont des décisions d’implémentation minimales.

| Méthode | Route | Auth | Entrée | Succès | Erreurs | Notes |
|---|---|---|---|---|---|---|
| GET | `/health` | aucune | - | 200 `healthy/degraded`, 503 `unhealthy` | - | Dépendances `hot,n1,n2,n3`. Déjà fourni. |
| GET | `/metrics` | aucune | - | 200 Prometheus text | - | Déjà fourni. |
| POST | `/ingest/batch` | aucune (authenticité par signature+fingerprint) | JSON batch | 202 (recommandé) ou 200 JSON `{status:"accepted",batch_id,...}` | 422/429/403/409 selon 1er échec | Aucun side-effect sur rejet sauf `rejections`. |
| GET | `/storage/status` | aucune (lecture état) | - | 200 JSON conforme `storage-status.schema.json` | 500 seulement bug interne (à éviter) | Champs exacts requis. |
| GET | `/integrity/status` | aucune | - | 200 JSON `{last_verification_at, incidents_open, incidents_total, last_result,...}` | - | Doit refléter état réel. |
| POST | `/integrity/verify` | `Authorization: Bearer <HK_JURY_TOKEN>` | - | 200 JSON rapport | 401/403 si token absent/mauvais | Déclenche vérif immédiate (idempotente). |
| GET | `/forensics/search` | `X-HK-Role: investigator` + `X-HK-Case-ID` non vide + `X-HK-Reason` 20-300 | `q`, `limit`, `offset/page` | 200 JSON conforme `forensic-proof.schema.json` (ou liste paginée de preuves; **point à confirmer** si multi-résultats) | 403 refus (rôle/case/reason/approbation/export), 429 si politique rate/limite | Masqué par défaut. |
| POST | `/privacy/erase/{subject_id}` | Bearer jury + `X-HK-Approval-A/B` | path `subject_id` | 200 JSON preuve sans PII | 401/403 auth/approvals, 404 si inconnu (option), 409/200 idempotent | Détruit clé sujet; ne touche pas WORM/hash/custody. |
| GET | `/privacy/status/{subject_id}` | Bearer jury recommandé (décision) / ou selon besoin | path | 200 JSON `{subject_pseudo, status:"active|erased|unknown", destroyed_at}` | 403 si policy | Aucune PII. |
| GET | `/audit/access` | `X-HK-Role: investigator` | filtres `action,result,from,to,limit,offset` | 200 JSON liste paginée | 403 | Ne renvoie pas PII. |

### 9.1 Décisions d’interface (à confirmer si jury teste strictement)

- **Forensics response shape** : le schéma `forensic-proof.schema.json` décrit une preuve unique (`query,log,merkle_proof,custody`). Pour une recherche multi-résultats, décision V2: retourner `{query, results:[{log,merkle_proof,custody}], page, limit, total}` **ou** si le validateur/jury attend le schéma racine unique, retourner le premier résultat conforme et paginer via paramètres. **À confirmer avec corpus/validator/jury**. Implémenter un adaptateur de format configurable en interne.
- **`/privacy/status` auth** : sujet non sensible en soi car pseudonymisé en sortie; exiger Bearer jury par défaut (défense en profondeur).

---

## 10. Pipeline d’ingestion détaillé (7 contrôles, ordre exact)

### 10.1 Ordre officiel (non modifiable)

| Ordre | Contrôle | Condition d’échec | HTTP | Cause rejet | Métrique |
|---:|---|---|---:|---|---|
| 1 | Structure JSON / schéma / 1..500 events | JSON invalide, champs manquants/types, >500 | 422 | `structure` | `hk_rejections_total{structure}` |
| 2 | Proof of Work sur `payload_hash` annoncé | digest insuffisant pour difficulté serveur exigée | 429 | `pow` | `hk_pow_validations_total{rejected}` + rejection |
| 3 | Hash du tableau `logs` canonique == `payload_hash` annoncé | mismatch | 422 | `hash` | rejection |
| 4 | Fingerprint clé == `HK_GENERATOR_KEY_FINGERPRINT` | mismatch | 403 | `key` | rejection |
| 5 | Signature ECDSA valide avec cette clé | invalide | 403 | `signature` | rejection |
| 6 | Fraîcheur `created_at` à < 120s (passé/futur) | hors fenêtre | 422 | `clock` | rejection |
| 7 | Rejeu: `batch_id` jamais accepté | déjà accepté | 409 | `replay` | rejection |

### 10.2 Pseudocode nominal

```text
receive raw bytes
received_at = now_utc()
accepted_count_before = events_in_last_1s_window()   # fenêtre glissante
parse JSON defensively -> if fail: reject(structure,422)
validate schema structure/count -> reject(structure,422)
extract batch_id/source_module for rejection context if possible
compute required_difficulty = 8 if (accepted_count_before + len(logs)) > 20000 else 6
set hk_pow_window_events / hk_pow_difficulty
check PoW using announced payload_hash, challenge, nonce, required_difficulty -> reject(pow,429)
recompute payload_hash from canonical(logs) -> compare announced -> reject(hash,422)
check key_fingerprint(public_key) == env fingerprint -> reject(key,403)
verify_signature(public_key, logs, signature) -> reject(signature,403)
check abs(received_at - created_at) < 120s -> reject(clock,422)
BEGIN TX
  pg_advisory_xact_lock(CUSTODY_LOCK)
  if batch_id exists in custody: ROLLBACK reject(replay,409)
  sanitize+encrypt+build merkle+custody hash+object bytes
  insert events rows + custody row (replication pending)
COMMIT
write object/manifests to MinIO (idempotent)
update replication statuses/metrics
return 202
```

### 10.3 Comportement d’erreur

| Cas | Comportement | Side-effect autorisé |
|---|---|---|
| JSON cassé | 422 `structure`, `batch_id/source_module` inconnus si absents | 1 ligne `rejections` |
| Echec contrôle 2-7 | HTTP du contrôle, arrêt immédiat | 1 ligne `rejections`, métriques rejet/pow |
| Conflit UNIQUE `batch_id` en DB (course) | map 409 `replay` | aucune ligne `events/custody`; ligne rejection replay |
| Erreur écriture MinIO après commit DB | lot accepté conservé, statut réplication `pending/failed`, worker retry | DB acceptée + audit incident interne optionnel |
| Erreur avant commit DB | rollback DB, aucun objet écrit | ligne rejection `structure`/`internal` **non** (sauf vrai rejet de validation); retourner 500 contrôlé seulement si bug |

Règle: **un lot rejeté (validation métier) ne produit jamais d’objet MinIO ni de ligne events/custody**.
## 11. Protocole de stockage et réplication N1/N2/N3

### 11.1 Objets stockés

| Objet | Clé | Contenu | Source |
|---|---|---|---|
| Objet lot | `batches/<batch_id>.json` | lot **nettoyé**, PII chiffrées, métadonnées minimales | généré après validation |
| Manifeste | `batches/<batch_id>.manifest.json` | `batch_id, payload_hash, merkle_root, leaves_count, object_sha256, created_at, source_module, key_fingerprint, custody_hash` | généré après validation |

`object_sha256` = SHA-256 des octets exacts de `batches/<batch_id>.json` tels qu’écrits.

### 11.2 Machine d’états (réplication par nœud)

États dans `custody.storage.<node>.status`:

| État | Signification |
|---|---|
| `pending` | écriture en attente de réplication |
| `ok` | objet+manifeste présents, hash vérifié |
| `failed` | dernière tentative en échec (sera retentée) |

Transitions: `pending -> ok`, `pending -> failed -> pending -> ok`.

### 11.3 Protocole nominal (N2 sain)

1. Après COMMIT DB (lot accepté), construire bytes objet/manifeste (déterministes).
2. PUT N1 (versionné) objet+manifeste. Capturer `version_id`/etag si dispo, calculer sha256 local.
3. PUT N3 (WORM) objet+manifeste. Si déjà existant, comparer sha256: identique => ok (idempotent), différent => incident.
4. PUT N2 (WORM) objet+manifeste. Même règle.
5. Mettre à jour `custody.storage` par nœud (`ok`, sha256, synced_at).
6. Exposer métriques: `hk_replication_writes_total{node,result}`, `hk_replication_lag_seconds{node}`, `hk_replication_pending_objects{node}`.

### 11.4 Point critique: N2 indisponible (tension officielle)

**Exigences officielles en tension** :
- “écritures N1/N2/N3 doivent être terminées en moins de 5 s” (SUJET §3) — nominal.
- “Si N2 tombe: l’ingestion continue sans aucune erreur 5xx... au retour de N2 les objets manquants y sont recopiés/vérifiés en moins de 2 minutes” (SUJET §4).

**Décision V2 (architecturale)** :
- **Nominal (N2 sain)** : écrire N1, N2, N3 avant réponse 202; objectif <5s.
- **N2 indisponible détecté** : ne pas bloquer l’acceptation. Écrire N1 et N3 de façon synchrone; marquer N2 `pending` en DB; répondre 202 si N1+DB sont durables. Le worker de rattrapage recopie N2 au retour et vérifie.
- **N3 indisponible** (non explicitement testé, mais possible): même traitement que N2 (pending + resync), car N3 est aussi WORM. N1+DB restent minimum d’acceptation.
- **N1 indisponible** : refuser l’ingestion avec erreur contrôlée (503/500 évité si possible; **point à confirmer** — préférable 503) car N1 est cible de vérification active et stockage chaud de référence opérationnelle.

**Justification** : impossible de satisfaire simultanément “écrire sur N2 tombé en <5s” et “continuer sans 5xx”. La priorité sécurité/disponibilité impose de ne pas perdre un lot valide accepté; la durabilité est assurée par DB + N1 + N3, et la conformité N2 est rétablie par rattrapage <2 min.

**Limite / confirmation organisateurs** : si le jury exige littéralement la présence physique sur N2 au moment du 202 même pendant panne, cette décision échoue. À confirmer. La V2 choisit l’interprétation la plus cohérente avec E-17.

### 11.5 Idempotence et WORM

- Clé déterministe par batch: `batches/<batch_id>.json`.
- Si objet existe sur N2/N3: lire metadata/hash; si hash identique -> considérer `ok`; si différent -> `integrity_incident` + alerte (ne pas écraser WORM).
- Ne jamais supprimer/overwrite WORM.
- Rejouer un PUT après crash est sûr uniquement avec contrôle “same content”.

### 11.6 Rattrapage (worker)

```mermaid
flowchart TD
  A[replication_worker tick] --> B[select custody rows where any node pending/failed]
  B --> C{N2 healthy?}
  C -- no --> D[update lag/pending metrics; sleep]
  C -- yes --> E[for each pending object]
  E --> F[read source bytes from N1 or reconstruct from DB if needed]
  F --> G[verify sha256 == custody.storage.source.sha256]
  G --> H[put missing node idempotent]
  H --> I[verify remote sha256]
  I --> J[update custody.storage.node=ok + metrics]
```

SLA cible: objets manquants recopiés/vérifiés <2 min après retour N2.

---

## 12. Protocole de custody et chaîne d’audit

### 12.1 Custody chain (obligatoire)

- **Déclencheur** : lot accepté uniquement.
- **Contenu hashé** (ordre exact officiel): `previous_hash:batch_id:payload_hash:merkle_root:created_at:source_module:pow_nonce:pow_difficulty`.
- **Genesis** : `previous_hash = "000...000"` (64 zéros).
- **Sérialisation** : `pg_advisory_xact_lock(hashtext('hk_custody_chain'))` dans la transaction d’acceptation.
- **Atomicité** : insertion `custody` + insertion `events` dans la même transaction.
- **Conflits** : `batch_id` déjà présent => 409, pas d’effets partiels.

### 12.2 Audit chain

- **Déclencheur** : recherche forensique, refus forensique, accès déchiffré, export, effacement, incident intégrité, restauration, erreurs auth sensibles.
- **Formule** : `current_hash = SHA256(previous_hash + contenu_canonique_ligne)` (exigence sujet).
- **Contenu canonique (décision V2)** : JSON canonique UTF-8 (`hklib.canonical_json`) du payload:
  ```json
  {"seq_intent":null,"at":"<iso8601>","action":"...","role":"...","case_id":"...","reason":"...","result":"...","details":{...sans PII...}}
  ```
  `previous_hash` est préfixé comme chaîne bytes avant le JSON (conforme “previous_hash + contenu de la ligne”). Le format est documenté dans README.
- **Sérialisation** : `pg_advisory_xact_lock(hashtext('hk_audit_chain'))`.
- **Append-only** : aucun UPDATE/DELETE.

### 12.3 Vérification des chaînes

- Recalcul custody: charger `custody` ordonné `seq asc`, recalculer avec `hklib.custody_hash`.
- Recalcul audit: charger `audit_log` ordonné `seq asc`, recalculer SHA256(previous + canonical(payload)).
- `hk_chain_valid{chain="custody"|"audit"}` = 1 si intact, 0 sinon (après vérification réelle).

---
## 13. Cryptographie, HMAC, AES-GCM et gestion des clés

### 13.1 Inventaire cryptographique

| Usage | Algo | Source | Règle |
|---|---|---|---|
| Canonicalisation/hashes | SHA-256, canonical JSON | `hklib.py` | Ne pas réimplémenter |
| Signature lot | ECDSA P-256 / SHA-256 / DER | `hklib.py` | Vérifier sur `logs` canoniques |
| Fingerprint clé | SHA-256 DER SPKI | `hklib.py` | Comparer lowercase à `HK_GENERATOR_KEY_FINGERPRINT` |
| PoW | SHA-256 digest hex/leading zero bits | `hklib.py` | Difficulté serveur |
| Merkle | SHA-256 bytes concat | `hklib.py` | Lot reçu |
| Custody hash | SHA-256 | `hklib.py` | Champs officiels |
| Pseudonymisation | HMAC-SHA256(key=`HK_HMAC_KEY`, value) tronqué 16 | `hklib.py` | Jamais SHA-256 simple |
| Chiffrement PII archive | AES-256-GCM (clé 32 bytes par sujet) | `cryptography` | Nonce aléatoire par champ/objet; AAD inclut `batch_id`+`subject_pseudo` |
| Protection clé sujet | AES-256-GCM avec clé dérivée de `HK_MASTER_KEY` (HKDF-SHA256, salt fixe projet+version) ou master key 32 bytes directe | `cryptography` | `wrapped_key` en DB; jamais en clair |
| Audit hash | SHA-256 | stdlib/hklib | contenu canonique documenté |

### 13.2 Cycle de vie des clés sujet

```mermaid
stateDiagram-v2
  [*] --> absent
  absent --> active: première ingestion sujet (générer clé aléatoire 32B, wrapper, stocker)
  active --> active: réutilisation pour nouvelles ingestions
  active --> erased: POST /privacy/erase (approval+bearer)
  erased --> erased: erase idempotent
  erased --> blocked: nouvelle ingestion même sujet (politique V2)
```

**Décision V2** : une fois un sujet effacé, une nouvelle ingestion du même sujet est **refusée pour écriture PII déchiffrable historique** ou traitée en mode “nouvelle identité cryptographique impossible à relier aux anciennes données” — **point à confirmer**. Recommandation sûre: créer une nouvelle clé versionnée uniquement pour données futures **sans jamais** permettre déchiffrement des anciens objets; anciens objets restent illisibles. Implémenter avec `subject_keys.key_version` seulement si migration additive validée; sinon conserver statut erased et stocker uniquement données non ré-identifiables (à confirmer). Par défaut MVP: si sujet erased -> ingérer événements en marquant sujet comme `erased_subject` pseudonymisé et ne pas ré-envelopper d’ancienne clé.

### 13.3 Gestion des secrets

- Secrets sources: env (`HK_*`) uniquement.
- Interdits en logs: body batch, free_text brut, clés, tokens, approvals, IP/subject/actor en clair.
- Logs d’erreur: type d’erreur + identifiant interne, pas de payload.
- Ne jamais renvoyer `HK_*` dans réponses.

---

## 14. Masquage des secrets et protection des données personnelles

### 14.1 Pipeline privacy (avant toute persistance)

1. **Minimisation** : conserver champs nécessaires (`log_id,timestamp,source_type,source_node,action,status,event_type` + champs sensibles traités).
2. **Pseudonymisation** (index/recherche DB) : `pseudo = hklib.pseudonym(HK_HMAC_KEY, value, 16)` pour `src_ip,dst_ip,subject_id,actor`.
3. **Masquage secrets** dans `free_text`/champs texte: regex/patterns pour token, password, cookie, api key, private key. Remplacer par `[SECRET:<kind>]`.
4. **Chiffrement PII archivées** : chiffrer valeurs sensibles du lot archivé (au minimum champs PII originaux nécessaires à preuve forensique; jamais en clair). Stocker dans objet archive JSON chiffré.
5. **Persistance** : DB reçoit versions pseudonymisées/masquées; MinIO reçoit objet chiffré/nettoyé; aucun log brut.

### 14.2 Règles de non-fuite

| Zone | Autorisé | Interdit |
|---|---|---|
| `events` | pseudos, content masqué | IP/subject/actor clair, secrets |
| `custody/audit_log/rejections` | IDs techniques, hashes, pseudos | PII/secrets |
| MinIO objet/manifeste | PII chiffrées, hashes | PII/secrets en clair |
| logs applicatifs | codes/latences/compteurs | payloads, secrets |
| réponses API | champs contrats | secrets/PII inutiles |

### 14.3 Test obligatoire
Après ingestion du corpus secret: recherche regex (`password`, `Bearer`, `AKIA`, `BEGIN PRIVATE KEY`, IP/source claire) dans DB dump, objets MinIO, logs conteneur => zéro résultat.

---

## 15. Merkle Tree et preuves d’intégrité

### 15.1 Construction

- Feuilles = `SHA256(hklib.canonical_json(event_recu))` dans l’ordre du tableau `logs` reçu.
- Arbre binaire; niveau impair => duplication du dernier hash.
- Parent = `SHA256(left_bytes || right_bytes)`.
- Root = hex minuscule.
- Utiliser `hklib.merkle_leaves/merkle_root/merkle_proof`.

### 15.2 Preuve forensique

`merkle_proof` réponse:
```json
{
  "leaf_hash":"<64hex>",
  "siblings":[{"position":"left|right","hash":"<64hex>"}],
  "root":"<64hex>",
  "valid":true
}
```

Validation: recalcul côté service via `hklib.verify_merkle_proof` avant réponse.

### 15.3 Deux hash distincts

| Hash | Porte sur | Usage |
|---|---|---|
| `payload_hash` | canonical(`logs` reçus) | signature, PoW, custody |
| `merkle_root` | feuilles événements reçus | preuve appartenance |
| `object_sha256` | octets exacts objet archivé | intégrité stockage/réplication |

Ne jamais substituer l’un à l’autre.
## 16. Détection de corruption et restauration depuis N2

### 16.1 Décision

Le vérificateur compare les **octets réellement relus depuis N1** au **hash de confiance** stocké en DB (`custody.storage.n1.sha256`) et recoupé avec le manifeste/N2. **N1 n’est jamais source de vérité**.

### 16.2 Flux

```mermaid
flowchart TD
  A[Integrity worker / POST /integrity/verify] --> B[lock integrity]
  B --> C[lister objets/lots à vérifier]
  C --> D[lire bytes N1]
  D --> E[sha256(bytes N1)]
  E --> F{== hash attendu custody/manifest N2 ?}
  F -- oui --> G[update last_verified_at, status=valid]
  F -- non --> H[INSERT integrity_incidents open + audit]
  H --> I[lire source saine N2]
  I --> J{N2 hash == attendu ?}
  J -- oui --> K[restaurer N1 (nouvelle version) idempotent]
  K --> L[re-vérifier N1]
  L --> M[clore incident restored + audit + metrics]
  J -- non --> N[incident failed + alerte + audit]
```

### 16.3 Règles

| Cas | Action | Métriques/Audit |
|---|---|---|
| Hash OK | `custody.integrity_status='valid'`, `last_verified_at=now` | `hk_integrity_objects_verified_total++`, `hk_integrity_last_verification_timestamp` |
| Hash KO N1 | créer incident `open` | `hk_integrity_incidents_total++`, audit `integrity_incident/failed` ou detected |
| Restauration OK | copier N2->N1, revérifier, clore | `hk_restorations_total{source="n2",target="n1"}++`, audit `restore/success` |
| N2 indisponible/corrompu | incident `failed`, pas de faux OK | audit `restore/failed` |

Limite: si N2 est aussi corrompu (cas extrême), on signale `failed`; pas de suppression WORM. N2 est considéré “source fiable” quand son objet existe, est lisible, et son sha256 correspond au hash de custody/manifeste accepté.

---

## 17. Comportement en cas d’indisponibilité de N2

| Phase | Comportement attendu | Endpoints/Métriques |
|---|---|---|
| N2 down avant ingestion | Ingestion continue sans 5xx. DB+N1+N3 écrits; N2 marqué `pending` | `/ingest/batch` 202; `hk_storage_healthy{n2}=0`; `hk_replication_pending_objects{n2}>0` |
| Pendant panne | Health signale N2 unhealthy | `/health` degraded; `/storage/status` n2.healthy=false |
| Retour N2 | Worker resync recopie objets pending, vérifie sha256 | pending retombe; `hk_replication_lag_seconds{n2}` baisse; `hk_replication_writes_total{n2,ok}` monte |
| SLA | Objets manquants recopiés/vérifiés < 2 min | test chronométré |

**Invariant** : jamais de 5xx causé par N2 down sur lot valide; jamais de perte silencieuse (pending durable en DB).

---

## 18. Forensics, authentification et double approbation

### 18.1 Matrice d’accès

| Action | Headers requis | Validation serveur | Refus |
|---|---|---|---|
| Recherche forensique | `X-HK-Role: investigator`, `X-HK-Case-ID` non vide, `X-HK-Reason` 20-300 | tous présents et valides | 403 + audit `forensic_denied` |
| Déchiffrement contenu | headers recherche + `X-HK-Approval-A==HK_APPROVAL_A` + `X-HK-Approval-B==HK_APPROVAL_B` | comparaison exacte aux secrets env; A et B doivent être tous deux présents et valides (et distincts par configuration) | 403 + audit |
| Export massif | auth recherche | limite documentée (`limit<=100`, page bornée; total fenêtre configurable) | 403 ou 429 + audit |
| Erase | `Authorization: Bearer HK_JURY_TOKEN` + approvals A+B | bearer exact, approvals exactes | 401/403 |
| Integrity verify | `Authorization: Bearer HK_JURY_TOKEN` | bearer exact | 401/403 |
| Audit access | `X-HK-Role: investigator` | rôle exact | 403 |

### 18.2 Double approbation (décision)

- Vérification **côté serveur uniquement**.
- `A` valide ssi égal à `HK_APPROVAL_A`; `B` valide ssi égal à `HK_APPROVAL_B`.
- Les deux doivent être fournis.
- Rejeter si l’un manque; ne pas accepter “A==B” comme preuve de deux personnes si les valeurs attendues sont différentes (config jury). Si config identique (anormal), documenter le risque; ne pas le coder en dur.
- Journaliser l’action avec résultat, sans valeurs d’approbation.

### 18.3 Réponse forensics

- Par défaut: contenu masqué (`[REDACTED]` ou champs minimaux), aucune PII claire.
- Avec 2 approbations: contenu déchiffré autorisé, audit `forensic_access/allowed`.
- Preuve conforme `forensic-proof.schema.json`: `query`, `log{log_id,content}`, `merkle_proof{leaf_hash,siblings[],root,valid}`, `custody{batch_id,source_module,received_at,storage_nodes,chain_valid,signature_valid,integrity_status}`.

---

## 19. Crypto-erasure

### 19.1 Flux

```mermaid
sequenceDiagram
  participant J as Jury/Admin
  participant A as API
  participant D as ErasureService
  participant P as PostgreSQL
  participant Au as Audit
  J->>A: POST /privacy/erase/{subject_id} (Bearer + A+B)
  A->>D: validate auth + approvals
  D->>P: BEGIN + lock audit
  D->>P: select subject_keys by subject_pseudo
  D->>P: wrapped_key=NULL, destroyed_at=now()
  D->>Au: append audit erase success (no PII)
  D->>P: COMMIT
  D-->>A: 200 proof (subject_pseudo, destroyed_at, key_ref)
```

### 19.2 Règles

- Ne jamais supprimer/modifier objets WORM, hashes, custody, Merkle.
- Après erase: déchiffrement impossible (clé absente). Les endpoints forensics retournent “erased/unavailable”.
- Statut: `GET /privacy/status/{subject_id}` => `{subject_pseudo, status, destroyed_at}` sans PII.
- Idempotent: second erase => 200/204 même état, audit `erase/already_erased` ou success idempotent.
- Réingestion d’un sujet effacé: ne pas réutiliser ancienne clé; appliquer politique documentée (V2 recommande nouvelle clé versionnée impossible pour historique; MVP sans migration: conserver marqueur erased et chiffrer uniquement nouveaux champs avec nouvelle clé stockée séparément si schéma le permet, sinon refuser déchiffrement historique et documenter). **À confirmer avec organisateurs.**

---

## 20. Métriques Prometheus et dashboard Grafana

### 20.1 Required (14) — toutes exposées

`hk_logs_received_total`, `hk_logs_accepted_total`, `hk_batches_total{result}`, `hk_ingestion_seconds`, `hk_pow_validations_total{result}`, `hk_pow_difficulty`, `hk_replication_lag_seconds{node}`, `hk_storage_healthy{node}`, `hk_integrity_last_verification_timestamp`, `hk_integrity_incidents_total`, `hk_restorations_total{source,target}`, `hk_secret_redactions_total{kind}`, `hk_privacy_erasure_total{result}`, `hk_forensic_access_total{result}`.

### 20.2 Dashboard (15) — toutes exposées, 9 alimentées par équipe

Socle alimente déjà: `hk_http_requests_total`, `hk_http_request_duration_seconds`, `hk_build_info`, `hk_custody_chain_length`, `hk_privacy_subjects`, `hk_integrity_incidents_open`.

À alimenter: `hk_rejections_total{cause}`, `hk_pow_window_events`, `hk_replication_writes_total{node,result}`, `hk_replication_pending_objects{node}`, `hk_integrity_objects_verified_total`, `hk_integrity_verification_duration_seconds`, `hk_chain_valid{chain}`, `hk_audit_entries_total{action,result}`, `hk_forensic_denials_total{reason}`.

### 20.3 Règles

- Incrémenter `hk_logs_received_total` au parsing structurel réussi (ou dès réception comptée) et `hk_logs_accepted_total` seulement après acceptation durable.
- `hk_ingestion_seconds`: mesurer réception -> fin écriture durable DB (+ stockage requis selon décision V2).
- `hk_chain_valid`: ne pas mettre à 1 au boot; calculer après vérification.
- Labels fixes initialisés pour éviter séries absentes.

---

## 21. Threat model et mesures de sécurité

| Menace | Vecteur | Impact | Contre-mesure | Test |
|---|---|---|---|---|
| Lot forgé | signature invalide / autre clé | fausse preuve | contrôle 4 empreinte + contrôle 5 signature (`hklib`) | corpus signature invalide + clé étrangère |
| Rejeu | même `batch_id` | duplication preuve | contrôle 7 + UNIQUE `batch_id` + lock custody | double POST concurrent |
| Flood/DoS | lots invalides massifs | CPU/latence | PoW en contrôle 2, avant hash/signature; difficulté dynamique | pic >20k + PoW invalides |
| Altération archive N1 | modification octet | preuve corrompue | hash attendu hors N1, vérif périodique, restore N2 | corruption 1 octet |
| Fuite secrets/PII | logs, DB, MinIO, erreurs | non-conformité G | sanitize avant stockage, HMAC, AES-GCM, no access log, erreurs génériques | scan grep/SQL/MinIO |
| Accès forensique abusif | headers manquants/faux | fuite données | RBAC minimal, reason/case, 2 approbations, audit | tests 403 |
| Export massif | pagination abusive | exfiltration | limite 100/page + plafond global/rate documenté | test >limite |
| Effacement incomplet | clé non détruite | PII récupérable | wrapped_key NULL, destroyed_at, pas de copie clé | erase puis tentative decrypt |
| Branche custody/audit | concurrence | preuve invalide | advisory_xact_lock + UNIQUE hashes | 100 lots parallèles |
| Crash inter-étapes | panne process | état divergent | transaction DB, écritures idempotentes, worker resync | kill -9 entre étapes |
| N2 down | indisponibilité stockage | perte redondance | pending durable, resync <2 min | stop/start N2 |
| WORM contournement | tentative delete/overwrite | non-conformité | Object Lock COMPLIANCE, pas d’API delete | test suppression root MinIO client |

---
## 22. Proof of Work, anti-replay et gestion de concurrence

### 22.1 PoW (décision finale)

- **Calcul**: `digest = SHA256(f"{pow_challenge}:{payload_hash}:{pow_nonce}")` (bytes), via `hklib.pow_digest/pow_ok`.
- **Vérification**: sur `payload_hash` **annoncé** (contrôle 2) avant recompute hash complet (contrôle 3) — économie CPU.
- **Difficulté serveur seule**: `required_bits = 8` si `(events_received_in_last_1s_window + len(logs)) > 20000` sinon `6`. Le champ client `pow_difficulty` est ignoré pour la décision (mais peut être validé structurellement).
- **Fenêtre 1s glissante**: deque horodatée `(timestamp, event_count)` protégée par `asyncio.Lock`; purge des entrées >1s; somme inclut lot courant.
- **Publication métriques**: `hk_pow_window_events` (gauge), `hk_pow_difficulty` (gauge), `hk_pow_validations_total{accepted|rejected}`.
- **Process unique**: compatible car 1 seul process API. Si passage multi-process futur (non recommandé), migrer compteur vers Redis/DB — hors scope.

### 22.2 Anti-replay

- **Contrôle 7**: `batch_id` déjà accepté => 409.
- **Garde atomique**: colonne `custody.batch_id UNIQUE` + transaction avec advisory lock.
- **Course**: deux requêtes simultanées même batch -> une commit, l’autre reçoit conflit UNIQUE => mapper 409 `replay`, aucune écriture objet/événement.
- **Preuve rejet**: ligne `rejections` avec cause `replay`.

### 22.3 Concurrence custody/audit

| Ressource | Mécanisme | Clé |
|---|---|---|
| Append custody | `pg_advisory_xact_lock` dans TX | `hashtext('hk_custody_chain')` (constant) |
| Append audit | `pg_advisory_xact_lock` dans TX | `hashtext('hk_audit_chain')` (constant) |
| Unicité batch | contrainte UNIQUE `custody.batch_id` | — |
| Non-branche custody | UNIQUE `previous_hash`, UNIQUE `current_hash` | — |
| Fenêtre PoW | `asyncio.Lock` process-local | — |
| Worker integrity | `asyncio.Lock` + flag tâche | — |

Pseudo-code custody:
```sql
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('hk_custody_chain'));
SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1; -- 0 rows => GENESIS
-- compute merkle_root/current_hash
INSERT INTO custody (...) VALUES (...);
INSERT INTO events (...) ...;
COMMIT;
```

---

## 23. Cycle de vie d’un lot (états)

```mermaid
stateDiagram-v2
  [*] --> received
  received --> rejected: contrôle 1-7 échoue
  rejected --> [*]
  received --> validated: contrôles 1-7 OK
  validated --> db_accepted: TX DB commit (custody+events+storage pending)
  db_accepted --> archived_nominal: N1+N2+N3 écrits <5s
  db_accepted --> archive_partial: N1/N3 ok, N2 pending (panne N2)
  archive_partial --> archived_nominal: resync worker recopie N2
  archived_nominal --> integrity_valid: vérif OK
  archived_nominal --> integrity_corrupt: hash N1 mismatch
  integrity_corrupt --> restored: restore depuis N2 OK
  integrity_corrupt --> failed: N2 indispo/corrompu
  restored --> integrity_valid: re-vérification OK
```

**États exposables** : custody `integrity_status` (`pending|valid|corrupt|restored|failed`), statut réplication par nœud (`pending|ok|failed`), `integrity_incidents.status` (`open|restored|failed`).

---

## 24. Gestion des erreurs, états et codes HTTP

| Endpoint / Cas | Code | Corps (minimal) | Effet de bord |
|---|---:|---|---|
| Ingest structure invalide | 422 | `{"detail":"invalid structure"}` | rejection `structure` |
| Ingest PoW invalide | 429 | `{"detail":"invalid proof of work"}` | rejection `pow` |
| Ingest hash mismatch | 422 | `{"detail":"invalid payload hash"}` | rejection `hash` |
| Ingest key fingerprint KO | 403 | `{"detail":"unauthorized key"}` | rejection `key` |
| Ingest signature KO | 403 | `{"detail":"invalid signature"}` | rejection `signature` |
| Ingest horloge >120s | 422 | `{"detail":"invalid timestamp"}` | rejection `clock` |
| Ingest replay | 409 | `{"detail":"duplicate batch"}` | rejection `replay` |
| Ingest accepté | 202 | `{"status":"accepted","batch_id":"..."}` | DB+archives selon protocole |
| Forensics header manquant | 403 | `{"detail":"forbidden"}` | audit denied |
| Forensics export trop large | 403 ou 429 | `{"detail":"export limit exceeded"}` | audit denied `export` |
| Verify/erase sans bearer | 401/403 | `{"detail":"unauthorized"}` | audit si applicable |
| Erase sans 2 approvals | 403 | `{"detail":"approval required"}` | audit denied |
| Ressource inconnue | 404 | `{"detail":"not found"}` | aucun |
| Erreur interne contrôlée | 500 | `{"detail":"internal error"}` | log sans secret; pas de PII |

**Règle** : jamais de stacktrace, payload brut, secret ou PII dans les erreurs.

---

## 25. Contrats API et formats JSON (résumé opérationnel)

### 25.1 Endpoints officiels (inchangés)

`GET /health`, `GET /metrics`, `POST /ingest/batch`, `GET /storage/status`, `GET /integrity/status`, `POST /integrity/verify`, `GET /forensics/search`, `POST /privacy/erase/{subject_id}`, `GET /privacy/status/{subject_id}`, `GET /audit/access`.

### 25.2 Schémas contractuels à respecter

| Schéma | Usage |
|---|---|
| `contracts/batch.schema.json` | validation structure batch (contrôle 1) |
| `contracts/event.schema.json` | validation event |
| `contracts/storage-status.schema.json` | réponse `/storage/status` exacte |
| `contracts/forensic-proof.schema.json` | preuve forensique exacte |
| `contracts/health-response.schema.json` | format health (si utilisé) |
| `contracts/metrics-required.txt` / `metrics-dashboard.txt` | noms métriques exacts |

### 25.3 Exemples minimaux

`/storage/status`:
```json
{"timestamp":"2026-01-01T00:00:00Z","nodes":{"n1":{"healthy":true,"object_count":1,"version_count":2,"size_bytes":123,"replication_lag_seconds":0.0,"last_sync_at":"...","object_lock_mode":null,"retention_until":null},"n2":{"healthy":true,"object_count":1,"version_count":1,"size_bytes":123,"replication_lag_seconds":0.0,"last_sync_at":"...","object_lock_mode":"COMPLIANCE","retention_until":"..."},"n3":{...}}}
```

`/forensics/search` (conforme schéma): inclut `query`, `log.log_id`, `log.content` (masqué par défaut), `merkle_proof`, `custody`.

`/privacy/erase/{subject_id}` (décision V2): `{ "subject_pseudo":"...", "erased":true, "destroyed_at":"...", "proof_ref":"audit:<seq>" }` (sans PII).

---
## 26. Plan d’implémentation par phases (14h30)

| Phase | Durée | Objectif | Livrable testable |
|---|---:|---|---|
| P0 Fondations | 0h30 | Copier socle, figer interfaces, extraire settings/metrics/deps | `/health` `/metrics` OK, tests hklib passent |
| P1 Ingestion P2 | 3h00 | 7 contrôles, rejections, PoW window, métriques P2 | corpus 8 cas + JSON cassé OK |
| P2 Privacy+Stockage P3 | 3h00 | sanitize/HMAC/AES-GCM, objets/manifests N1/N2/N3, custody/merkle DB | lot accepté stocké, no-PII scan |
| P3 Intégrité+N2 P4 | 2h30 | worker intégrité, verify/status, restore, resync N2 | corruption détectée/restaurée, N2 down/up |
| P4 Forensics+Audit+Erase P5 | 3h00 | search/proof, audit chain, erase/status, auth/approvals | scénarios G pass |
| P5 Perf+Durcissement P6 | 1h30 | charge 15k, pic 20k, latence, métriques, docs/preuves | p99/0 5xx, dashboards alimentés |
| P6 Remise | 1h00 | validate/preflight/archive neuve offline | ZIP+SHA256 prêts |

## 27. Répartition des tâches entre deux développeurs

> Rappel: règlement officiel = équipes de 3-5. Si binôme imposé, réduire scope P5 avancé mais conserver P2-P4.

| Bloc | Dev A (Ingestion/Privacy/Storage) | Dev B (Integrity/Forensics/Ops) | Sync |
|---|---|---|---|
| Fichiers principaux | `routes/ingest.py`, `routes/storage.py`, `domain/validation.py`, `domain/pow_window.py`, `domain/privacy_crypto.py`, `domain/ingest_service.py`, `domain/storage_service.py`, `infra/minio_store.py`, repos events/custody/rejections/subject_keys | `routes/integrity.py`, `routes/forensics.py`, `routes/privacy.py`, `routes/audit.py`, `domain/audit_chain.py`, `domain/integrity_service.py`, `domain/forensics_service.py`, `domain/erasure_service.py`, repos audit/incidents, `workers.py` | `main.py`, `settings.py`, `metrics_def.py`, `deps.py`, `domain/models.py`, `domain/errors.py` |
| Livrables | P2+P3 fonctionnels | audit/auth + P4+P5 | intégration bout-en-bout |
| Tests | validation, redaction, crypto, ingest idempotent | audit chain, auth, restore/resync | concurrence, N2 down, E2E |

**Règle de collaboration** : interfaces gelées à H+30; aucun changement de contrat interne sans mise à jour du document et ping; pas d’édition parallèle des fichiers partagés.

---

## 28. Checklist de validation avant livraison au jury

### Conformité officielle
- [ ] Basé sur copie `KIT/socle` (scripts officiels). Pas de KIT dupliqué dans rendu.
- [ ] `hklib.py`, `init_storage.py`, `001_socle.sql`, `monitoring/`, `vendor/`, tests hklib conservés.
- [ ] Labels Docker rôles conservés; ports exposés uniquement API/Grafana; budget <= 4 vCPU/6 Gio.
- [ ] Aucun `.env`, venv, data, clé privée, secret dans ZIP.

### Sécurité / fonctionnel
- [ ] 7 contrôles dans l’ordre exact; codes 422/429/422/403/403/422/409.
- [ ] Rejet => aucune trace `events/custody`/MinIO; ligne `rejections` présente.
- [ ] Pseudonymisation HMAC + redaction secrets + chiffrement PII archive.
- [ ] Custody/Merkle recalculables (`hklib`) ; aucune branche.
- [ ] Intégrité ancrée hors N1; corruption détectée <15s; restore auto depuis N2.
- [ ] N2 down => pas de 5xx; retour => rattrapage <2 min.
- [ ] Forensics auth/approvals/export limit/audit OK; preuve conforme schéma.
- [ ] Erase Bearer+2 approvals; clé détruite; WORM/hash/custody intacts; données illisibles.

### Observabilité / perf
- [ ] 14 required + 15 dashboard exposées et alimentées.
- [ ] 15k ev/s 60s sans 5xx/perte, p99 ingestion <=50ms (mesure).
- [ ] Pic >20k => difficulté 8 puis retour 6.

### Remise
- [ ] `python -m pytest api/tests -q` passe (avec vecteurs accessibles).
- [ ] `validate.py --submission ... --base-url ...` PASS.
- [ ] `preflight-submission.py --stage final` PASS.
- [ ] Archive décompressée testée offline sur dossier neuf: boot healthy <5 min.

---

## 29. Questions techniques possibles du jury

1. Démontrez qu’un lot rejeté n’écrit rien dans `events/custody`/MinIO mais écrit une preuve dans `rejections`.
2. Pourquoi vérifier la PoW avant le hash complet/signature ?
3. Comment calculez-vous la fenêtre glissante 1s et incluez-vous le lot courant ?
4. Comment évitez-vous une branche de custody sous 100 requêtes parallèles ?
5. Pourquoi `pg_advisory_xact_lock` plutôt qu’un simple `SELECT ... FOR UPDATE` ?
6. Quel est le hash attendu pour l’intégrité et pourquoi jamais N1 ?
7. Que se passe-t-il pendant une panne N2 ? Que garantit la réponse 202 ?
8. Comment prouvez-vous le rattrapage N2 en <2 min ?
9. Montrez qu’un objet N2/N3 est WORM COMPLIANCE.
10. Où et comment masquez-vous les secrets ?
11. Pourquoi HMAC pour pseudonymiser et pas SHA-256 simple ?
12. Comment la clé sujet est-elle créée, enveloppée, détruite ?
13. Après erase, pourquoi les données sont illisibles mais Merkle/custody restent valides ?
14. Une nouvelle ingestion d’un sujet effacé peut-elle réactiver les anciennes données ?
15. Comment appliquez-vous rôle/case/motif + double approbation + limite export ?
16. Comment est calculé le hash d’audit chaîné ?
17. Quelles métriques recoupez-vous avec la vérité terrain DB/MinIO/sondes ?
18. Quels sont vos compromis pour tenir 4 vCPU / 6 Gio ?

---

## 30. Points à confirmer (incertitudes assumées)

| Point | Impact | Recommandation V2 | À confirmer |
|---|---|---|---|
| Présence physique N2 au moment du 202 pendant panne N2 | conformité E-17/E-11 | accepter avec N2 `pending` durable + resync <2 min; N1+N3+DB durables | Organisateurs/jury |
| Format réponse `/forensics/search` pour multi-résultats vs schéma preuve unique | validation contrat | adapter au validateur: liste paginée contenant preuves conformes, ou objet unique selon test officiel | Validator/jury |
| Réingestion après erase | confidentialité historique | ne jamais réactiver clé ancienne; nouvelle clé versionnée pour futur uniquement | Organisateurs |
| Auth `/privacy/status` | exposition métadonnée | exiger Bearer jury | Jury |
| Code erreur si N1 down à l’ingestion | disponibilité vs honnêteté | 503 explicite, pas 500 brut | Validator/jury |
| Politique export massif (403 vs 429) | épreuve G | 429 pour rate/volume, 403 pour policy; documenter | Jury |

---

## 31. Limites non résolues (honnêteté technique)

- Aucune preuve runtime fournie dans ce document (pas d’exécution).
- Le compromis N2-down/5s est une décision d’ingénierie défendable mais doit être validée contre le comportement réel du jury.
- AES-GCM par sujet nécessite une conception de format (nonce, AAD, version) rigoureuse; erreur d’implémentation = perte de déchiffrement légitime ou fuite.
- Performance 15k ev/s en Python + 3 MinIO + DB sous 4 vCPU/6 Gio doit être mesurée tôt.
- Le corpus/validateur public ne couvre pas tous les scénarios privés du jury.
