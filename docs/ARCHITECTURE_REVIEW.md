# HK2026 — Chronique de confiance
## Revue d'architecture et audit de cybersécurité

- **Verdict global : ACCEPTÉE SOUS CONDITIONS**
- **Date de l'analyse :** 2026-12-14 (contexte workspace)
- **Périmètre analysé :** kit officiel `KIT-20261214T124630Z-1-001.zip` (socle, contrats, corpus, vecteurs, validateur, scripts), `SUJET.md`, `REGLEMENT.md`, `README.md` du workspace.

> **Note importante :** ce document est une **analyse technique statique** (inspection des fichiers fournis). Ce n'est **pas** une preuve de validation runtime. Aucun test d'exécution, aucune charge, aucun `docker compose up`, aucun `validate.py` en mode live et aucun `preflight` n'ont été exécutés dans le cadre de cette revue.

---

## 1. Résumé exécutif

### Faits vérifiés (inspection)
- **Socle API (`KIT/socle/api/app/main.py`)** : FastAPI opérationnel en squelette, `Settings` lisant les variables `HK_*`, pool async TimescaleDB (`psycopg_pool`), clients MinIO `n1/n2/n3`, middleware HTTP exposant `hk_http_requests_total` / `hk_http_request_duration_seconds`, endpoints `GET /health` et `GET /metrics`, watchers périodiques (5 s stockage, 10 s compteurs DB), déclaration des 14 métriques obligatoires et des 15 métriques dashboard.
- **Bibliothèque crypto (`KIT/socle/api/app/hklib.py`)** : fonctions pures conformes aux vecteurs officiels — canonicalisation JSON, SHA-256, empreinte de clé, chargement/vérification ECDSA P-256 DER/SHA-256, preuve de travail (digest + bits de tête à zéro), arbre de Merkle (duplication dernier nœud impair), preuve Merkle, hash de custody, pseudonymisation HMAC-SHA256 tronquée.
- **Stockage initial (`KIT/socle/api/app/init_storage.py`)** : création idempotente du bucket `logs` ; N1 versionné ; N2/N3 en Object Lock **COMPLIANCE** avec rétention par défaut (`HK_WORM_RETENTION_DAYS`).
- **Base (`KIT/socle/db/migrations/001_socle.sql`)** : TimescaleDB hypertable `events` (rétention 24 h), `custody` (UNIQUE `batch_id`, `previous_hash`, `current_hash`), `rejections`, `audit_log`, `integrity_incidents`, `subject_keys`, index utiles.
- **Infrastructure (`KIT/socle/docker-compose.yml`)** : 12 services (api, storage-init, hot, warm-n1, cold-n2, cold-n3, prometheus, cadvisor, node-exporter, postgres-exporter, blackbox, grafana), réseau `data` interne, ports publiés limités (API/Grafana), budget déclaré 4 vCPU / 6 Gio, labels `hk2026.role`, build offline via `vendor/wheels`.
- **Observabilité** : Prometheus scrute API/MinIO/exporteurs; postgres-exporter expose des requêtes de vérité terrain (`hk_db_*`) basées sur les tables du socle; dashboards jury fournis.
- **Contrats/tests fournis** : `contracts/` (batch, event, storage-status, forensic-proof, metrics-required 14, metrics-dashboard 15), `sample-corpus/manifest.json` (8 cas), `test-vectors/` (canonicalization, pow, merkle, custody, ecdsa), `api/tests/test_hklib.py`, `validator-public/validate.py`, `scripts/preflight-submission.py`.

### Écart principal constaté
- Toutes les routes métier répondent **`501`** : `POST /ingest/batch`, `GET /storage/status`, `GET /integrity/status`, `POST /integrity/verify`, `GET /forensics/search`, `POST /privacy/erase/{subject_id}`, `GET /privacy/status/{subject_id}`, `GET /audit/access`.
- Les 9 métriques dashboard marquées « À ALIMENTER » ne sont pas alimentées par la logique métier.
- Les fonctionnalités P2 à P6 (contrôles, nettoyage, réplication, preuve, intégrité, forensics, effacement, performance) ne sont pas implémentées dans le socle.

### Conclusion exécutive
L'architecture proposée (**Modular Monolith + Background Workers**) est **la bonne direction** pour le contexte hackathon (2 développeurs, 14 h 30, budget 4 vCPU/6 Gio, offline). Elle est cependant **acceptée sous conditions** : l'arborescence proposée doit être corrigée pour rester compatible avec le socle réel, les règles du jury, les contrats, l'outillage de validation et les exigences de cybersécurité.

---

## 2. Verdict sur l'architecture proposée

## Verdict : ACCEPTÉE SOUS CONDITIONS

L'architecture n'est **pas rejetée** (structure globalement adaptée), mais elle n'est **pas acceptée en l'état**.

### Conditions bloquantes
1. Partir de la copie réelle du socle (`KIT/scripts/creer-equipe.py` copie `KIT/socle`), pas d'un arbre inventé.
2. Conserver tous les fichiers officiels nécessaires au build/validation (`init_storage.py`, `__init__.py`, `api/tests/test_hklib.py`, `vendor/`, `monitoring/` complet, `.dockerignore`, contrats côté kit).
3. Ne pas embarquer/dupliquer le kit dans le rendu ; garder le kit en lecture seule à côté.
4. Définir une chaîne d'audit partagée et atomique (P4/P5/G).
5. Définir explicitement l'atomicité ingestion (aucun effet de bord sur lot refusé) et la sérialisation de la chaîne de custody.
6. Définir la stratégie PoW fenêtre 1 s, le rattrapage N2, et l'authZ (Bearer jury / rôle / double approbation).
7. Ne pas ajouter de migration SQL non justifiée qui casserait les exporteurs/dashboards.

---

## 3. Points forts

| Point fort | Justification | Bénéfice |
|---|---|---|
| Modular Monolith | Un seul service API + workers asyncio, conforme au compose existant | Faible coût opérationnel, compatible 4 vCPU/6 Gio |
| Réutilisation du socle | `main.py`, `hklib.py`, compose, SQL 001, monitoring, métriques déjà présents | Gain de temps, moins de régression |
| Séparation routes/domaine/infra/repos | Responsabilités testables si interfaces minces | Réduit couplage et conflits Dev A/B |
| Workers internes | Vérification intégrité et resync N2 dans le même process | Répond à P4/F sans nouveau conteneur lourd |
| Orientation tests | Ajout de tests ciblés prévu | Sécurise P2/P3/P5, mais doit préserver la commande officielle |

---

## 4. Problèmes architecturaux

| Problème | Pourquoi c'est un problème | Scénario déclencheur | Impact | Correction recommandée |
|---|---|---|---|---|
| Confusion kit / rendu | `creer-equipe.py` copie uniquement `KIT/socle` vers `HK2026_<team>`. `contracts/`, `sample-corpus/`, `test-vectors/`, `validator-public/`, `generator-dev/` sont fournis côté kit, pas à dupliquer dans le rendu. | L'équipe copie le mauvais arbre, modifie le kit ou oublie des fichiers du socle. | Remise non conforme, perte de temps, risque d'échec preflight. | Créer l'équipe depuis le socle ; garder le kit adjacent en lecture seule. |
| Fichiers officiels manquants dans la proposition | L'arborescence proposée omet `api/app/__init__.py`, `api/app/init_storage.py`, `api/tests/test_hklib.py`, `vendor/`, le contenu complet `monitoring/`, `.dockerignore`. `docker-compose.yml` appelle `storage-init`; le Dockerfile installe depuis `vendor/wheels`; `validate.py` vérifie la structure. | Build offline, démarrage, tests officiels, validation structure. | **Échec de démarrage/validation** (P1/P6). | Conserver ces fichiers à l'identique ; n'ajouter que le code applicatif, migrations additifs, docs/preuves. |
| `002_additional_tables.sql` non justifié | Le schéma 001 couvre déjà les tables requises. Le postgres-exporter lit les tables/colonnes existantes (`custody`, `rejections`, `audit_log`, `integrity_incidents`, `events`). | Migration ajoutant/modifiant schéma de façon incompatible. | Dashboards « vérité terrain » cassés, requêtes SQL en échec. | Pas de 002 par défaut. Si nécessaire : `002_indexes_optional.sql` additif (indexes) uniquement. |
| Couplage route ↔ métier non borné | Sans contrat de service, la logique crypto/DB/MinIO peut fuiter dans les routes. | Deux devs modifient les mêmes fichiers, dupliquent des contrôles. | Bugs d'ordre des contrôles, atomocité cassée, dette. | `routes` = HTTP/DTO/erreurs ; `domain/*_service.py` = orchestration ; `infra` = I/O ; `main.py` = wiring. |
| Absence d'audit chain partagé | P4/P5 exigent un journal d'audit chaîné (accès, refus, export, erase, incidents/restauration). | Chaque module calcule son hash/format différemment. | Chaîne d'audit invalide, case G rouge. | Créer `domain/audit_chain.py` + append atomique en repository. |
| `workers.py` sous-spécifié | Vérificateur périodique + endpoint manuel + rattrapage peuvent se chevaucher. | `POST /integrity/verify` pendant un passage planifié. | Double scan/restauration, métriques incohérentes, charge inutile. | `asyncio.Lock` par job, `run_integrity_once()` réutilisable, arrêt propre au shutdown. |
| `tests/` racine au lieu de `api/tests/` | La commande officielle est `python -m pytest api/tests -q`; le socle embarque déjà `api/tests/test_hklib.py`. | Déplacement/suppression du test officiel. | Perte de non-régression hklib / confusion. | Conserver `api/tests/test_hklib.py`; ajouter les nouveaux tests sous `api/tests/`. |
| Nommage `domain/privacy.py` ambigu | Collision conceptuelle avec la route privacy. | Imports confus. | Erreurs mineures, lisibilité réduite. | Acceptable avec imports explicites ; préférer `domain/privacy_crypto.py`. |

---

## 5. Risques de cybersécurité

### CRITICAL

| Risque | Pourquoi | Scénario d'exploitation/déclenchement | Impact | Correction recommandée |
|---|---|---|---|---|
| Violation de l'ordre des 7 contrôles / effet de bord avant rejet | Le sujet impose l'ordre et l'absence totale de trace (`events`, `custody`, MinIO) sur lot refusé. | Un lot invalide (PoW/signature/replay) passe partiellement le pipeline et écrit en MinIO/DB avant le contrôle final. | Échec corpus/validator, preuve polluée, non-conformité P2. | Orchestrer un pipeline: contrôles 1→7 d'abord ; puis écriture objet+DB ; en erreur rollback complet. |
| Chaîne de custody non sérialisée | `custody.previous_hash` est UNIQUE ; deux lots parallèles peuvent lire la même tête. | 100 lots envoyés en parallèle (preuve P3). | Branche de chaîne, insertion échouée, perte de lots ou 500. | Transaction + `SELECT ... FOR UPDATE` sur dernier maillon (ou advisory lock) pour calcul/insertion custody. |
| Hash d'intégrité basé sur N1 | Le sujet impose: hash attendu depuis `custody` ou manifeste N2, jamais N1. | Un attaquant modifie l'objet N1 et un hash/manifest stocké sur N1. | Corruption non détectée (faux négatif critique). | Comparer le SHA-256 de l'objet N1 relu au hash de référence en DB/manifeste N2 ; restaurer depuis N2. |
| Crypto-effacement incomplet (PII en clair) | P3/P5 exigent absence de PII/secrets en clair et données sujet illisibles après erase, y compris dans les archives. | Objet archivé contient IDs/IP en clair, ou clé sujet non détruite/non utilisée. | Non-conformité majeure P3/P5/G, fuite de données. | Stocker uniquement données minimisées/pseudonymisées ; chiffrer les champs personnels par clé-sujet (AES-GCM) enveloppée par `HK_MASTER_KEY`; erase = `wrapped_key=NULL`, `destroyed_at`. |
| Fuite de secrets/PII par logs ou erreurs | Access log désactivé, mais exceptions/prints peuvent exposer des payloads. | Stacktrace contenant `free_text`, token, secret, ou lot brut ; logs Docker consultés. | Échec « aucun secret en clair », fuite sensible. | Ne jamais logger payload brut ; sanitizer erreurs ; réponses JSON sans contenu sensible ; conserver `--no-access-log`. |

### HIGH

| Risque | Pourquoi | Scénario d'exploitation/déclenchement | Impact | Correction recommandée |
|---|---|---|---|---|
| Rejeu accepté en course (TOCTOU) | Le contrôle « déjà accepté » peut être racy si fait sans contrainte effective. | Deux copies du même `batch_id` arrivent en parallèle. | Double acceptation ou erreur 500. | S'appuyer sur UNIQUE `batch_id` + gestion de conflit propre => 409 ; aucun side-effect. |
| Fenêtre PoW 1 s incorrecte | La difficulté dépend des événements reçus sur la dernière seconde glissante, lot courant compris. | Pic > 20k ev/s (épreuve B). | Refus légitime ou acceptation abusive ; bascule non conforme. | Compteur mémoire horodaté (deque) protégé par lock async ; publier `hk_pow_window_events` et `hk_pow_difficulty`. |
| AuthZ insuffisante sur endpoints sensibles | `/integrity/verify` requiert Bearer jury ; forensics exige rôle+dossier+motif ; erase exige jury+2 approbations. | Appel sans en-têtes ou avec une seule approbation. | Accès non autorisé (échec G). | Helpers d'auth centralisés ; 403 + audit des refus forensiques. |
| Rattrapage N2 absent | Après retour de N2, les objets manquants doivent être recopiés/vérifiés < 2 min. | `docker compose stop/start cold-n2`. | Données manquantes, F rouge, réplication incohérente. | Worker de resync idempotent : comparer objets attendus vs N2, copier depuis source saine, mettre à jour lag/pending/writes. |
| MinIO synchrone bloque l'event loop | Le SDK MinIO est synchrone; l'API est async. | Charge 15k ev/s avec 3 écritures MinIO par lot. | p99 dégradé, timeouts, perte de performance P6. | Utiliser `asyncio.to_thread` pour I/O MinIO ; paralléliser prudemment ; limiter copies. |

### MEDIUM

| Risque | Pourquoi | Scénario d'exploitation/déclenchement | Impact | Correction recommandée |
|---|---|---|---|---|
| Mauvais mapping des causes de refus | Les dashboards attendent `structure|pow|hash|key|signature|clock|replay`. | Un refus est compté sous une mauvaise cause. | Tableaux A/B/D incohérents. | Enum centrale cause→HTTP→métrique ; incrément au point d'échec unique. |
| `sender_pseudo` impossible sur JSON cassé | Un lot malformé doit quand même produire une preuve de rejet minimale. | Body JSON invalide sans `source_module`. | 500 ou absence de ligne `rejections`. | Extraction défensive (`unknown` fallback) ; HMAC sur `source_module|ip`. |
| Audit chain non atomique | Les appends concurrents peuvent lire le même previous_hash. | Incidents/restauration/accès forensiques simultanés. | Chaîne audit cassée, `hk_chain_valid{audit}=0`. | Append audit en transaction avec verrou/advisory lock. |
| Export forensique massif non borné | Le sujet exige une limite documentée (403 ou 429). | Recherche large/pagination abusive. | Échec G, exposition excessive. | Limite stricte (ex. 100 résultats/page, bornes documentées), 403/429 + audit. |
| Réponse `/storage/status` non conforme au schéma | Le schéma impose des champs précis par nœud. | Champs manquants/mauvais types. | Échec validate/jury. | Construire la réponse exactement selon `storage-status.schema.json`. |

### LOW

| Risque | Pourquoi | Scénario d'exploitation/déclenchement | Impact | Correction recommandée |
|---|---|---|---|---|
| Métriques dashboard oubliées | 9 métriques sont à alimenter manuellement, plus `hk_chain_valid`. | Oubli sur un flux (resync, audit, verify). | Case Grafana « pas de mesure ». | Checklist métriques par flux + vérification `/metrics`. |
| Tests ajoutés cassant la commande officielle | La doc/utilisation attend `pytest api/tests -q`. | Nouveau layout de tests non compatible. | Confusion, non-régression perdue. | Garder `api/tests/test_hklib.py` et ajouter les tests dans `api/tests/`. |
| Dépendance Python ajoutée sans roue | Build offline avec `PIP_NO_INDEX=1` et wheels locales. | Ajout d'un package dans `requirements.txt` sans wheel compatible. | Build Docker en échec. | N'ajouter aucune dépendance si possible ; sinon fournir wheel Linux x86_64 cp312 dans `vendor/wheels/`. |

---

## 6. Fonctionnalités officielles couvertes et manquantes

### Couvertes par le socle (vérifié par inspection)

| Domaine | Éléments couverts | Preuve (fichier) |
|---|---|---|
| P1 Boot/observabilité | `/health`, `/metrics`, middleware HTTP, pool DB, clients MinIO, watchers | `api/app/main.py` |
| P1 Crypto de base | canonicalisation, hash, signature, PoW, Merkle, custody, pseudo HMAC | `api/app/hklib.py`, `api/tests/test_hklib.py`, `test-vectors/` |
| P1/P3 Stockage | bucket `logs`, versioning N1, Object Lock COMPLIANCE N2/N3 | `api/app/init_storage.py`, `docker-compose.yml` |
| P1 Données | schéma events/custody/rejections/audit_log/integrity_incidents/subject_keys | `db/migrations/001_socle.sql` |
| P1 Monitoring | Prometheus, Grafana, cadvisor, node/postgres/blackbox exporters | `monitoring/*`, `docker-compose.yml` |
| Contrats | schémas JSON, métriques required/dashboard, corpus, validateur | `contracts/`, `sample-corpus/`, `validator-public/` |

### Manquantes (à implémenter)

| Priorité | Fonctionnalité manquante | Attendu sujet/jury |
|---|---|---|
| P2 | Ingestion réelle `/ingest/batch` | 7 contrôles dans l'ordre, codes exacts, aucun side-effect sur refus |
| P2 | Preuves de rejet | Ligne `rejections` (date, batch_id, cause, code, sender_pseudo) |
| P2 | PoW dynamique | Fenêtre glissante 1 s, seuil 20k, bascule 6↔8 <2s, retour à 6 |
| P2 | Métriques ingestion | `hk_logs_received_total`, `hk_logs_accepted_total`, `hk_batches_total`, `hk_ingestion_seconds`, `hk_pow_validations_total`, `hk_pow_difficulty`, `hk_rejections_total`, `hk_pow_window_events` |
| P3 | Privacy pipeline | Minimisation, pseudo HMAC, masquage secrets, comptage `hk_secret_redactions_total` |
| P3 | Chiffrement par sujet | Clé par sujet enveloppée par `HK_MASTER_KEY`, stockée dans `subject_keys` |
| P3 | Archivage/réplication | Objet nettoyé + manifeste vers N1/N2/N3 <5s, lag/pending/writes |
| P3 | Preuve d'intégrité | Merkle + custody chaînée atomique, `/storage/status` conforme schéma |
| P4 | Vérification intégrité | Worker périodique, `/integrity/verify`, `/integrity/status`, détection <15s |
| P4 | Restauration/rattrapage | Restauration auto depuis N2, resync après retour N2 <2 min |
| P5 | Forensics contrôlé | Recherche avec rôle/dossier/motif, masquage, double approbation pour déchiffrement, preuve Merkle+custody, limite export |
| P5 | Audit chaîné | Append immuable hashé, consultation filtrée/paginée |
| P5 | Crypto-effacement | Erase avec Bearer jury + 2 approbations, statut sans PII, données illisibles partout |
| P6 | Performance/remise | p99 <= 50 ms à 15k ev/s 60s, 0 500/perte, passage validate/preflight, remise offline |

### Éléments redondants / mal placés dans la proposition initiale

| Élément proposé | Statut | Recommandation |
|---|---|---|
| Duplication `contracts/sample-corpus/test-vectors/validator-public/generator-dev` dans le rendu | Redondant / risqué | Garder côté kit, hors rendu |
| `db/migrations/002_additional_tables.sql` par défaut | Non justifié | Supprimer; utiliser migration additif d'indexes seulement si besoin |
| `tests/` à la racine | Mal placé | Utiliser `api/tests/` |
| Omission de `init_storage.py`, `__init__.py`, `vendor/`, `monitoring/` complet | Critique | Conserver intégralement |

---

## 7. Architecture finale recommandée

### Principe
Conserver le **socle officiel** comme base, ajouter un **monolithe modulaire** mince dans `api/app/`, et des workers asyncio internes.

### Arborescence recommandée

```text
HK2026_<team>/                          # Copie de KIT/socle (creer-equipe.py), puis extensions
├── .dockerignore                       # OFFICIEL - conserver
├── .gitignore                          # OFFICIEL - conserver
├── .env.example                        # OFFICIEL - conserver (HK_* exacts)
├── docker-compose.yml                  # OFFICIEL - conserver (ajout mineur seulement si indispensable)
├── README.md                           # Documentation de l'équipe
├── PREUVES.md                          # Preuves constatées par l'équipe
├── preuves/                            # Captures/exports SQL/preuves
├── api/
│   ├── Dockerfile                      # OFFICIEL - conserver (offline wheels)
│   ├── requirements.txt                # OFFICIEL - conserver (ajout lib seulement si wheel vendorisée)
│   ├── app/
│   │   ├── __init__.py                 # OFFICIEL - conserver
│   │   ├── main.py                     # Composition root (lifespan, middleware, /health, /metrics, routers)
│   │   ├── hklib.py                    # OFFICIEL - inchangé
│   │   ├── init_storage.py             # OFFICIEL - inchangé
│   │   ├── settings.py                 # Extraction Settings/constants depuis main
│   │   ├── metrics_def.py              # Metrics + init label sets depuis main
│   │   ├── deps.py                     # Dépendances FastAPI (db/minio/settings/auth)
│   │   ├── workers.py                  # integrity_loop + resync_loop (locks, arrêt propre)
│   │   ├── routes/
│   │   │   ├── __init__.py
│   │   │   ├── ingest.py               # POST /ingest/batch
│   │   │   ├── storage.py              # GET /storage/status
│   │   │   ├── integrity.py            # GET/POST /integrity/*
│   │   │   ├── forensics.py            # GET /forensics/search
│   │   │   ├── privacy.py              # POST/GET /privacy/*
│   │   │   └── audit.py                # GET /audit/access
│   │   ├── domain/
│   │   │   ├── __init__.py
│   │   │   ├── models.py               # DTO internes
│   │   │   ├── errors.py               # Erreurs métier -> HTTP/cause
│   │   │   ├── validation.py           # 7 contrôles P2
│   │   │   ├── privacy_crypto.py       # redaction + pseudo HMAC + AES-GCM sujet + wrap master key
│   │   │   ├── audit_chain.py          # hash/verify/append logique audit chaîné
│   │   │   ├── ingest_service.py       # Orchestration ingestion
│   │   │   ├── storage_service.py      # Statut stockage/réplication
│   │   │   ├── integrity_service.py    # Vérification/restauration/rattrapage
│   │   │   ├── forensics_service.py    # Recherche/preuve contrôlée
│   │   │   └── erasure_service.py      # Crypto-effacement/statut
│   │   └── infra/
│   │       ├── __init__.py
│   │       ├── minio_store.py          # I/O MinIO (to_thread)
│   │       └── repositories/
│   │           ├── __init__.py
│   │           ├── events_repo.py
│   │           ├── custody_repo.py
│   │           ├── rejections_repo.py
│   │           ├── audit_repo.py
│   │           ├── incidents_repo.py
│   │           └── subject_keys_repo.py
│   └── tests/
│       ├── test_hklib.py               # OFFICIEL - inchangé
│       ├── test_validation.py          # Ajout équipe
│       ├── test_privacy_crypto.py      # Ajout équipe
│       └── test_audit_chain.py         # Ajout équipe
├── db/
│   └── migrations/
│       ├── 001_socle.sql               # OFFICIEL - inchangé
│       └── 002_indexes_optional.sql     # Optionnel, additif uniquement
├── monitoring/                         # OFFICIEL intégral - inchangé
└── vendor/                             # OFFICIEL intégral - inchangé
```

### Règles d'architecture
- **Ne pas réécrire** `hklib.py`, `init_storage.py`, `001_socle.sql`, monitoring, vendor.
- **Ne pas renommer** les métriques obligatoires/dashboard.
- **Ne pas exposer** de ports/services supplémentaires.
- **Aucune dépendance réseau** au build/run.

---

## 8. Rôle détaillé de chaque fichier

| Fichier | Rôle | Responsabilités exactes | Fonctionnalités | Dépendances | Interfaces |
|---|---|---|---|---|---|
| `api/app/main.py` | Composition root | Créer app/lifespan, init metrics, middleware HTTP, monter routers, démarrer/arrêter watchers/workers | P1 endpoints, boot | settings, metrics_def, deps, routes, workers | `FastAPI()` ; inclut routers ; `/health`, `/metrics` |
| `api/app/settings.py` | Configuration | Lire `HK_*` (noms exacts), construire DSN/hosts/constantes | P1-P6 config | `os`, dataclasses | `Settings()` immuable |
| `api/app/metrics_def.py` | Observabilité | Déclarer 14+15 métriques, init labels, helpers | P2-P6, dashboards | `prometheus_client` | objet `metrics` |
| `api/app/deps.py` | Injection dépendances | Fournir db/minio/settings, IP client, auth Bearer/approbations/rôle | P2-P5 | FastAPI `Request` | dépendances utilisées par routes/services |
| `api/app/workers.py` | Tâches de fond | Boucle intégrité périodique, resync N2/N3, lock anti-chevauchement, arrêt propre | P4, F | asyncio, services, metrics | `start_workers(app)`, `stop_workers(app)`, `run_integrity_once(app)` |
| `routes/ingest.py` | HTTP ingestion | Parser requête, appeler service, mapper erreurs vers codes JSON | P2 | ingest_service, deps | `POST /ingest/batch` |
| `routes/storage.py` | HTTP stockage | Retourner statut conforme schéma | P3 | storage_service | `GET /storage/status` |
| `routes/integrity.py` | HTTP intégrité | Statut + déclenchement vérif (Bearer jury) | P4 | integrity_service, deps | `GET /integrity/status`, `POST /integrity/verify` |
| `routes/forensics.py` | HTTP forensics | Vérifier en-têtes, recherche, preuve | P5 | forensics_service | `GET /forensics/search` |
| `routes/privacy.py` | HTTP privacy | Effacement (Bearer + 2 approbations), statut | P5 | erasure_service | `POST /privacy/erase/{subject_id}`, `GET /privacy/status/{subject_id}` |
| `routes/audit.py` | HTTP audit | Liste filtrée/paginée (rôle investigator) | P5 | audit_repo/service | `GET /audit/access` |
| `domain/models.py` | Types | Structures batch/event/manifeste/décision | P2-P5 | dataclasses/typing | DTO internes |
| `domain/errors.py` | Erreurs métier | Exception typée avec cause/HTTP/reason | P2/P5 | stdlib | levées par services, mappées par routes |
| `domain/validation.py` | Contrôles P2 | Structure, PoW (payload annoncé), hash, fingerprint, signature, fraîcheur ±120s, rejeu | P2 | hklib, settings | `validate_batch(...) -> ValidatedBatch` |
| `domain/privacy_crypto.py` | Confidentialité | Détection secrets + masquage + compteurs ; pseudo HMAC ; AES-GCM par sujet ; wrap/unwrap HK_MASTER_KEY | P3,P5 | hklib, cryptography | `sanitize_event()`, `encrypt_for_subject()`, `decrypt_for_subject()` |
| `domain/audit_chain.py` | Audit immuable | Canonicaliser entrée, calcul hash chaîné, vérification chaîne | P4,P5 | hashlib/hklib | `build_audit_entry()`, `verify_audit_chain()` |
| `domain/ingest_service.py` | Orchestration ingestion | Fenêtre PoW 1s, contrôles ordonnés, rejection proof, nettoyage, stockage, transaction custody+events | P2,P3 | validation, privacy_crypto, repos, minio_store, metrics | `ingest_batch()` |
| `domain/storage_service.py` | État stockage | Stats N1/N2/N3, lag, lock/retention, pending | P3,F | minio_store, metrics | `get_storage_status()` |
| `domain/integrity_service.py` | Intégrité/réparation | Vérifier N1 vs hash attendu (custody/manifeste N2), incidents, restauration, rattrapage, recalcul chaîne | P4,C,F | repos, minio_store, audit_chain, metrics | `verify_integrity()`, `get_status()` |
| `domain/forensics_service.py` | Forensics | Auth rôle/dossier/motif/approbations, recherche masquée, preuve Merkle/custody, limite export | P5,G | repos, hklib, privacy_crypto, metrics | `search()` |
| `domain/erasure_service.py` | Crypto-effacement | Auth, destruction clé sujet, preuve audit sans PII, statut | P5,G | repos, audit_chain, metrics | `erase_subject()`, `status()` |
| `infra/minio_store.py` | I/O MinIO | put/get/list/stat sha256, manifests, copie inter-nœuds, `to_thread` | P3,P4 | minio, asyncio | API par nœud/bucket |
| `infra/repositories/*_repo.py` | I/O SQL | Requêtes paramétrées, transactions/verrous | P2-P5 | psycopg pool | méthodes CRUD spécifiques |
| `api/tests/test_hklib.py` | Test officiel | Non-régression hklib vs vecteurs | P1 | pytest, hklib | **inchangé** |
| `api/tests/test_*.py` (ajouts) | Tests équipe | Validation ordre, redaction, audit chain | P2,P3,P5 | pytest | exécutables localement |

---

## 9. Répartition du travail entre deux développeurs

### Dev A — Ingestion / Privacy / Storage

| Catégorie | Détail |
|---|---|
| Fichiers | `routes/ingest.py`, `routes/storage.py`, `domain/validation.py`, `domain/privacy_crypto.py`, `domain/ingest_service.py`, `domain/storage_service.py`, `infra/minio_store.py`, `infra/repositories/events_repo.py`, `infra/repositories/custody_repo.py`, `infra/repositories/rejections_repo.py`, `infra/repositories/subject_keys_repo.py`, `api/tests/test_validation.py`, `api/tests/test_privacy_crypto.py` |
| Fonctionnalités | P2 complet, P3 (nettoyage/pseudo/secret/chiffrement, réplication N1/N2/N3, Merkle+custody, storage/status), métriques ingestion/rejections/pow/redaction/replication |
| Dépendances | Contrat `AuditWriter` de Dev B ; schéma SQL 001 ; `settings/metrics/deps` figés au départ |
| Interfaces à figer avant code | `ValidatedBatch`, `IngestResult`, `RejectionCause`, `StorageManifest`, `append_audit_event()`, `record_rejection()` |
| Tests | Ordre des 7 contrôles, mapping codes/causes, redaction secrets, pseudo HMAC, non-écriture sur refus, Merkle/custody avec `hklib` |

### Dev B — Integrity / Forensics / Audit / Ops

| Catégorie | Détail |
|---|---|
| Fichiers | `routes/integrity.py`, `routes/forensics.py`, `routes/privacy.py`, `routes/audit.py`, `domain/audit_chain.py`, `domain/integrity_service.py`, `domain/forensics_service.py`, `domain/erasure_service.py`, `infra/repositories/audit_repo.py`, `infra/repositories/incidents_repo.py`, `workers.py`, `api/tests/test_audit_chain.py`, wiring auth/workers dans `main.py` |
| Fonctionnalités | P4 (verify/status/restauration/rattrapage), P5 (forensics/audit/erase/status), métriques integrity/restoration/audit/forensic/chain_valid |
| Dépendances | Manifest + hash + custody écrits par Dev A ; format `subject_keys` et chiffrement Dev A |
| Interfaces à figer avant code | `AuditEntryInput/Stored`, `IntegrityStatus`, `ForensicQuery`, `ErasureProof`, helpers auth (Bearer jury, 2 approbations, rôle investigator) |
| Tests | Hash/recalcul audit chain, auth en-têtes/approbations, logique « hash attendu != N1 », idempotence restauration |

### Synchronisation (anti-collision)

- **Dev A seul** : `ingest*.py`, `storage*.py`, `validation.py`, `privacy_crypto.py`, `minio_store.py`, repos events/custody/rejections/subject_keys.
- **Dev B seul** : `integrity*.py`, `forensics*.py`, `erasure_service.py`, `audit*.py`, `incidents_repo.py`, `workers.py`.
- **Fichiers partagés (courts, séquencés)** : `main.py`, `settings.py`, `metrics_def.py`, `deps.py`, `domain/models.py`, `domain/errors.py` — interfaces figées dans les 30 premières minutes, puis gel.
- **Points de merge** : après P2 + helper audit ; puis après P3 (manifest/custody) ; puis intégration P4/P5.

---

## 10. Interfaces techniques à définir

### Contrats HTTP (inchangés)
- Chemins/méthodes/codes conformes au sujet.
- Réponses `storage-status` et `forensic-proof` conformes aux schémas JSON du kit.

### Interface de validation (P2)

```text
Entrée  : JSON brut + IP client + received_at
Sortie  : ValidatedBatch(batch_id, created_at, source_module, key_fp,
                         payload_hash, logs, nonce, difficulty, signature_validated=True)
Erreur  : cause ∈ {structure, pow, hash, key, signature, clock, replay}
          + http_code associé (422/429/422/403/403/422/409)
```

### Enregistrement de rejet

```text
batch_id?      : valeur sûre si extractible
sender_pseudo  : hklib.pseudonym(HK_HMAC_KEY, f"{source_module}|{client_ip}", 16)
cause          : structure|pow|hash|key|signature|clock|replay
http_code      : code HTTP correspondant
```

### Manifest objet / stockage

```text
Objet lot     : batches/{batch_id}.json           (contenu nettoyé, PII chiffrée par sujet)
Manifest      : batches/{batch_id}.manifest.json   (leaves, root, payload_hash,
                                                    object_sha256, batch_id, created_at)
Noeuds        : N1, N2, N3 (même clé logique)
Référence     : hash attendu lu depuis custody/manifest N2, jamais N1
```

### Insertion custody (atomique)

```sql
-- pseudo-flux
BEGIN;
SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1 FOR UPDATE;
-- calcul merkle_root + custody_hash(previous_hash,...)
INSERT INTO custody (...) VALUES (...);
INSERT INTO events (...) VALUES (...), ...;
COMMIT;
```

### Append audit (chaîné)

```text
input         : action, role, case_id, reason, result, details (sans PII)
previous_hash : dernier audit hash ou GENESIS
entry_payload : payload canonique (format figé et documenté)
current_hash  : SHA256(previous_hash + canonical_json(entry_payload))
stockage      : INSERT audit_log atomique (verrou/transaction)
```

### Authentification / autorisation

| Cas | Mécanisme attendu |
|---|---|
| Jury (integrity verify) | `Authorization: Bearer ${HK_JURY_TOKEN}` |
| Erase | `Authorization: Bearer ${HK_JURY_TOKEN}` + `X-HK-Approval-A` + `X-HK-Approval-B` (valeurs exactes env) |
| Forensics search | `X-HK-Role: investigator` + `X-HK-Case-ID` non vide + `X-HK-Reason` 20-300 chars |
| Déchiffrement forensics | + `X-HK-Approval-A` + `X-HK-Approval-B` |
| Audit access | rôle investigator requis |

### Erasure

```text
subject_pseudo = hklib.pseudonym(HK_HMAC_KEY, subject_id)
Stockage clé   = subject_keys(subject_pseudo, wrapped_key, created_at, destroyed_at)
Erase          : wrapped_key = NULL, destroyed_at = now()
Interdits      : supprimer/modifier objets WORM, hashes, chaîne custody ; stocker subject_id en clair
```

---

## 11. Plan d'implémentation priorisé

| Temps | Action | Responsable | Dépendances | Sortie attendue |
|---|---|---|---|---|
| T0–30 min | Extraire `settings/metrics_def/deps` sans casser comportement ; figer modèles/erreurs/interfaces ; vérifier boot + `pytest api/tests -q` | A+B | Socle | Base stable, interfaces gelées |
| T0:30–3:30 | `/ingest/batch` + 7 contrôles + fenêtre PoW 1s + rejections + métriques P2 | Dev A | Fondations | P2 fonctionnel |
| T0:30–3:30 | `audit_chain.py` + `audit_repo.append()` + auth helpers + stubs propres | Dev B | Fondations | Brique audit/auth réutilisable |
| T3:30–7:00 | Privacy pipeline, manifests, MinIO N1/N2/N3, Merkle/custody transactionnels, `/storage/status` | Dev A | P2 + audit interface | P3 fonctionnel |
| T7:00–9:30 | Worker intégrité, verify/status, restauration N2, rattrapage, incidents/audit | Dev B | P3 manifests/custody | P4 fonctionnel |
| T7:00–10:30 | Forensics search/proof + erase/status + audit access + limites export | A+B | P3, auth, audit chain | P5 fonctionnel |
| T10:30–12:30 | Charge 15k/60s, pic >20k, N2 down/up, corrections p99/blocages, métriques dashboard | A+B | P2-P5 | P6 stabilisé |
| T12:30–14:30 | PREUVES/README, validate, preflight final, test archive neuve offline, zip+sha256 | A+B | Tout | Remise conforme |

---

## 12. Checklist de validation avant soumission

### Conformité socle / jury
- [ ] Basé sur copie `KIT/socle` (pas de kit embarqué inutile) ; `vendor/wheels`, `monitoring/`, `init_storage.py`, `hklib.py`, `001_socle.sql` présents/intacts.
- [ ] Labels Docker rôles uniques conservés ; seuls ports API/Grafana publiés ; budget <= 4 vCPU / 6 Gio.
- [ ] Aucun secret hardcodé ; `.env` non inclus ; `HK_*` lus depuis l'environnement.

### Sécurité / fonctionnel
- [ ] P2 : 7 contrôles dans l'ordre exact ; codes `422/429/422/403/403/422/409` ; aucun effet de bord sur refus ; ligne `rejections` avec `sender_pseudo` HMAC.
- [ ] P3 : aucune IP/`subject_id`/`actor`/secret en clair dans `events`, N1/N2/N3, logs ; redactions comptées ; objets N1/N2/N3 < 5 s.
- [ ] P3 : Merkle + custody recalculables (`hklib`) ; 100 lots parallèles => chaîne linéaire.
- [ ] P4 : hash attendu depuis custody/manifeste N2 (jamais N1) ; corruption détectée < 15 s ; restauration auto ; N2 down/up sans 5xx ; rattrapage < 2 min.
- [ ] P5 : forensics 403 sans rôle/dossier/motif ; masquage par défaut ; déchiffrement seulement 2 approbations ; export limité ; audit chaîné intact ; erase exige jury + 2 approbations ; données illisibles partout après erase.
- [ ] P6 : 15k ev/s pendant 60 s sans 500/perte, p99 ingestion <= 50 ms ; pic > 20k => `hk_pow_difficulty` 8 puis retour à 6.

### Observabilité / validation
- [ ] 14 métriques obligatoires + 15 dashboard exposées ; métriques « À ALIMENTER » effectivement alimentées.
- [ ] `python -m pytest api/tests -q` passe (hklib).
- [ ] `validate.py --submission ... --base-url ...` PASS.
- [ ] `preflight-submission.py --stage final` PASS.
- [ ] Test décisif : archive décompressée en dossier neuf, réseau coupé, `docker compose build --pull=false && up -d --pull never`, `/health` healthy < 5 min.

---

## 13. Limites de l'analyse et points non testés

### Limites
- Analyse basée sur l'inspection statique des fichiers du kit et des documents du workspace.
- Les recommandations de performance (p99, 15k ev/s) sont des orientations architecturales, pas des mesures.
- Le comportement réel de MinIO Object Lock/COMPLIANCE, de TimescaleDB sous charge, et des workers asyncio n'a pas été observé en exécution.

### Non testé / non prouvé
- Aucun `docker compose up` exécuté.
- Aucun endpoint métier testé (tous 501 dans le socle).
- Aucun `pytest` exécuté dans ce rapport.
- Aucun `validate.py` ni `preflight-submission.py` exécuté.
- Aucune mesure de latence, de charge, de rattrapage, ni de détection d'intégrité.
- Aucune vérification runtime de l'effacement cryptographique.

### Faits vs recommandations
- **Faits vérifiés** : contenu des fichiers inspectés (main, hklib, init_storage, test_hklib, Dockerfile, requirements, docker-compose, 001_socle.sql, PREUVES/README socle, contrats, sample-corpus manifest, test-vectors, validate.py, preflight-submission.py, creer-equipe.py, monitoring configs).
- **Recommandations** : architecture cible, découpage fichiers, choix de verrous, stratégie de rattrapage, format d'audit chain détaillé, limites d'export — à valider par implémentation et tests.
