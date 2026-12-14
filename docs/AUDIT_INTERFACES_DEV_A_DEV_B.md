# Audit technique et contrat d’interfaces Dev A / Dev B

## Contexte et périmètre

**Aucune implémentation Dev A n’a encore été réalisée.** Le dossier `hack_ensa_khouribga/` contient l’architecture cible `docs/ARCHITECTURE_FINALE_V2.md`, mais pas encore de code applicatif.

Les fichiers techniques mentionnés ci-dessous appartiennent au **socle officiel** `Phase 1 HK_2026/KIT/socle/`. Ils pourront servir de base de travail. Ils ne constituent pas une implémentation Dev A.

- **EXISTANT** : confirmé dans le code du kit.
- **PROPOSITION** : interface suggérée pour le travail commun.
- **À VALIDER** : décision à prendre ensemble avant de figer le contrat.

## 1. État actuel de Dev A

| Élément | État |
|---|---|
| Routes Dev A : ingestion et statut de stockage | Absentes du projet. Le socle contient des routes qui répondent `501`. |
| Services de validation, ingestion, privacy et stockage | Absents. |
| Repositories Dev A | Absents. |
| Adaptateur MinIO commun | Absent. |
| Gestion des clés sujet et chiffrement métier | Absents. |
| Réplication et resynchronisation | Absentes. |
| Tests Dev A | Absents. |

Le socle fournit toutefois un point d’entrée FastAPI avec configuration, clients MinIO et pool PostgreSQL ; `/health` et `/metrics` ; un contrôle périodique de disponibilité MinIO ; le schéma SQL initial ; `hklib.py`, qui contient les calculs purs de signature, PoW, Merkle, custody et pseudonymisation ; et `init_storage.py`, qui configure les buckets.

**Références :**

- `KIT/socle/api/app/main.py:35-60`, `141-207`, `228-247`
- `KIT/socle/api/app/main.py:250-291` — routes métier à `501`
- `KIT/socle/api/app/hklib.py:22-145`
- `KIT/socle/api/app/init_storage.py:22-58`

### Tests

Le seul fichier de test applicatif présent dans le socle est `KIT/socle/api/tests/test_hklib.py`. Il vérifie cinq aspects : canonicalisation, PoW, Merkle, custody et signature ECDSA valide.

`pytest` n’était pas installé dans l’environnement courant lors de l’audit. Les cinq vérifications équivalentes ont néanmoins été exécutées sans écriture avec les vecteurs officiels : **5/5 réussies**. Cela valide uniquement les calculs testés de `hklib.py`, pas notre future implémentation.

## 2. Structure de `custody`

### EXISTANT : schéma SQL du socle

La table `custody` est définie dans `KIT/socle/db/migrations/001_socle.sql:40-59`. Sa colonne `storage` est :

```sql
storage jsonb NOT NULL DEFAULT '{}'::jsonb
```

Sa seule valeur JSON exacte définie par défaut est donc :

```json
{}
```

**Ce n’est pas une ligne réellement enregistrée en base** : aucune base n’a été interrogée. Aucun code d’équipe ne construit actuellement le contenu de `storage`.

Le commentaire SQL suggère, pour chaque nœud, des champs `key`, `version_id` et `sha256`, mais le schéma ne les impose pas et ne définit pas leurs types.

### Emplacement des champs demandés

Ces informations sont des **colonnes de `custody`**, pas des champs obligatoires de `custody.storage`.

| Information | Colonne SQL | Type |
|---|---|---|
| `batch_id` | `batch_id` | `uuid NOT NULL UNIQUE` |
| `payload_hash` | `payload_hash` | `text NOT NULL` |
| `merkle_root` | `merkle_root` | `text NOT NULL` |
| `previous_hash` | `previous_hash` | `text NOT NULL UNIQUE` |
| `custody_hash` | `current_hash` | `text NOT NULL UNIQUE` |
| `created_at` | `created_at` | `text NOT NULL` |
| `source_module` | `source_module` | `text NOT NULL` |
| `pow_nonce` | `pow_nonce` | `bigint NOT NULL` |
| `pow_difficulty` | `pow_difficulty` | `integer NOT NULL` |

`hklib.custody_hash(...)` calcule le hash, mais ne l’enregistre pas en base : `KIT/socle/api/app/hklib.py:133-138`.

### PROPOSITION de la V2

La V2 propose un objet par nœud avec notamment `key`, `version_id`, `sha256`, `status` et `synced_at` : `ARCHITECTURE_FINALE_V2.md:336-351`.

**À VALIDER ensemble :**

1. Le schéma exact et versionné de `storage`.
2. Les états de réplication et leurs transitions.
3. L’emplacement du hash de confiance des octets archivés.
4. La mise à jour concurrente d’un nœud sans écraser l’état d’un autre.
5. Les informations nécessaires à la reprise après crash.

## 3. Stockage MinIO et manifestes

### EXISTANT : infrastructure prévue par le socle

| Nœud | Adresse interne | Bucket | Politique prévue |
|---|---|---|---|
| N1 | `warm-n1:9000` | `logs` | Versionnement |
| N2 | `cold-n2:9000` | `logs` | Object Lock `COMPLIANCE` |
| N3 | `cold-n3:9000` | `logs` | Object Lock `COMPLIANCE` |

La durée WORM est lue depuis `HK_WORM_RETENTION_DAYS`, avec `365` comme valeur par défaut. Chaque nœud dispose d’un volume distinct dans le Compose du socle.

**Références :** `KIT/socle/api/app/init_storage.py:22-23`, `42-58` ; `KIT/socle/docker-compose.yml:107-123`.

Ces éléments décrivent le code et la configuration fournis ; ils n’ont pas été vérifiés en lançant les services.

### Objets et manifestes

- **Convention réellement utilisée pour les objets :** aucune implémentation.
- **Enregistrement de manifestes :** aucun code existant.
- **Structure exacte d’un manifeste :** non définie par un code applicatif existant.
- **Interface commune de lecture, écriture, vérification et restauration :** absente.

La V2 **propose** les noms suivants, sans les implémenter :

```text
batches/<batch_id>.json
batches/<batch_id>.manifest.json
```

Référence : `ARCHITECTURE_FINALE_V2.md:433-440`.

Le sujet exige que les manifestes N2/N3 contiennent notamment les **feuilles Merkle**, la racine, le `payload_hash` et le hash de l’objet : `SUJET.md:234-242`.

### Indisponibilité N2 ou N3

Le socle détecte qu’un bucket ne répond pas et met à jour `hk_storage_healthy`, mais il n’effectue aucune réplication ni resynchronisation. Référence : `KIT/socle/api/app/main.py:153-168`.

**À VALIDER :** format et nommage du manifeste, opérations idempotentes, gestion des conflits WORM, timeouts et protocole de reprise.

## 4. Cryptographie et clés sujet

### EXISTANT

Le projet ne chiffre actuellement aucune donnée personnelle : il n’y a pas d’implémentation Dev A.

Le socle inclut la bibliothèque `cryptography` et `hklib.py` utilise la cryptographie pour la signature ECDSA et la pseudonymisation HMAC. Il n’implémente pas de chiffrement AES-GCM par sujet.

**Références :** `KIT/socle/api/requirements.txt:6` ; `KIT/socle/api/app/hklib.py:41-59`, `141-145`.

Le schéma SQL prévoit :

| Colonne `subject_keys` | Type |
|---|---|
| `subject_pseudo` | `text PRIMARY KEY` |
| `wrapped_key` | `bytea`, nullable |
| `created_at` | `timestamptz NOT NULL` |
| `destroyed_at` | `timestamptz`, nullable |

Référence : `KIT/socle/db/migrations/001_socle.sql:99-105`.

| Question | État réel |
|---|---|
| Algorithme actuellement utilisé pour chiffrer les données personnelles | Aucun : fonctionnalité non implémentée. |
| Format de `wrapped_key` | Non défini au-delà d’un `bytea` nullable. |
| Emplacement du nonce, de l’AAD et du tag | Non défini. |
| Chiffrement / déchiffrement par sujet | Non implémenté. |
| Destruction de clé | Le sujet prévoit `wrapped_key = NULL` et `destroyed_at` renseigné, mais la route du socle répond `501`. |

Références : `SUJET.md:229-232`, `332-341` ; `KIT/socle/api/app/main.py:279-286`.

### PROPOSITION

Utiliser le choix cible de la V2 : **AES-GCM par sujet**, avec une clé de données sujet protégée par une clé dérivée ou issue de `HK_MASTER_KEY`.

**À VALIDER :** format versionné de `wrapped_key` ; représentation du nonce et du tag ; AAD et manière de le reconstruire ; dérivation de la clé maître ; format des champs chiffrés ; comportement en cas de réingestion d’un sujet effacé.

## 5. Audit partagé

### EXISTANT

La fonction `append_audit_event` **n’existe pas** dans le code du projet ni dans le `main.py` du socle.

Le socle prévoit la table suivante :

| Colonne `audit_log` | Type |
|---|---|
| `seq` | `bigserial PRIMARY KEY` |
| `at` | `timestamptz NOT NULL DEFAULT now()` |
| `action` | `text NOT NULL` |
| `role` | `text`, nullable |
| `case_id` | `text`, nullable |
| `reason` | `text`, nullable |
| `result` | `text NOT NULL` |
| `details` | `jsonb NOT NULL DEFAULT '{}'` |
| `previous_hash` | `text NOT NULL` |
| `current_hash` | `text NOT NULL UNIQUE` |

Référence : `KIT/socle/db/migrations/001_socle.sql:72-84`.

Aucun code ne calcule actuellement le hash d’audit ni ne sérialise les ajouts. La contrainte unique sur `current_hash` ne suffit pas, à elle seule, à garantir l’absence de branche sous concurrence.

### PROPOSITION

La V2 prévoit `SHA256(previous_hash + contenu_canonique_de_la_ligne)`, un verrou transactionnel PostgreSQL distinct de celui de custody et une chaîne append-only. Référence : `ARCHITECTURE_FINALE_V2.md:516-532`.

Interface suggérée pour Dev B :

```python
async def append_audit_event(
    conn: AsyncConnection,
    *,
    action: str,
    result: str,
    role: str | None,
    case_id: str | None,
    reason: str | None,
    details: dict,
) -> AuditRecord: ...
```

**Fichier proposé :** `api/app/domain/audit_chain.py`.

La fonction utiliserait la transaction de l’appelant, prendrait le verrou d’audit, lirait la tête puis ajouterait la ligne, sans faire de commit autonome.

**À VALIDER :** contenu canonique exact, timestamp hashé, genesis, encodage, nettoyage de `reason` et `details`, ordre des verrous et type de retour.

## 6. Réplication et resynchronisation N2

### EXISTANT

Il n’y a actuellement aucun code de réplication, aucun worker de resynchronisation, aucun mécanisme de retry d’objets et aucune stratégie effective de rattrapage après retour de N2.

`storage_watch(app)` surveille la disponibilité, mais ne copie aucun objet : `KIT/socle/api/app/main.py:165-168`. Le socle indique explicitement qu’il faut encore ajouter les tâches de réplication et d’intégrité : `main.py:191-203`.

### PROPOSITION de répartition

- **Dev A** : adaptateur MinIO, lecture/écriture/vérification idempotentes, format des objets et état persistant de réplication.
- **Dev B** : worker de resynchronisation et orchestration, en utilisant l’interface commune Dev A.
- **Commun** : tests de panne, retour N2 et concurrence.

Aucune fonction Dev A de haut niveau n’est encore disponible pour Dev B.

### Point critique à résoudre

La V2 prévoit un commit DB avant l’écriture des objets MinIO. Si le processus tombe après ce commit mais avant la première écriture N1, un état `pending` seul ne garantit pas que les octets exacts de l’archive chiffrée puissent être reconstruits.

Il faut définir ensemble un protocole de durabilité et de reprise, tout en respectant les deux contraintes : aucun objet pour un lot rejeté et aucune donnée sensible stockée en clair.

## 7. Tableau des interfaces communes

| Interface | État actuel | Fichier / fonction | Format ou signature exacte | Ce que Dev B peut utiliser | Décision nécessaire |
|---|---|---|---|---|---|
| `custody.storage` | Colonne SQL prévue ; aucun format d’équipe | `KIT/socle/db/migrations/001_socle.sql:56` | `jsonb NOT NULL DEFAULT '{}'::jsonb` | Schéma SQL | Structure par nœud, états, hash de confiance, concurrence |
| Objets et manifestes | Non implémentés | `init_storage.py` initialise seulement les buckets | Bucket `logs` ; aucun format d’objet ou manifeste implémenté | Configuration du socle | Nommage, format versionné, feuilles Merkle, WORM |
| Interface commune MinIO | Absente ; clients bruts uniquement | `KIT/socle/api/app/main.py:197-200` | `app.state.minio[node]` | Client MinIO brut si le socle est repris | Adaptateur commun, erreurs et sémantique de vérification |
| `wrapped_key` et AES-GCM | Colonne prévue ; chiffrement absent | `001_socle.sql:99-105` | `wrapped_key bytea NULL` | Schéma SQL | Format, nonce, tag, AAD, dérivation, effacement |
| `append_audit_event` | Absente | Table : `001_socle.sql:72-84` | Aucune signature existante | Colonnes SQL | Signature, transaction, hash canonique et verrou |
| Recherche et lecture des événements | Table prévue ; recherche non implémentée | `001_socle.sql:11-35` ; `main.py:274-276` | Colonnes SQL ; aucun repository | Schéma et index | Recherche, pagination et accès aux archives après 24 h |
| Resync N2 | Non implémentée | `main.py:165-168`, `191-203` | `storage_watch(app)` surveille seulement | Détection d’état du socle | Worker, fonctions partagées, reprise, concurrence |

## 8. Proposition de contrat technique commun

Les interfaces suivantes sont des **propositions**, pas des fonctions existantes. Les chemins sont relatifs à la future base de travail. Les types et erreurs proposés restent à définir.

### 8.1 Custody et état de stockage

**Propriétaire proposé : Dev A**  
**Fichier proposé :** `api/app/infra/repositories/custody_repo.py`

```python
async def get_custody(
    conn: AsyncConnection,
    batch_id: UUID,
) -> CustodyRecord | None: ...

async def update_node_storage(
    conn: AsyncConnection,
    batch_id: UUID,
    node: Literal["n1", "n2", "n3"],
    state: NodeStorageState,
) -> None: ...
```

- `get_custody` retourne la ligne ou `None`.
- `update_node_storage` met à jour l’état d’un seul nœud dans la transaction fournie.
- **Erreurs proposées :** `DatabaseError`, `CustodyNotFound`, `InvalidStorageState`.
- **À valider :** types exacts, transitions, hash de confiance et protection des mises à jour concurrentes.

### 8.2 Adaptateur MinIO

**Propriétaire proposé : Dev A**  
**Fichier proposé :** `api/app/infra/minio_store.py`

```python
async def read_object(
    node: Node,
    key: str,
    *,
    version_id: str | None = None,
) -> bytes: ...

async def put_object_idempotent(
    node: Node,
    key: str,
    data: bytes,
    *,
    expected_sha256: str,
) -> ObjectWriteResult: ...

async def verify_object(
    node: Node,
    key: str,
    *,
    expected_sha256: str,
) -> bool: ...

async def restore_n1_from_n2(
    key: str,
    *,
    expected_sha256: str,
) -> ObjectWriteResult: ...
```

- `ObjectWriteResult` exposerait au minimum l’identifiant de version et le hash vérifié.
- La restauration doit vérifier N2 contre un hash de confiance extérieur à N1 avant d’écrire une nouvelle version N1.
- **Erreurs proposées :** `StorageUnavailable`, `ObjectNotFound`, `IntegrityMismatch`, `ObjectConflict`.
- **À valider :** comportement en cas d’objet WORM déjà présent, timeouts, concurrence et traitement des manifestes.

### 8.3 Clés sujet et AES-GCM

**Propriétaire proposé : Dev A**  
**Fichier proposé :** `api/app/domain/privacy_crypto.py`

```python
def wrap_subject_key(
    subject_key: bytes,
    *,
    master_key: bytes,
    subject_pseudo: str,
) -> bytes: ...

def unwrap_subject_key(
    wrapped_key: bytes,
    *,
    master_key: bytes,
    subject_pseudo: str,
) -> bytes: ...

def encrypt_sensitive_fields(
    event: dict,
    *,
    subject_key: bytes,
    batch_id: UUID,
    subject_pseudo: str,
) -> dict: ...

def decrypt_sensitive_fields(
    event: dict,
    *,
    subject_key: bytes,
    batch_id: UUID,
    subject_pseudo: str,
) -> dict: ...
```

- Retour : enveloppe binaire pour la clé et dictionnaire sérialisable pour l’événement.
- **Erreurs proposées :** `InvalidKeyFormat`, `AuthenticationFailed`, `SubjectKeyErased`.
- **À valider :** format d’enveloppe, AAD, nonce, tag, version et politique après effacement.
- **Frontière proposée :** Dev A fournit le format et la cryptographie ; Dev B contrôle l’autorisation de déchiffrement et orchestre l’effacement.

### 8.4 Ajout d’audit

**Propriétaire proposé : Dev B**  
**Fichier proposé :** `api/app/domain/audit_chain.py`

```python
async def append_audit_event(
    conn: AsyncConnection,
    *,
    action: str,
    result: str,
    role: str | None,
    case_id: str | None,
    reason: str | None,
    details: dict,
) -> AuditRecord: ...
```

- Utilise la transaction de l’appelant, sans commit autonome.
- Retour proposé : au minimum `seq`, `previous_hash` et `current_hash`.
- **Erreurs proposées :** `InvalidAuditEvent`, `DatabaseError`.
- **À valider :** canonicalisation, genesis, verrou transactionnel et suppression des données personnelles des champs libres.

### 8.5 Recherche d’événements

**Propriétaire proposé : Dev A pour le repository ; Dev B pour les autorisations et les preuves forensiques.**  
**Fichier proposé :** `api/app/infra/repositories/events_repo.py`

```python
async def search_events(
    conn: AsyncConnection,
    *,
    query: str,
    limit: int,
    offset: int,
) -> list[EventRecord]: ...
```

- Retour proposé : événements masqués avec les informations nécessaires pour retrouver le lot et construire la preuve, notamment `batch_id`, `leaf_index` et `leaf_hash`.
- **Erreurs proposées :** `InvalidQuery`, `DatabaseError`.
- **À valider :** types de recherche, pagination, plafond d’export et accès après la rétention hot de 24 h.

### 8.6 Resynchronisation

**Propriétaire proposé : Dev B**, avec les opérations MinIO et repository fournies par Dev A.  
**Fichier proposé :** `api/app/workers.py`

```python
async def run_replication_once(
    ctx: AppContext,
) -> ReplicationReport: ...
```

- Retour proposé : bilan des objets ou lots examinés, recopiés et en échec.
- Les erreurs transitoires seraient enregistrées et retentées ; une incohérence de hash ne doit jamais être déclarée comme une copie saine.
- **Erreurs proposées :** erreurs typées de stockage et de base ; traitement par objet à préciser.
- **À valider :** source des octets, fréquence, verrouillage, taille des lots de travail, métriques et protocole après crash.

## 9. Décisions à prendre ensemble avant de coder

1. **Figer le format de `custody.storage`** et les règles de concurrence.
2. **Définir la frontière d’acceptation d’un lot et la reprise après crash**, particulièrement avant la première écriture N1.
3. **Figer l’archive et le manifeste**, y compris les feuilles Merkle et leur disponibilité pour forensics après 24 h.
4. **Figer le format AES-GCM et `wrapped_key`** : nonce, tag, AAD, version, dérivation et réingestion après effacement.
5. **Définir le contrat d’audit** : canonicalisation, genesis, verrouillage et nettoyage des champs.
6. **Confirmer le partage du resync** : adaptateur Dev A, worker Dev B.
7. **Définir le contrat de recherche forensique**, notamment la pagination et le format de réponse au regard du schéma officiel.
8. **Prévoir les tests communs** : concurrence, crash, panne N2, corruption N1, preuve Merkle et crypto-effacement.

**Aucune implémentation ne commence avant validation de ces interfaces.**
