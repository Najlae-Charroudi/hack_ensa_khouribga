# Contrat technique partagé — Dev A / Dev B

**Statut : brouillon de travail ; aucune interface ni format ci-dessous n’est implémenté ou accepté par les deux développeurs.**

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE** pour l’ensemble des formats, signatures, erreurs et décisions de ce document, sauf lorsqu’un élément est explicitement identifié comme officiel ou existant dans le KIT. Un exemple JSON ici est un exemple de contrat futur, pas une donnée observée en base ou dans MinIO. Aucune décision ne modifie à elle seule `ARCHITECTURE_FINALE_V2.md`.

## 1. Sources, état et invariants

- **EXISTANT, KIT officiel version 2.0.0** : `Phase 1 HK_2026/KIT_VERSION`, `README.md`, `SUJET.md`, `REGLEMENT.md`, `KIT/README.md` ; `KIT/socle/api/app/main.py`, `hklib.py`, `init_storage.py`, `api/tests/test_hklib.py`, `db/migrations/001_socle.sql`, `docker-compose.yml`, `.env.example` ; `KIT/contracts/`, `KIT/test-vectors/`, `KIT/sample-corpus/manifest.json`.
- **Architecture cible** : `docs/ARCHITECTURE_FINALE_V2.md`. Audit de contexte : `docs/AUDIT_INTERFACES_DEV_A_DEV_B.md`. Le projet ne contient pas encore de code métier Dev A ; les fichiers du KIT ne sont pas du code développé par l’équipe.
- Le socle expose le bucket `logs`, initialise N1 versionné et N2/N3 en Object Lock COMPLIANCE, et les routes métier répondent `501`. Le schéma prévoit `custody.storage jsonb DEFAULT '{}'` et `subject_keys.wrapped_key bytea` ; il ne définit aucun des formats ci-dessous.
- Invariants officiels : contrôles structure/PoW/hash/clé/signature/horloge/rejeu dans cet ordre, réponses `422/429/422/403/403/422/409` ; aucun événement, custody ou objet MinIO pour un lot rejeté, seulement la preuve minimale de refus ; PoW sur le hash annoncé, difficulté serveur 6 si au plus 20 000 événements reçus en 1 s, lot courant compris, 8 au-delà ; ECDSA P-256/SHA-256 sur `logs` canonique ; Merkle et custody selon `hklib.py` et les vecteurs officiels. Ne jamais enregistrer de secret ou PII en clair ; ne jamais modifier les copies WORM lors d’un effacement.
- Budgets et objectifs officiels inchangés : offline, 4 vCPU / 6 Gio, écritures nominales sous 5 s, détection corruption sous 15 s, rattrapage N2 sous 2 min, charge cible 15 000 événements/s et p99 ingestion ≤ 50 ms. **Aucune preuve de performance n’est disponible.**

## 2. Types et conventions communs

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE**

- Les chemins des modules ci-dessous sont relatifs à la future racine du socle d’équipe. `AsyncConnection` est une connexion psycopg asynchrone détenue par l’appelant ; une fonction recevant `conn` ne fait ni `commit` ni `rollback` sauf mention expresse.
- `Node = Literal["n1", "n2", "n3"]` ; `HashHex` est un `str` de 64 caractères hexadécimaux minuscules ; `UUID` est `uuid.UUID`, sérialisé en chaîne canonique minuscule ; dates générées en UTC RFC 3339 avec `Z`. `created_at` reçu reste exactement la chaîne originale pour custody.
- `Base64` signifie RFC 4648 alphabet standard, avec padding, décodage strict ; `canonical_json` signifie `hklib.canonical_json` et produit des octets UTF-8. SHA-256 désigne le hash des octets exacts, pas l’ETag MinIO.
- Erreurs internes typées, sans corps brut, identité, secret ni jeton dans leur message : `DatabaseUnavailable`, `NotFound`, `InvalidFormat`, `KeyUnavailable`, `AuthenticationFailed`, `StorageUnavailable`, `IntegrityMismatch`, `ObjectConflict`, `ConcurrentUpdate`. Les erreurs spécifiques indiquées ci-dessous s’ajoutent aux erreurs de validation des paramètres et indisponibilité de la dépendance ; les exceptions inattendues ne sont pas dissimulées. Les noms exacts sont proposés dans `api/app/domain/errors.py`.
- Les exemples d’appel utilisent des variables préexistantes fictives (`store`, `conn`, `batch_id`, etc.) uniquement pour illustrer le contrat. Ils ne sont pas des fonctions factices ni du code exécutable existant.

## 3. `custody.storage` et chaîne de garde

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE**

La table `custody` porte déjà `batch_id` UUID, `payload_hash`, `merkle_root`, `previous_hash`, `current_hash` (hash custody), `created_at` texte original, `source_module`, `pow_nonce` et `pow_difficulty`. Ne pas les remplacer par des champs JSON.

Schéma proposé : toutes les clés ci-dessous sont obligatoires ; un état initial a `version_id` et `synced_at` à `null` pour chaque nœud. `sha256` vaut le même hash de l’archive sur les trois nœuds, même si un nœud est en attente ; il ne prouve pas que l’objet y existe. `status=ok` ne signifie que **archive et manifeste** présents et relus avec leurs hashes attendus. Le hash du manifeste est indépendant et ancré en DB, pas dans N1.

```json
{
  "format_version": 1,
  "object_key": "batches/00000000-0000-4000-8000-000000000001.json",
  "manifest_key": "batches/00000000-0000-4000-8000-000000000001.manifest.json",
  "object_sha256": "<64 lowercase hex characters>",
  "manifest_sha256": "<64 lowercase hex characters>",
  "nodes": {
    "n1": {"status": "pending", "version_id": null, "manifest_version_id": null, "sha256": "<same object sha256>", "synced_at": null},
    "n2": {"status": "pending", "version_id": null, "manifest_version_id": null, "sha256": "<same object sha256>", "synced_at": null},
    "n3": {"status": "pending", "version_id": null, "manifest_version_id": null, "sha256": "<same object sha256>", "synced_at": null}
  }
}
```

Les valeurs entre `<...>` sont des **placeholders illustratifs**, pas des valeurs de test valides. `version_id` et `manifest_version_id` sont `str | null`, `synced_at` est `str | null`. `status` appartient à `pending | ok | failed`. La clé `nodes`, le hash du manifeste et `format_version` sont des propositions qui précisent et diffèrent de la forme illustrative V2 §8.2 : à adopter explicitement, pas présumés compatibles avec un code existant.

**Concurrence custody :** dans la transaction d’acceptation, `pg_advisory_xact_lock(hashtext('hk_custody_chain'))`, lire la tête `seq DESC`, revérifier le rejeu, calculer avec `hklib.custody_hash`, insérer custody et events dans la même transaction. Les contraintes `UNIQUE` protègent également `batch_id`, `previous_hash` et `current_hash`. Ne pas dépendre d’un verrou sur la dernière ligne pour la chaîne vide. Mise à jour d’un nœud par `jsonb_set` sur son seul chemin ou verrouillage de ligne, jamais remplacement aveugle de tout le JSON ; un contrôle de génération ou verrou empêche un worker de remplacer un résultat plus récent. Aucun réseau MinIO sous le verrou custody.

## 4. Objets MinIO et formats

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE**

Même bucket `logs` sur N1/N2/N3. Pour chaque UUID canonique `batch_id` : `batches/<batch_id>.json` et `batches/<batch_id>.manifest.json`. Mêmes octets sur les trois nœuds. N1 versionné ; N2/N3 WORM COMPLIANCE. Pas de nom fondé sur une valeur utilisateur non validée. Chaque objet est sérialisé une seule fois en JSON canonique avant les copies ; les champs chiffrés utilisent des nonces aléatoires fixés lors de cette construction et ne sont jamais régénérés lors d’un retry.

### 4.1 Archive proposée — schéma exact v1

Objet racine : uniquement `format_version: 1`, `batch_id: str`, `created_at: str` (valeur de l’enveloppe), `source_module: str`, `events: list[ArchivedEvent]`. Chaque événement, dans l’ordre original, possède uniquement :

```json
{
  "log_id": "00000000-0000-4000-8000-000000000002",
  "timestamp": "2026-01-01T12:00:00Z",
  "source_type": "http",
  "source_node": "node-a",
  "action": "login",
  "status": 200,
  "event_type": "normal",
  "content_masked": "message nettoyé",
  "src_ip_pseudo": "<16 lowercase hex characters>",
  "dst_ip_pseudo": "<16 lowercase hex characters>",
  "subject_pseudo": "<16 lowercase hex characters>",
  "actor_pseudo": "<16 lowercase hex characters>",
  "sensitive": {"v": 1, "nonce_b64": "<base64 12 bytes>", "ciphertext_and_tag_b64": "<base64 ciphertext and 16-byte tag>"}
}
```

`sensitive` est chiffré avec la clé propre au sujet et contient le JSON canonique des champs `src_ip`, `dst_ip`, `subject_id`, `actor` : **jamais** les secrets ni `free_text` brut. `content_masked` et tous les champs textuels conservés doivent être nettoyés avant persistance ; la seule pseudonymisation des quatre champs ne suffit pas à garantir qu’un texte libre ne contient pas de PII. Définir une politique de détection/minimisation pour les textes et champs contrôlés par le client avant adoption. Aucune clé, approbation ou valeur brute de ces quatre champs ne doit apparaître ailleurs. La preuve Merkle porte sur l’événement reçu, pas sur cet objet transformé.

### 4.2 Manifeste proposé — schéma exact v1

Objet JSON canonique ayant exactement : `format_version: int` (=1), `batch_id: str`, `created_at: str` (enveloppe originale), `source_module: str`, `payload_hash: HashHex`, `merkle_root: HashHex`, `leaves: list[HashHex]` dans l’ordre reçu, `object_sha256: HashHex`, `event_count: int`, `key_fingerprint: HashHex`, `custody_hash: HashHex`. `len(leaves) == event_count` ; recalculer `merkle_root` depuis les feuilles. `object_sha256` est celui de l’archive canonique exacte. `manifest_sha256` est calculé sur les octets complets du manifeste et stocké hors manifeste dans `custody.storage` pour éviter une auto-référence.

N2/N3 portent chacun archive et manifeste ; proposition V2 : les placer aussi sur N1. Une indisponibilité de manifeste empêche de déclarer le nœud `ok`. Le manifeste ne contient ni PII en clair ni événement brut. Les feuilles restent disponibles après purge hot 24 h et effacement des clés.

## 5. AES-GCM et cycle de vie des clés

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE**

- Une clé sujet aléatoire de 32 octets par `subject_pseudo`, produite par un générateur cryptographique sûr. AES-256-GCM, nonce aléatoire 12 octets différent pour chaque chiffrement sous une même clé, tag 16 octets annexé au ciphertext par l’API AESGCM ; rejeter les formats et tags invalides. Le risque de collision de nonces aléatoires doit être évalué et testé aux volumes visés.
- Clé de wrapping : HKDF-SHA256, longueur 32, entrée `HK_MASTER_KEY` encodée UTF-8 exactement, salt UTF-8 `HK2026:subject-wrap:salt:v1`, info UTF-8 `HK2026:subject-wrap:kek:v1`. Entrée vide interdite ; l’entropie de la valeur injectée reste une exigence opérationnelle. Ne pas publier la clé. Ce choix précis n’est pas imposé par le sujet.
- `wrapped_key` BYTEA v1 : exactement `b'HKW1'` (4 octets) `|| nonce` (12 octets) `|| ciphertext_et_tag` (48 octets, chiffrement des 32 octets de clé), soit 64 octets au total. AAD wrapping = `canonical_json({"purpose":"hk2026-subject-key","subject_pseudo":subject_pseudo,"v":1})`. Version reconnue strictement ; comparer le contexte attendu ; ne pas exposer la clé à une route HTTP.
- `sensitive` : enveloppe JSON exactement `v: 1`, `nonce_b64: str`, `ciphertext_and_tag_b64: str` ; AAD non stocké séparément, reconstruit par `canonical_json({"batch_id":str(batch_id),"log_id":str(log_id),"purpose":"hk2026-event-sensitive","subject_pseudo":subject_pseudo,"v":1})`. Il faut donc disposer de ces valeurs inchangées au déchiffrement. Le plaintext est le JSON canonique des quatre champs définis §4.1.
- Effacement : dans une transaction, verrouiller la ligne sujet, mettre `wrapped_key=NULL`, `destroyed_at=UTC` et enregistrer l’audit dans la même transaction ; invalider tout cache clé et ne conserver aucune copie applicative. Une clé détruite ne doit jamais être recréée pour déchiffrer l’historique. La politique de réingestion et les implications WAL/snapshots/backups doivent être validées : mettre la colonne à NULL ne prouve pas à lui seul la disparition des copies physiques, notamment PostgreSQL/WAL et sauvegardes.

## 6. Interfaces proposées

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE** pour toutes les signatures et tous les types ci-dessous ; aucune fonction n’existe encore. Les chemins sont des propriétaires de conception proposés, non des fichiers présents. `bytes` ou les types déclarés indiquent le type exact des paramètres et retours. Chaque appelant vérifie les autorisations avant d’appeler les interfaces de données sensibles.

### 6.1 MinIO — propriétaire Dev A

Fichier proposé : `api/app/infra/minio_store.py`. `store: MinioStore` possède les clients/configuration et timeouts. `ObjectWriteResult` est un objet immuable `{version_id: str | None, sha256: HashHex, already_present: bool}` ; `StoredObject` est `{data: bytes, version_id: str | None}`.

```python
async def read_object(store: MinioStore, node: Node, key: str, *, version_id: str | None = None) -> StoredObject: ...
async def put_object_idempotent(store: MinioStore, node: Node, key: str, data: bytes, *, expected_sha256: HashHex) -> ObjectWriteResult: ...
async def verify_object(store: MinioStore, node: Node, key: str, *, expected_sha256: HashHex, version_id: str | None = None) -> bool: ...
async def restore_n1_from_n2(store: MinioStore, key: str, *, expected_sha256: HashHex) -> ObjectWriteResult: ...
```

| Fonction | Comportement / exceptions | Exemple d’appel |
|---|---|---|
| `read_object` | Lit les octets exacts et version demandée. `StorageUnavailable`, `NotFound`, `InvalidFormat`. | `obj = await read_object(store, "n2", key)` |
| `put_object_idempotent` | Refuse si hash local différent ; relit après écriture. Sur N2/N3 existant identique = succès ; différent = `ObjectConflict`, jamais d’écrasement volontaire. `StorageUnavailable`, `IntegrityMismatch`, `ObjectConflict`. | `r = await put_object_idempotent(store, "n2", key, data, expected_sha256=digest)` |
| `verify_object` | Relit et compare SHA-256 ; retourne `False` pour mismatch, erreurs `NotFound`, `StorageUnavailable` si impossible de conclure. | `ok = await verify_object(store, "n1", key, expected_sha256=digest)` |
| `restore_n1_from_n2` | Relit N2, compare hash de confiance DB, écrit nouvelle version N1 puis relit ; retourne la version vérifiée. `NotFound`, `StorageUnavailable`, `IntegrityMismatch`. | `r = await restore_n1_from_n2(store, key, expected_sha256=digest)` |

**Concurrence WORM :** un contrôle « existe puis écrire » n’est pas atomique ; plusieurs workers peuvent créer des versions. Proposition : verrou advisory par `(node,batch_id)` ou claim DB transactionnel avec bail, respecté par tous les écrivains, puis contrôle avant/après PUT. Un verrou local seul ne suffit pas en multi-process ; même avec ce protocole, WORM interdit la suppression mais peut autoriser une nouvelle version selon MinIO : à tester et ne pas affirmer une propriété non vérifiée. Timeout réseau borné et pas d’attente MinIO dans une transaction longue.

### 6.2 Custody et états — propriétaire Dev A

Fichier proposé : `api/app/infra/repositories/custody_repo.py`. `CustodyRecord` expose les colonnes SQL et `storage` validé §3. `NodeStorageState` correspond exactement à l’objet d’un nœud §3. `PendingReplica` contient `batch_id: UUID`, `node: Node`, les deux clés et les deux hashes de confiance.

```python
async def get_custody(conn: AsyncConnection, batch_id: UUID) -> CustodyRecord | None: ...
async def update_node_storage(conn: AsyncConnection, batch_id: UUID, node: Node, state: NodeStorageState) -> None: ...
async def list_pending_replicas(conn: AsyncConnection, *, node: Node, limit: int) -> list[PendingReplica]: ...
```

| Fonction | Comportement / exceptions | Exemple d’appel |
|---|---|---|
| `get_custody` | Retourne la ligne ou `None` ; `DatabaseUnavailable`, `InvalidFormat`. | `row = await get_custody(conn, batch_id)` |
| `update_node_storage` | Met à jour uniquement le nœud, dans la transaction appelante ; `NotFound`, `ConcurrentUpdate`, `InvalidFormat`, `DatabaseUnavailable`. | `await update_node_storage(conn, batch_id, "n2", node_state)` |
| `list_pending_replicas` | Retourne au plus `limit` éléments `pending/failed`, ordre stable par `seq`, sans préjuger d’un claim ; `InvalidFormat`, `DatabaseUnavailable`. | `items = await list_pending_replicas(conn, node="n2", limit=100)` |

### 6.3 Crypto — propriétaire Dev A

Fichier proposé : `api/app/domain/privacy_crypto.py`. `SensitiveFields` est un dictionnaire contenant exactement les quatre chaînes `src_ip`, `dst_ip`, `subject_id`, `actor`. `EncryptedFields` correspond à l’enveloppe `sensitive` §4.1. `master_key` est la chaîne d’environnement brute ; `subject_key` est exactement 32 octets.

```python
def wrap_subject_key(subject_key: bytes, *, master_key: str, subject_pseudo: str) -> bytes: ...
def unwrap_subject_key(wrapped_key: bytes, *, master_key: str, subject_pseudo: str) -> bytes: ...
def encrypt_sensitive_fields(fields: SensitiveFields, *, subject_key: bytes, batch_id: UUID, log_id: UUID, subject_pseudo: str) -> EncryptedFields: ...
def decrypt_sensitive_fields(envelope: EncryptedFields, *, subject_key: bytes, batch_id: UUID, log_id: UUID, subject_pseudo: str) -> SensitiveFields: ...
```

| Fonction | Comportement / exceptions | Exemple d’appel |
|---|---|---|
| `wrap_subject_key` | Retourne 64 octets format §5 avec nonce neuf ; `InvalidFormat`. | `wrapped = wrap_subject_key(key, master_key=master, subject_pseudo=pseudo)` |
| `unwrap_subject_key` | Retourne 32 octets ; `InvalidFormat`, `AuthenticationFailed` si AAD/tag invalide. | `key = unwrap_subject_key(wrapped, master_key=master, subject_pseudo=pseudo)` |
| `encrypt_sensitive_fields` | Retourne enveloppe §5, nonce neuf ; `InvalidFormat`. | `sealed = encrypt_sensitive_fields(fields, subject_key=key, batch_id=batch_id, log_id=log_id, subject_pseudo=pseudo)` |
| `decrypt_sensitive_fields` | Retourne les quatre champs seulement après vérification GCM ; `InvalidFormat`, `AuthenticationFailed`. Ne réalise pas l’autorisation. | `fields = decrypt_sensitive_fields(sealed, subject_key=key, batch_id=batch_id, log_id=log_id, subject_pseudo=pseudo)` |

La récupération d’une clé effacée échoue **avant** `unwrap_subject_key` avec `KeyUnavailable` : le repository doit vérifier `destroyed_at` et `wrapped_key IS NOT NULL`. Les opérations forensiques nécessitent les deux approbations avant toute récupération ; la synchronisation effacement/déchiffrement et l’absence de clé en cache sont à tester.

### 6.4 Recherche et lecture forensiques — propriétaire repository Dev A, service/auth Dev B

Fichier proposé : `api/app/infra/repositories/events_repo.py`. `SearchKind = Literal["log_id", "batch_id", "src_ip_pseudo", "hash"]`. `EventRef` contient `batch_id: UUID`, `log_id: UUID`, `leaf_index: int`, `leaf_hash: HashHex`, `content_masked: str`. `SearchPage` contient `items: list[EventRef]`, `next_offset: int | None`. `ArchivedEvent` est le format §4.1.

```python
async def search_events(conn: AsyncConnection, *, kind: SearchKind, value: str, limit: int, offset: int) -> SearchPage: ...
async def read_archived_event(store: MinioStore, *, node: Node, key: str, expected_sha256: HashHex, leaf_index: int) -> ArchivedEvent: ...
async def read_manifest(store: MinioStore, *, node: Node, key: str, expected_sha256: HashHex) -> dict: ...
```

| Fonction | Comportement / exceptions | Exemple d’appel |
|---|---|---|
| `search_events` | Recherche hot explicitement typée, maximum 100 résultats/page ; `InvalidFormat`, `DatabaseUnavailable`. Répond uniquement pour les données encore dans `events`. | `page = await search_events(conn, kind="batch_id", value=str(batch_id), limit=50, offset=0)` |
| `read_archived_event` | Vérifie le hash sur les octets avant parsing, puis retourne l’événement à l’index ; `StorageUnavailable`, `NotFound`, `IntegrityMismatch`, `InvalidFormat`. | `event = await read_archived_event(store, node="n2", key=key, expected_sha256=digest, leaf_index=0)` |
| `read_manifest` | Vérifie son hash DB avant parsing, valide les champs §4.2 et la racine ; `StorageUnavailable`, `NotFound`, `IntegrityMismatch`, `InvalidFormat`. | `manifest = await read_manifest(store, node="n2", key=manifest_key, expected_sha256=manifest_digest)` |

**Limite ouverte :** les index `events` expirent après 24 h et le schéma ne prévoit pas d’index d’archives par `log_id`/IP/hash. `batch_id` peut retrouver une custody, mais ne résout pas les autres recherches anciennes. Faut-il une migration/index durable, une recherche par balayage, ou une limite documentée ? Cela affecte la latence <2 s et doit être tranché avant implémentation. La preuve d’appartenance est reconstruite à partir des feuilles reçues, sans prétendre que l’événement nettoyé recalcule la feuille originale.

### 6.5 Audit et resynchronisation — propriétaire Dev B

`api/app/domain/audit_chain.py` : `AuditRecord` contient `seq: int`, `previous_hash: HashHex`, `current_hash: HashHex`, `at: datetime`.

```python
async def append_audit_event(conn: AsyncConnection, *, action: str, result: str, role: str | None, case_id: str | None, reason: str | None, details: dict) -> AuditRecord: ...
```

Sérialise avec verrou transactionnel d’audit, insère sans commit autonome, retourne la ligne ; erreurs `DatabaseUnavailable`, `InvalidFormat`. Exemple : `entry = await append_audit_event(conn, action="restore", result="success", role=None, case_id=None, reason=None, details={"batch_id": str(batch_id)})`. Le payload canonique et la représentation de `at` doivent être gelés selon V2 §12.2 ; filtrer les données sensibles fournies par le client.

`api/app/workers.py` : `ReplicationReport` contient `examined: int`, `succeeded: int`, `failed: int`.

```python
async def run_replication_once(ctx: AppContext, *, node: Node, limit: int) -> ReplicationReport: ...
```

Lit les pending, prend le claim prévu, recopie archive **et** manifeste à partir d’une source vérifiée, relit, met à jour l’état et les métriques. Échecs par objet consignés sans données sensibles ; erreurs de configuration/base non récupérables : `InvalidFormat`, `DatabaseUnavailable`. Exemple : `report = await run_replication_once(ctx, node="n2", limit=100)`.

## 7. États, panne N2 et crash recovery

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE**

### 7.1 États et panne

- Pour chaque nœud, `pending` = aucune preuve complète de copie ; `failed` = dernier essai échoué, retentable ; `ok` = les deux objets sont relus et vérifiés. Transitions `pending → ok`, `pending → failed`, `failed → pending → ok` ; un mismatch sur objet WORM existant entraîne un incident, pas une réécriture silencieuse. Rendre les transitions et le claim atomiques et mesurables.
- N2 indisponible : ne pas faire échouer en 5xx un lot valide à cause de N2, marquer N2 pending durablement ; N1 et DB durables requis avant réponse selon décision V2, N3 tenté. À retour N2, worker lit archive et manifeste depuis une source saine et vérifiée, recopie, relit, passe à `ok`, expose pending/lag/writes ; objectif <2 min à mesurer. Même mécanique proposée pour N3, sans réduire l’exigence officielle N2.

### 7.2 Proposition de staging durable sans migration 002

La V2 combine commit DB avant MinIO, reprise après crash, et aucune migration 002 par défaut. `events` est minimisé et ne garantit pas de reconstruire les octets chiffrés exacts. Proposition **à valider**, non une exigence officielle : conserver temporairement les octets archivés déjà nettoyés/chiffrés et le manifeste dans `custody.storage.staging`, sous la même transaction que custody/events, en Base64, avec les deux hashes du §3. Extension proposée de §3 pendant `pending` : `"staging": {"archive_b64": "<base64>", "manifest_b64": "<base64>"}` ; ce champ optionnel n’existe pas après purge. Le staging ne contient jamais de PII ou secret en clair.

1. Les sept validations réussissent ; aucun stockage MinIO n’a eu lieu. Générer feuilles, clés sujet, archive nettoyée/chiffrée, hash, custody et manifeste. Sous advisory lock, revérifier le rejeu puis transactionnellement insérer events/custody/clefs sujet et staging exact ; en cas de rejet ou rollback, rien de cela ne persiste.
2. Après commit, copier les octets du staging vers N1, N3, N2, relire et marquer chaque nœud indépendamment. Ne répondre `202` que lorsque DB + N1 sont vérifiés ; si N2 est indisponible, le statut durable reste pending sans 5xx causé par N2.
3. Si crash avant commit : rollback ; aucun objet MinIO. Après commit mais avant N1 : le worker retrouve le staging, vérifie les deux hashes DB et écrit les octets exacts. Après PUT mais avant mise à jour DB : vérifier l’objet existant avant retry. Après écriture partielle ou panne N2 : reprendre chaque objet et manifeste séparément sans régénérer les nonces. Ne retirer le staging qu’après confirmation durable des trois copies `ok`, sous verrou évitant une suppression concurrente prématurée.
4. Si N1 ne peut pas être écrit après commit, le batch existe déjà en custody : il ne peut pas être traité comme rejet de validation. Réponse transitoire, statut consultable et comportement du retry HTTP/rejeu doivent être décidés. La V2 mentionne 503 mais son flux peut aussi présenter l’acceptation dès le commit : contradiction ouverte, pas de solution présentée comme validée.

**Coûts/risques :** Base64 gonfle les données, JSONB/WAL et réplication DB peuvent compromettre le budget et p99 ; rétention pendant panne N2 prolongée, quotas, capacité disque et nettoyage doivent être mesurés. La suppression logique d’un staging chiffré ne purge pas nécessairement les anciennes versions physiques DB/WAL, surtout pour le crypto-effacement. Une migration additive avec outbox BYTEA, ou un autre protocole, peut être préférable mais contredit la préférence V2 « pas de migration 002 par défaut » ; décision explicite et tests requis. Si aucune option ne satisfait simultanément les invariants, escalader aux organisateurs au lieu d’affirmer une garantie.

## 8. Responsabilités proposées

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE**

| Sujet | Propriétaire | Collaboration |
|---|---|---|
| Validation ingestion, PoW, custody, transactions et `events` | Dev A | Dev B consomme les enregistrements et teste les chaînes |
| Privacy à l’ingestion, chiffrement et wrapping | Dev A | Dev B utilise l’interface après autorisation et gère l’effacement |
| Formats archive/manifeste, stockage, adaptateur MinIO | Dev A | Dev B valide les besoins d’intégrité et de forensics |
| Audit, accès forensique, effacement, incidents, intégrité | Dev B | Dev A fournit interfaces et données nécessaires |
| Worker intégrité et worker resync | Dev B | Dev A fournit primitives idempotentes et état durable |
| `main.py`, configuration, modèles/erreurs communs, métriques | Coordination A+B | Un seul éditeur à la fois, interfaces revues ensemble |
| Tests E2E, performance, offline, sécurité et remise | A+B | Mesures réelles, pas de conformité présumée |

## 9. Contradictions et questions ouvertes

**PROPOSITION TECHNIQUE — VALIDATION DEV A + DEV B REQUISE**

1. **Crash / 202 / N1 :** V2 §10.2 et §10.3 committent avant MinIO et semblent considérer accepté même après échec MinIO, alors que §11.4 exige DB + N1 avant `202` et suggère 503 si N1 est indisponible. La politique de retry après commit et de 409 rejeu est à fixer.
2. **Staging et migration :** le format §7.2 est une proposition utilisant JSONB existant mais change le contenu V2 `custody.storage` et peut être trop coûteux. L’outbox serait plus explicite mais nécessite une migration, contraire à la préférence V2. Mesurer avant choix ; ne pas prétendre que la seule DB reconstruira les octets.
3. **Manifeste :** V2 §11.1 ne liste pas explicitement les feuilles, alors que `SUJET.md:240` les demande. Le format proposé les inclut ; faire valider.
4. **N2 down / 5 s :** les écritures sur les trois nœuds en <5 s ne peuvent pas physiquement se terminer sur N2 arrêté, alors que l’ingestion doit continuer sans 5xx. V2 propose pending et rattrapage ; confirmer l’interprétation si nécessaire auprès des organisateurs.
5. **Forensics racine JSON :** `forensic-proof.schema.json` décrit une preuve unique, alors que la recherche peut être paginée. Décider la forme de réponse, sans modifier le contrat officiel ; valider avec le jury si nécessaire.
6. **Preuve cryptographique et privacy :** signature et feuilles portent sur les événements originaux, tandis que les secrets doivent disparaître définitivement. Les seules feuilles prouvent une appartenance de hash, pas que le contenu nettoyé est l’événement signé ; après destruction des secrets, une revérification complète de la signature ECDSA sur les `logs` originaux peut être impossible. Ne pas présenter `signature_valid` conservé à l’ingestion comme une revérification indépendante ultérieure. Définir les garanties de preuve et les signaler honnêtement.
7. **Crypto-effacement physique :** NULL en SQL et suppression de cache ne garantissent pas l’effacement de copies dans WAL, snapshots et sauvegardes. Définir stratégie et limites pour ne pas promettre une impossibilité de déchiffrement non démontrée.
8. **Recherche historique :** comment rechercher par `log_id`, IP pseudonymisée et hash après expiration `events` tout en tenant <2 s ? Une migration/index supplémentaire ou une autre stratégie pourrait être nécessaire.
9. **Sujet déjà effacé :** faut-il refuser le stockage des nouvelles PII ou les minimiser irréversiblement ? Le schéma sans version ne doit jamais réactiver la clé historique. Décision et codes à examiner sans changer unilatéralement les contrôles officiels.
10. **Difficulté custody :** V2 distingue difficulté serveur et champ client mais ne tranche pas clairement quelle valeur enregistrer dans `custody.pow_difficulty` si les deux diffèrent ; préserver la formule officielle, demander confirmation et tester les vecteurs.
11. **WORM :** tester réellement les comportements d’écrasement et de création de nouvelle version du MinIO fourni ; une application ne doit pas supposer que le contrôle d’existence est atomique.

## 10. Questions explicites à Dev B

1. Acceptes-tu les formats §3–5, y compris `nodes` imbriqué et le hash du manifeste en DB, ou proposes-tu des modifications ?
2. Acceptes-tu le staging JSONB temporaire §7.2 malgré ses coûts, ou préfères-tu une outbox via migration additive et une mise à jour explicite de l’architecture ?
3. Quelle sémantique proposons-nous après commit DB mais échec N1, notamment pour un client qui retente le même `batch_id` ?
4. Confirmes-tu la propriété Dev B du worker de resync et l’utilisation des primitives Dev A ? Quelle politique de claim/timeout proposes-tu ?
5. Quel format exact d’audit et quel ordre de verrous retiens-tu pour éviter les interblocages avec effacement et incidents ?
6. Comment indexes-tu les recherches forensiques après 24 h et quelle forme de réponse compatible avec le schéma officiel recommandes-tu ?
7. Acceptes-tu les limites explicites sur preuve de signature après nettoyage et sur WAL/sauvegardes après crypto-effacement ? Quelles mesures supplémentaires préconises-tu ?
8. Quelle politique de réingestion d’un sujet effacé et quelle valeur de difficulté custody souhaites-tu soumettre aux organisateurs ?

**Statut final : en attente de validation Dev A + Dev B. Aucun développement métier n’a été réalisé dans le cadre de ce contrat.**
