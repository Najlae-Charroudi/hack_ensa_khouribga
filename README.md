# Chronique de confiance — équipe ensa-khouribga

> **Travail en cours.** La conformité complète et les performances du jury ne sont pas encore démontrées. Les preuves à obtenir sont suivies dans `PREUVES.md` ; ne pas cocher un test non réalisé.

## Démarrage local

Prérequis : Docker et Compose, ainsi que les images officielles du kit déjà chargées localement. Fournir un fichier `.env` local à partir de `.env.example` avec des secrets propres à l'environnement et l'empreinte de la clé de générateur de test. Ne jamais partager ou committer `.env`, ni utiliser les valeurs de démonstration pour un environnement réel.

```bash
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps
docker compose logs --tail=100 api
```

API : `http://localhost:19443/health` ; métriques : `/metrics` ; Grafana : `http://localhost:19300`. Les ports peuvent être modifiés dans `.env`. Pour arrêter les services sans supprimer leurs données :

```bash
docker compose down
```

Les migrations `db/migrations/001_socle.sql`, `002_archive_staging.sql` et `003_archive_event_index.sql` s'appliquent automatiquement à l'initialisation d'une base neuve. Elles ne s'appliquent pas automatiquement à un volume PostgreSQL déjà initialisé : sauvegarder et planifier leur application avant toute opération sur des données existantes. Ne pas supprimer les volumes sans accord explicite.

## Architecture et reprise

Un lot passe les contrôles de structure, preuve de travail, hash, empreinte de clé, signature et fraîcheur. La vérification du rejeu et l'ajout de la chaîne custody sont sérialisés par un verrou transactionnel PostgreSQL. Événements minimisés, index d'archives, custody, clés sujet enveloppées et octets archivés dans le staging sont écrits dans une même transaction.

La réponse `202 pending` indique une acceptation durable dans la base et le staging, **pas** la présence immédiate des archives sur les trois nœuds. Le worker réplique archive et manifeste, vérifie leurs octets et ne supprime le staging qu'après confirmation sur N1, N2 et N3. N1 est versionné ; N2/N3 sont configurés WORM COMPLIANCE. Un autre worker relit les objets N1 et utilise N2 pour restaurer une copie corrompue.

## Vie privée et preuves

Les index utilisent HMAC-SHA256 pour les IP, identifiants et acteurs. Les textes libres des événements sont remplacés par `[REDACTED]` ; les fonctions de détection comptent des formes courantes de mots de passe, jetons, cookies et clés, sans prétendre détecter tous les secrets possibles. L'archive chiffre les quatre champs personnels retenus avec AES-GCM par sujet ; la clé sujet est protégée par une clé dérivée de `HK_MASTER_KEY`.

L'effacement détruit la clé enveloppée en base sans réécrire les objets WORM ni les hashes. Les anciennes copies de clés éventuellement présentes dans les WAL, sauvegardes ou snapshots nécessitent une gestion séparée : l'effacement physique de ces supports n'est pas démontré. L'index durable de la migration 003 reste pseudonymisé pour retrouver les preuves après la rétention hot de 24 h. L'export forensique est borné à 1 000 résultats accessibles par pagination ; la réponse HTTP renvoie une preuve unique conforme à la forme racine du contrat officiel.

Les feuilles Merkle et la signature concernent les événements reçus ; le hash de l'objet concerne les octets archivés. Une preuve de hash de l'événement original ne signifie pas que l'événement nettoyé permet de reconstruire les données sensibles supprimées.

## Tests et limites connues

Les tests Python nécessitent un environnement de test local avec `pytest` et les dépendances de l'API. Pour fournir les vecteurs officiels :

```bash
HK_KIT_VECTORS='../Phase 1 HK_2026/KIT/test-vectors' .venv/bin/python -m pytest api/tests -q
```

Les tests d'intégration PostgreSQL et MinIO sont optionnels et nécessitent des serveurs **jetables**, configurés par les variables `HK_TEST_DB_DSN`, `HK_TEST_MINIO_N1`, `HK_TEST_MINIO_N2`, `HK_TEST_MINIO_N3`, `HK_TEST_MINIO_USER` et `HK_TEST_MINIO_PASSWORD`. `HK_TEST_HTTP=1` active aussi le scénario HTTP réel. Ne jamais diriger ces tests vers une base ou des serveurs contenant des données à conserver.

Restent notamment à démontrer : démarrage avec les images officielles et réseau coupé, charge et latence du jury, temps de détection/restauration, rattrapage sous panne prolongée, absence de fuite dans tous les cas et comportement en cas de perte du verrou de réplication. Le champ `source_module` conserve la valeur de l'enveloppe pour le recalcul custody ; s'il contient lui-même un secret ou une donnée personnelle, il présente encore un risque non résolu. La politique forensique HTTP doit être confirmée avec les organisateurs si leur évaluation attend une autre forme de pagination.

## Outils et licences

L'équipe a utilisé OpenCode et un assistant de programmation IA pour l'analyse et l'implémentation ; l'équipe reste responsable du code. Le socle, `hklib.py`, les tests et l'infrastructure proviennent du kit HK 2026. Les licences des images figurent dans `KIT/offline-images/IMAGE_LICENSES.txt` du kit officiel ; les dépendances applicatives sont listées dans `api/requirements.txt` et les roues nécessaires au build hors ligne dans `vendor/wheels/`.
