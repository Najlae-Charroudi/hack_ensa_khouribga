# Preuves — équipe ensa-khouribga

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Observations provisoires — environnement de développement

Ces observations ne remplacent pas les épreuves du jury : l'image MinIO officielle était indisponible et a été remplacée uniquement pour ces tests par une image MinIO locale. Les cases ci-dessous restent non cochées tant que leurs conditions complètes n'ont pas été démontrées.

- Build de l'API avec `docker compose build --pull=false` : réussi avec l'image Python officielle et les roues locales. La connexion réseau de la machine n'a pas été coupée ; ce n'est donc pas encore le test offline décisif.
- Plateforme de développement isolée : `/health` a répondu `healthy` avec `hot`, `n1`, `n2` et `n3` ; le validateur public de structure et d'API en fonctionnement a donné `PASS`. Grafana a répondu `database: ok`.
- Tests d'intégration : sur l'image TimescaleDB officielle et trois MinIO locaux temporaires, ingestion, staging, réplication, corruption d'archive et de manifeste N1 puis restauration depuis N2, recherche après suppression hot, effacement et course entre ingestion/effacement ont été exercés. Ils ne prouvent pas les délais du jury.
- Premier essai de charge à 500 événements/s visés, lots de 100 : 25 réponses `202`, environ 143 événements/s obtenus et p99 client de 2,2 s. Après une première optimisation des accès aux clés, un autre essai a obtenu environ 475 événements/s, sans timeout, avec p99 client de 903 ms. Ces essais distincts restent loin du seuil jury de 15 000 événements/s et 50 ms ; de nouvelles optimisations et mesures sont nécessaires.
- Essai suivant à 1 500 événements/s visés pendant 10 s, lots de 500, quatre clients : avant regroupement des écritures, 22 réponses `202` et huit expirations client ; les 30 lots ont été constatés ensuite dans PostgreSQL. Après regroupement des écritures, un nouvel essai distinct a produit 30 réponses `202`, environ 812 événements/s et p99 client de 3,61 s. Mesures locales avec MinIO de substitution, pas une preuve jury.
- Préflight final actuel : `FAIL` ; notamment preuves non cochées, marqueurs dans des documents existants et liens de l'environnement virtuel local. Le test final devra être réalisé sur une copie propre destinée à la remise, sans `.venv`, et aucune preuve ne doit être cochée sans résultat.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [ ] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
- [ ] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
- [ ] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [ ] les tests de `api/tests` passent
- [ ] un lot du générateur arrive sur `/ingest/batch`
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [ ] un lot valide du générateur est accepté (`202`)
- [ ] chaque lot fautif de `sample-corpus` reçoit le code attendu
- [ ] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
- [ ] un lot signé correctement mais avec une autre clé est refusé en `403`
- [ ] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
- [ ] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
- [ ] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
- [ ] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

## Partie 3 — Nettoyer, ranger, prouver

- [ ] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
- [ ] aucun secret des lots de test ne se retrouve en clair, nulle part
- [ ] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
- [ ] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
- [ ] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
- [ ] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [ ] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [ ] un octet modifié dans un objet N1 : incident en moins de 15 s
- [ ] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
- [ ] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
- [ ] N2 relancé : objets manquants rattrapés en moins de 2 min
- [ ] âge de la dernière vérification sous 15 s
- [ ] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

## Partie 5 — Enquêter sans surveiller

- [ ] sans rôle, dossier ou justification : `403` et une ligne d'audit
- [ ] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
- [ ] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
- [ ] export massif refusé
- [ ] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
- [ ] l'effacement exige les deux approbations et laisse une preuve consultable
- [ ] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
- [ ] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [ ] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
- [ ] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [ ] `README.md` complet, aucun `.env` ni clé privée dans l'archive
