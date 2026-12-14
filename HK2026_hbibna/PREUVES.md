# Preuves — équipe hbibna

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [x] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [x] les tests de `api/tests` passent
- [x] un lot du générateur arrive sur `/ingest/batch`
- [x] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
- [x] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
- [x] âge de la dernière vérification sous 15 s
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
- [x] export massif refusé
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

## Partie 6 — Tenir la charge et remettre

- [x] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
- [x] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [x] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [x] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
