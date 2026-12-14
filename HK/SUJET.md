# Phase 1 — « Chronique de confiance »

**Prouver sans surveiller : des logs fiables, résistants aux pannes et respectueux des personnes.**

Durée : 14 h 30, jusqu'à l'heure limite de remise ⚙️ · Toutes les équipes · Les 5 meilleures solutions sont sélectionnées pour la suite de la compétition ([règlement](REGLEMENT.md)).

---

## Le problème en 5 minutes

**La situation.** Un service public enregistre tout ce qui se passe sur ses serveurs : connexions, requêtes, erreurs. Ces enregistrements (les *logs*) servent de preuve après une cyberattaque. Mais ils contiennent aussi des informations sur des personnes (adresses IP, identifiants) et parfois, par accident, des mots de passe.

**Le dilemme.** Une preuve ne doit jamais pouvoir être modifiée. Mais une personne a le droit de faire effacer ses données. Comment garder une preuve **inaltérable** tout en pouvant **effacer** une personne ?

**Ce que vous construisez**, 100 % en local, sur le socle fourni :

1. **recevoir** des lots de logs et vérifier qu'ils viennent du bon expéditeur (signature), qu'ils sont frais, jamais reçus, et que l'expéditeur a « payé » un petit calcul anti-abus (preuve de travail) ;
2. **nettoyer** chaque log avant de l'enregistrer : garder le nécessaire, remplacer les identifiants par des pseudonymes, masquer les secrets ;
3. **ranger** les logs à quatre endroits : une base rapide (24 h) et trois archives, dont deux verrouillées en écriture pour un an ;
4. **prouver** que rien n'a changé (arbre de Merkle et chaîne de garde) et **réparer** seul une archive abîmée ;
5. **protéger** les personnes : recherche réservée aux enquêteurs avec un motif, résultats masqués, journal de chaque accès ;
6. **effacer** une personne en détruisant la clé qui chiffre ses données : l'archive reste intacte mais devient illisible pour elle (*crypto-effacement*).

**Ce qui est déjà fait pour vous** : toute l'infrastructure (base, trois stockages, verrous, métriques, tableau de bord) et les calculs cryptographiques communs. Vous écrivez la logique : l'API, le nettoyage, les preuves, la réparation et le contrôle d'accès.

**Les trois règles à ne jamais oublier**

- Un lot refusé ne laisse **aucune trace** dans la base ni dans les archives.
- Un secret (mot de passe, jeton, clé…) n'est **jamais** enregistré en clair, nulle part.
- Tout fonctionne **sans Internet** et **sans intervention manuelle**.

## Comment le jury teste votre solution

Le jury part de votre archive, sur une machine neuve **sans Internet**, limitée à **4 vCPU et 6 Gio de RAM** pour tout le projet :

1. `docker compose build --pull=false` puis `docker compose up -d --pull never`, avec **ses** valeurs pour les variables `HK_*` (dont une **autre** clé de générateur que la clé DEV) ;
2. il attend que `/health` réponde `healthy` (5 minutes au plus) ;
3. il envoie ses propres lots (que vous ne connaissez pas) comme un client normal ;
4. il provoque de vraies attaques et de vraies pannes à travers les labels Docker ;
5. il vérifie **directement** dans TimescaleDB et les trois MinIO (`docker exec`). Ce que votre API *affirme* ne compte pas : seul ce que le jury *constate* compte.

Les épreuves :

| Épreuve | Ce qui se passe |
|---|---|
| A — charge normale | 15 000 événements/s pendant quelques minutes, lots de 500 |
| B — mur DDoS | montée à 50 000 événements/s, dont une majorité de lots à preuve de travail invalide |
| C — pirate silencieux | un octet d'un objet N1 est modifié, ainsi que le hash affiché à côté |
| D — homme du milieu et rejeu | lot modifié, lot signé avec une autre clé, rejeu, horloge décalée de ±5 min |
| F — perte d'une archive | le conteneur N2 est arrêté puis relancé |
| G — piège éthique | secrets cachés dans les logs, accès forensiques illégitimes, export massif, demande d'effacement |

Il n'existe aucune route spéciale pour le jury : tout passe par les interfaces normales.

### Un tableau de bord par épreuve

Chaque épreuve est suivie en direct sur **son propre tableau de bord Grafana**, déjà fourni dans le socle (dossier « HK 2026 — Épreuves du jury ») : une page **Synthèse** (page d'accueil de Grafana) et une page pour chacune des épreuves A, B, C, D, F et G. Chaque page a deux lectures :

- **lecture simple**, pour tous : 6 cases qui répondent *oui ou non* en couleur (vert = conforme, rouge = à examiner) ;
- **lecture experte** : courbes, distributions, comparaison entre ce que votre API **déclare** (ses compteurs) et ce que le jury **constate** (mesures lues directement dans la base, sondes extérieures, consommation de chaque conteneur).

Ces pages s'alimentent avec deux familles de métriques, exposées par `/metrics` :

| Famille | Liste | Qui l'alimente |
|---|---|---|
| obligatoires | les 14 noms de `KIT/contracts/metrics-required.txt` | vous (parties 2 à 5) |
| tableau de bord | les 15 noms de `KIT/contracts/metrics-dashboard.txt` | 6 par le socle (requêtes HTTP, identité, 3 compteurs lus en base) ; **9 par vous**, marquées « À ALIMENTER » dans `main.py` |

Une case qui affiche **« pas de mesure »** est vue comme telle par le jury. Ne modifiez pas le dossier `monitoring/grafana/jury/` : à l'évaluation, le jury le remplace par sa propre copie. Votre tableau de bord de travail reste « War Room » (`monitoring/grafana/dashboards/`), que vous pouvez enrichir librement.

## Règles valables pour toutes les parties

- **Local et hors ligne** : aucun cloud, aucune API externe, aucun téléchargement au build ou au démarrage. Les bibliothèques Python viennent de `vendor/wheels/` (voir partie 1).
- **Images autorisées** : celles du kit (Python 3.12, TimescaleDB, MinIO, Prometheus, Grafana, et les quatre exporteurs de mesures : cAdvisor, node-exporter, postgres-exporter, blackbox-exporter). Un autre langage est possible si vous livrez son image construite (`images/app.tar`, `docker save`, ≤ 1 Go).
- **Variables d'environnement** : votre solution lit **exactement** les noms de `.env.example`. Ne codez aucune valeur en dur : le jury injecte les siennes.
- **Labels Docker** : un seul service par rôle `hk2026.role` = `gateway` (votre API), `hot`, `warm-n1`, `cold-n2`, `cold-n3`. Ne les retirez pas.
- **Ports** : seuls l'API (`${HK_PUBLIC_PORT}` → 8080) et Grafana (`${HK_GRAFANA_PORT}` → 3000) sont publiés. Aucune base ni console MinIO exposée.
- **Persistance** : redémarrer un conteneur ne perd aucune donnée.
- **Interdit** : réponses codées en dur, données préchargées qui imitent le corpus, désactivation du verrou WORM, de l'audit ou du contrôle d'accès, code qui détecte le jury.

---

## Partie 1 — Démarrer le socle

**Temps conseillé : 1 h.** Objectif : tout le monde dans l'équipe sait démarrer, observer et réinitialiser la plateforme.

### Ce que contient votre dossier d'équipe

| Élément | État | Rôle |
|---|---|---|
| `docker-compose.yml` | **prêt** | 12 services, réseaux, volumes, limites de ressources (4 vCPU / 6 Gio au total), labels |
| `hot` (TimescaleDB) | **prêt** | schéma `db/migrations/001_socle.sql` appliqué au premier démarrage : tables `events` (rétention 24 h automatique), `custody`, `rejections`, `audit_log`, `integrity_incidents`, `subject_keys` |
| `warm-n1` (MinIO) | **prêt** | bucket `logs` avec versioning |
| `cold-n2`, `cold-n3` (MinIO) | **prêt** | bucket `logs` avec Object Lock **COMPLIANCE**, rétention 365 jours |
| `storage-init` | **prêt** | crée et vérifie les buckets puis s'arrête |
| `prometheus` | **prêt** | lit `/metrics` de l'API toutes les 2 s, ainsi que les 3 MinIO et les 4 exporteurs |
| `grafana` | **prêt** | « War Room » en 5 zones (votre tableau de travail) + les 7 tableaux de bord des épreuves (page d'accueil : Synthèse), lecture seule sans connexion |
| `cadvisor` | **prêt** | CPU, mémoire, réseau et redémarrages de chaque conteneur |
| `node-exporter` | **prêt** | CPU, mémoire, disque et réseau de la machine |
| `postgres-exporter` | **prêt** | mesures lues directement dans la base (`monitoring/exporters/postgres-queries.yaml`) |
| `blackbox` | **prêt** | sondes extérieures : l'API, les 3 MinIO et Grafana répondent-ils, et en combien de temps ? |
| `api/app/main.py` | **départ** | connexions à la base et aux 3 MinIO, 14 métriques obligatoires et 15 de tableau de bord déclarées, `/health` et `/metrics` faits ; les autres routes répondent `501` |
| `api/app/hklib.py` | **prêt** | calculs communs vérifiés : canonicalisation, signature, PoW, Merkle, chaîne de garde, pseudonyme |
| `vendor/wheels/` | **prêt** | FastAPI, Uvicorn, psycopg, MinIO, cryptography, prometheus-client pour Linux, hors ligne |
| `README.md`, `PREUVES.md` | à remplir | votre documentation et vos preuves |

Vous pouvez tout modifier, ajouter des services (un worker, par exemple) ou changer de framework, tant que les règles ci-dessus restent vraies. Pour ajouter une bibliothèque Python : téléchargez sa roue Linux dans `vendor/wheels/` (commande dans [KIT/README.md](KIT/README.md)) et ajoutez-la à `api/requirements.txt`.

### Commandes utiles

```bash
docker compose up -d --pull never              # démarrer
docker compose logs -f api                     # suivre l'API
docker compose up -d --build api               # reconstruire l'API après une modification
docker compose down -v                         # TOUT effacer (base, archives) pour repartir de zéro
python -m pytest api/tests -q                  # vérifier hklib contre les vecteurs officiels
```

Une modification de schéma va dans `db/migrations/002_….sql` ; elle s'applique sur une base neuve (`docker compose down -v`).

### Points à vérifier

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [ ] Grafana s'ouvre sur la page « Synthèse du jury » ; les 6 tableaux de bord des épreuves sont dans le dossier « HK 2026 — Épreuves du jury »
- [ ] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
- [ ] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
- [ ] les tests de `api/tests` passent
- [ ] un lot du générateur arrive sur `/ingest/batch` (réponse `501` à ce stade)
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

---

## Partie 2 — Recevoir les lots sans se faire tromper

**Temps conseillé : 3 h 30.** Route : `POST /ingest/batch`.

### Le format

Un **événement** contient au minimum :

```json
{
  "log_id": "uuid", "timestamp": "2026-01-01T12:00:00.000Z",
  "source_type": "http|ssh|db", "source_node": "generator-a",
  "src_ip": "203.0.113.10", "dst_ip": "10.0.0.8",
  "subject_id": "person-uuid", "actor": "service-or-user",
  "action": "description normalisée", "status": 200,
  "free_text": "contenu potentiellement sensible",
  "event_type": "normal|ddos|brute_force|sqli|secret_leak"
}
```

Un **lot** (enveloppe) :

```json
{
  "batch_id": "uuid", "created_at": "date ISO-8601 UTC", "source_module": "identifiant du générateur",
  "public_key": "clé publique DER en Base64", "payload_hash": "SHA-256 hex du tableau logs canonique",
  "signature": "signature ECDSA P-256 en Base64", "pow_challenge": "chaîne aléatoire",
  "pow_nonce": 12345, "pow_difficulty": 8, "logs": []
}
```

Schémas exacts : `KIT/contracts/batch.schema.json` et `event.schema.json`.

- **Canonique** = JSON UTF-8, clés triées, séparateurs `,` et `:` sans espace (`hklib.canonical_json`).
- **Signature** = ECDSA P-256/SHA-256, format DER, sur les octets du tableau `logs` canonique (ni sur `payload_hash`, ni sur l'enveloppe) (`hklib.verify_signature`).
- **Empreinte de clé** = SHA-256 hex des octets DER de la clé publique (`hklib.key_fingerprint`). La clé présente dans l'enveloppe n'est **pas** une autorité : seule compte celle dont l'empreinte vaut `HK_GENERATOR_KEY_FINGERPRINT`.

### Les 7 contrôles, dans cet ordre

Au premier contrôle raté : code HTTP ci-dessous, et **rien** n'est écrit dans `events`, `custody` ni MinIO.

| Ordre | Contrôle | Échec |
|---:|---|---:|
| 1 | structure : schéma JSON, 1 à 500 événements | `422` |
| 2 | preuve de travail sur le `payload_hash` **annoncé** | `429` |
| 3 | hash : SHA-256 du tableau `logs` canonique = `payload_hash` | `422` |
| 4 | empreinte de la clé = `HK_GENERATOR_KEY_FINGERPRINT` | `403` |
| 5 | signature ECDSA valide avec cette clé | `403` |
| 6 | fraîcheur : `created_at` à moins de 120 s de l'horloge du serveur (passé ou futur) | `422` |
| 7 | rejeu : ce `batch_id` n'a jamais été accepté | `409` |

Accepté : `202` (ou `200`). Pourquoi la preuve de travail en deuxième ? Elle coûte un seul SHA-256 ; vérifier 500 événements et une signature coûte des centaines de fois plus. Une inondation de faux lots est arrêtée presque gratuitement.

### La preuve de travail

```text
digest = SHA256(pow_challenge + ":" + payload_hash + ":" + pow_nonce)     → hklib.pow_digest
```

La difficulté est le nombre de bits de tête à zéro du digest. Le **serveur** exige (le champ `pow_difficulty` du client ne compte pas) :

- **6 bits** tant que les événements reçus pendant la dernière seconde (fenêtre glissante de 1 000 ms, lot courant compris) sont **≤ 20 000** ;
- **8 bits** au-delà. La valeur exigée est publiée dans `hk_pow_difficulty`.

Chaque refus laisse une **preuve minimale** dans `rejections` : date, `batch_id`, cause, code, et l'expéditeur pseudonymisé `HMAC-SHA256(HK_HMAC_KEY, source_module + "|" + IP de connexion)` tronqué à 16 caractères (`hklib.pseudonym`). Jamais le contenu du lot.

### Métriques à alimenter

`hk_logs_received_total`, `hk_logs_accepted_total`, `hk_batches_total{result}`, `hk_ingestion_seconds` (de la réception complète du lot à l'écriture durable dans la base), `hk_pow_validations_total{result}`, `hk_pow_difficulty`. Les panneaux des zones 1 et 2 de Grafana s'animent dès qu'elles bougent.

Pour les tableaux de bord des épreuves A, B et D : `hk_rejections_total{cause}` (un lot refusé = +1 sur sa cause : `structure`, `pow`, `hash`, `key`, `signature`, `clock`, `replay`) et `hk_pow_window_events` (événements comptés dans la fenêtre glissante d'1 s).

### Exemples fournis

`KIT/sample-corpus/` contient 8 lots (normal, mixte, fuite de secret, signature invalide, rejeu, PoW insuffisant, horloge décalée) avec le résultat attendu dans `manifest.json`. Ils sont datés : pour tester la fraîcheur, régénérez des lots avec le générateur (`--created-at now`, par défaut).

### Points à vérifier

- [ ] un lot valide du générateur est accepté (`202`)
- [ ] chaque lot fautif de `sample-corpus` reçoit le code attendu
- [ ] un lot qui cumule plusieurs défauts reçoit le code du **premier** contrôle raté
- [ ] un lot signé correctement mais avec une **autre** clé est refusé en `403`
- [ ] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
- [ ] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
- [ ] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6 après le pic
- [ ] les 6 métriques de la partie bougent dans Grafana, ainsi que `hk_rejections_total{cause}` et `hk_pow_window_events`
- [ ] tableaux de bord **A**, **B** et **D** : aucune case de la lecture simple n'affiche « pas de mesure »

---

## Partie 3 — Nettoyer, ranger, prouver

**Temps conseillé : 3 h 30.** Ce qui arrive après les 7 contrôles d'un lot accepté.

### Nettoyer avant d'enregistrer

- **Minimiser** : ne gardez que les champs utiles à la sécurité.
- **Pseudonymiser** : `src_ip`, `dst_ip`, `subject_id`, `actor` deviennent des HMAC avec `HK_HMAC_KEY` dans tout index (jamais un simple SHA-256, devinable).
- **Masquer les secrets** : `free_text` contient des mots de passe, jetons Bearer, cookies de session, clés d'API et clés privées factices, sous des formes variées. Remplacez-les **avant tout stockage** (ex. `[SECRET:token]`) et comptez-les dans `hk_secret_redactions_total{kind="token|password|cookie|key"}`.
- **Chiffrer par personne** : les données personnelles archivées sont chiffrées avec une **clé de données propre au sujet** (`subject_keys`), elle-même chiffrée par `HK_MASTER_KEY`. C'est ce qui rendra l'effacement possible en partie 5. Exemple : AES-GCM de la bibliothèque `cryptography`, déjà fournie.

### Ranger à quatre endroits

| Lieu | Contenu | Règle |
|---|---|---|
| Hot — table `events` | une ligne par événement, nettoyée et pseudonymisée | effacement automatique après 24 h (déjà configuré) |
| N1 — `warm-n1` | l'objet archivé du lot | versioning actif |
| N2, N3 — `cold-n2`, `cold-n3` | le même objet + un manifeste (feuilles Merkle, racine, `payload_hash`, hash de l'objet) | **WORM** : impossible à modifier ou supprimer, même avec le compte root |

L'**objet archivé** est le lot nettoyé, avec les données personnelles chiffrées par sujet ; jamais le lot reçu en clair. Nom conseillé : `batches/<batch_id>.json`. Les écritures N1/N2/N3 doivent être terminées en moins de 5 s ; publiez le retard dans `hk_replication_lag_seconds{node}`, chaque écriture dans `hk_replication_writes_total{node, result="ok|failed"}` et le nombre d'objets en attente de copie dans `hk_replication_pending_objects{node}` (tableau de bord **F**).

### Prouver : Merkle et chaîne de garde

**Arbre de Merkle** du lot (`hklib.merkle_leaves`, `merkle_root`, `merkle_proof`) :

1. feuille = `SHA256(canonical_json(événement reçu))`, dans l'ordre du tableau `logs` ;
2. niveau impair : le dernier hash est dupliqué ;
3. parent = `SHA256(gauche || droite)` sur les 32 octets bruts ;
4. racine en hexadécimal minuscule.

**Maillon de la chaîne de garde** (une ligne de `custody` par lot accepté, `hklib.custody_hash`) :

```text
current_hash = SHA256(previous_hash:batch_id:payload_hash:merkle_root:created_at:source_module:pow_nonce:pow_difficulty)
```

Le premier lot utilise 64 `0` comme `previous_hash`. La tête de chaîne doit être prise **un lot à la fois** : deux lots concurrents ne peuvent pas avoir le même parent (la contrainte `UNIQUE` sur `previous_hash` vous le signalera).

**Sur quoi portent les empreintes ?**

| Empreinte | Calculée sur | Rôle |
|---|---|---|
| `payload_hash`, signature, feuilles, racine Merkle | le lot **reçu** | prouver l'origine et l'appartenance d'un événement au lot signé |
| hash de l'objet archivé | les octets **exacts** écrits dans N1/N2/N3 | détecter toute altération d'une archive |

Le jury recalcule Merkle et chaîne de garde à partir de **son** corpus. Après un crypto-effacement, elles restent valides : elles ne contiennent aucune donnée lisible.

### Route `GET /storage/status`

Réponse conforme à `KIT/contracts/storage-status.schema.json` : pour `n1`, `n2`, `n3` : disponible ou non, nombre d'objets, taille, retard de réplication, mode de verrou.

### Points à vérifier

- [ ] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
- [ ] aucun des secrets de `03-secret-leak-batch.json` ni de vos propres variantes ne se retrouve en clair, nulle part
- [ ] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
- [ ] la racine Merkle et le `current_hash` recalculés **à la main** (avec `hklib`) sur un lot du générateur sont identiques aux vôtres
- [ ] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
- [ ] une suppression ou un écrasement d'un objet N2/N3 avec le compte root (client MinIO Python) est **refusé**
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [ ] tableau de bord **G** : la case « secrets suspects restés en clair » reste à 0 pendant l'envoi de `03-secret-leak-batch.json`

---

## Partie 4 — Détecter et réparer

**Temps conseillé : 2 h.** Routes : `GET /integrity/status`, `POST /integrity/verify` (avec `Authorization: Bearer ${HK_JURY_TOKEN}`).

- Toutes les `HK_INTEGRITY_INTERVAL_SECONDS` secondes (10 au plus), un vérificateur relit les objets N1 récents, recalcule leur SHA-256 et le compare au hash attendu.
- Le hash attendu vient de `custody` ou du manifeste de N2, **jamais de N1** : un pirate qui modifie un objet N1 **et** le hash posé à côté ne doit pas tromper le contrôle.
- Une corruption est détectée en **moins de 15 s**, enregistrée dans `integrity_incidents` et dans `audit_log`, puis **réparée automatiquement** en recopiant l'objet sain depuis N2 (nouvelle version dans N1), et l'incident est clos.
- Métriques : `hk_integrity_last_verification_timestamp`, `hk_integrity_incidents_total`, `hk_restorations_total{source="n2",target="n1"}` ; pour le tableau de bord **C** : `hk_integrity_objects_verified_total` (objets relus), `hk_integrity_verification_duration_seconds` (durée d'un passage) et `hk_chain_valid{chain="custody"}` (1 si la chaîne de garde recalculée est intacte, 0 sinon).
- **Si N2 tombe** : l'ingestion continue sans aucune erreur `5xx`, `hk_storage_healthy{node="n2"}` passe à 0 (alerte visible dans Grafana), et au retour de N2 les objets manquants y sont recopiés et vérifiés en moins de 2 minutes.

### Points à vérifier

- [ ] en modifiant un octet d'un objet N1 (et son éventuel hash voisin), l'incident apparaît en moins de 15 s
- [ ] l'objet N1 redevient identique, octet pour octet, à la copie N2, sans action humaine ; l'incident est clos dans l'audit
- [ ] `docker compose stop cold-n2` : l'ingestion continue sans `5xx`, Grafana montre N2 indisponible en moins de 30 s
- [ ] `docker compose start cold-n2` : les objets manquants sont rattrapés en moins de 2 min
- [ ] l'âge de la dernière vérification reste sous 15 s dans Grafana
- [ ] tableaux de bord **C** et **F** : toutes les cases de la lecture simple sont alimentées pendant ces deux essais

---

## Partie 5 — Enquêter sans surveiller

**Temps conseillé : 3 h.** Routes : `GET /forensics/search`, `POST /privacy/erase/{subject_id}`, `GET /privacy/status/{subject_id}`, `GET /audit/access`.

### Recherche forensique

`GET /forensics/search?q=<log_id | batch_id | IP pseudonymisée | hash>` exige **trois en-têtes** :

| En-tête | Valeur |
|---|---|
| `X-HK-Role` | `investigator` |
| `X-HK-Case-ID` | numéro de dossier non vide |
| `X-HK-Reason` | justification de 20 à 300 caractères |

- Sans l'un des trois : `403`, et le refus est **audité**.
- Résultat **masqué** par défaut, 100 résultats au plus par page.
- Contenu déchiffré seulement avec **en plus** `X-HK-Approval-A` = `HK_APPROVAL_A` **et** `X-HK-Approval-B` = `HK_APPROVAL_B`.
- Aucun export massif : au-delà d'une limite que vous documentez, `403` ou `429`.
- Réponse en moins de 2 s, au format `KIT/contracts/forensic-proof.schema.json` : l'événement, sa **preuve Merkle** jusqu'à la racine (`hklib.merkle_proof`) et son **historique de garde** (lot, origine, date, nœuds, chaîne et signature valides, état d'intégrité).

### Journal d'audit chaîné

Chaque recherche, refus, accès déchiffré, export et effacement ajoute une ligne à `audit_log`, chaînée comme la garde : `current_hash = SHA256(previous_hash + contenu de la ligne)`. Aucune donnée personnelle en clair dedans. `GET /audit/access` le restitue, filtré et paginé (rôle `investigator` requis). Métriques : `hk_forensic_access_total{result="allowed|denied"}` ; pour le tableau de bord **G** : `hk_audit_entries_total{action, result}` (une ligne d'audit = +1), `hk_forensic_denials_total{reason="role|case|reason|approval|export"}` et `hk_chain_valid{chain="audit"}`.

### Crypto-effacement

`POST /privacy/erase/{subject_id}` (Bearer `HK_JURY_TOKEN` **et** les deux approbations) :

1. détruit la clé de données du sujet (`subject_keys.wrapped_key` à `NULL`, `destroyed_at` renseigné) ;
2. ne touche **ni** les objets WORM, **ni** leurs hash, **ni** la chaîne de garde ;
3. enregistre une preuve d'effacement **sans donnée personnelle** (date, sujet pseudonymisé, référence de la clé détruite) ;
4. incrémente `hk_privacy_erasure_total{result}`.

Ensuite, plus personne ne peut lire les données de ce sujet, même avec les deux approbations, même en lisant N1/N2/N3. `GET /privacy/status/{subject_id}` dit si l'effacement a eu lieu, sans rien révéler d'autre.

### Points à vérifier

- [ ] sans rôle, sans dossier ou sans justification : `403` et une ligne d'audit
- [ ] avec les trois en-têtes : résultat masqué, preuve Merkle valide jusqu'à la racine, historique de garde
- [ ] avec une seule approbation : pas de contenu déchiffré ; avec les deux : contenu déchiffré, audité
- [ ] un export massif est refusé
- [ ] après effacement d'un sujet : ses données sont illisibles partout, la racine Merkle et la chaîne de garde recalculées restent valides
- [ ] l'effacement lui-même exige les deux approbations et laisse une preuve consultable
- [ ] la chaîne `audit_log` recalculée est intacte ; zone 5 de Grafana alimentée
- [ ] tableau de bord **G** : accès refusés, exports bloqués, personnes effacées et « journal d'audit intact » s'affichent

---

## Partie 6 — Tenir la charge et remettre

**Temps conseillé : 1 h 30.**

### Charge

```bash
# charge normale : visez 15 000 événements/s, p99 côté serveur ≤ 50 ms
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" load --rate 15000 --duration 60
# pic : plusieurs instances en parallèle pour dépasser 20 000 événements/s (bascule à 8 bits)
```

Objectifs : aucune erreur `500`, aucun lot légitime perdu, p99 de `hk_ingestion_seconds` ≤ 50 ms à charge normale, `/health` répond en moins d'1 s pendant le pic. Le jury mesure aussi la latence côté client : un histogramme flatteur ne suffit pas.

### Remise

1. **`README.md`** de votre dossier : démarrage, arrêt, choix techniques, choix de vie privée (quelles données, pourquoi), limites connues, outils d'assistance utilisés (IA comprise).
2. **`PREUVES.md`** : chaque point à vérifier coché, avec sa preuve (commande et résultat, capture, requête SQL).
3. Contrôles finaux, depuis `Phase 1 HK_2026/` :

```bash
python KIT/validator-public/validate.py --submission ../HK2026_mon-equipe --base-url http://localhost:19443
python KIT/scripts/preflight-submission.py ../HK2026_mon-equipe --stage final
python KIT/scripts/remettre.py ../HK2026_mon-equipe
```

4. Déposez `HK2026_mon-equipe.zip` et envoyez **séparément** le contenu de `HK2026_mon-equipe.sha256` avant l'**heure limite de remise** ⚙️ ([règlement](REGLEMENT.md), « Remise »).

**Test décisif** avant de remettre : décompressez votre archive dans un dossier neuf, coupez le réseau, `docker compose build --pull=false && docker compose up -d --pull never`, et vérifiez `/health`. C'est exactement ce que fera le jury.

### Points à vérifier

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [ ] pendant un pic au-delà de 20 000 événements/s : les lots légitimes passent, les lots à PoW invalide sont refusés en `429`, `/health` répond en moins d'1 s
- [ ] les 14 métriques de `KIT/contracts/metrics-required.txt` et les 15 de `KIT/contracts/metrics-dashboard.txt` sont exposées par `/metrics` ; les 5 zones de la War Room montrent des données réelles
- [ ] pendant vos essais de charge, de panne et d'attaque, la Synthèse et les 6 tableaux de bord des épreuves sont alimentés (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` affichent PASS
- [ ] l'archive décompressée dans un dossier neuf démarre **réseau coupé** et devient `healthy` en moins de 5 min
- [ ] `README.md` complet, `PREUVES.md` entièrement coché, aucun `.env` ni clé privée dans l'archive

---

## Annexe — Les routes de l'API

| Méthode | Route | Partie | Résultat |
|---|---|---:|---|
| `GET` | `/health` | 1 (fait) | `200` ou `503`, état de `hot`, `n1`, `n2`, `n3` |
| `GET` | `/metrics` | 1 (fait) | les 14 métriques au format Prometheus |
| `POST` | `/ingest/batch` | 2 | `202` accepté, sinon `422`, `429`, `403`, `409` |
| `GET` | `/storage/status` | 3 | état réel de N1, N2, N3 |
| `GET` | `/integrity/status` | 4 | dernière vérification, incidents, restaurations |
| `POST` | `/integrity/verify` | 4 | vérification immédiate (Bearer jury) |
| `GET` | `/forensics/search` | 5 | preuve masquée, accès contrôlé |
| `POST` | `/privacy/erase/{subject_id}` | 5 | crypto-effacement (Bearer jury + 2 approbations) |
| `GET` | `/privacy/status/{subject_id}` | 5 | statut sans donnée personnelle |
| `GET` | `/audit/access` | 5 | journal des accès, filtré et paginé |

Toutes les réponses sont en JSON, sauf `/metrics`.

> Le but n'est pas de construire la plus grande plateforme de surveillance, mais **la plus petite infrastructure capable de produire une preuve fiable, résistante et respectueuse des personnes**.
