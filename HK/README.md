# HK 2026 « Dataverse 5.0 » — commencer ici

Bienvenue. Ce dossier contient **tout** ce qu'il faut pour la Phase 1. Trois documents à lire, dans cet ordre :

| Document | Contenu | Temps de lecture |
|---|---|---|
| **ce README** | le programme de la Phase 1 et l'installation en 15 minutes | 5 min |
| [**SUJET.md**](SUJET.md) | le problème, les règles exactes et le travail en 6 parties ; chaque partie se termine par ses **points à vérifier** | 30 min |
| [**REGLEMENT.md**](REGLEMENT.md) | sélection, remise, ce qui est permis ou interdit | 10 min |

Les outils sont décrits dans [KIT/README.md](KIT/README.md).

## Le programme de la Phase 1

```text
Accueil (30 min) ──► PHASE 1 (toutes les équipes, 14 h 30) ──► remise ──► évaluation (2 h) ──► annonce des 5 équipes sélectionnées
```

| Étape | Durée | Ce qui se passe |
|---|---|---|
| Accueil | 30 min | vérification du kit, chargement des images Docker |
| **Phase 1 « Chronique de confiance »** | 14 h 30 | construire une infrastructure de logs fiable |
| **Remise** | heure limite ⚙️ | archive + empreinte SHA-256 |
| Évaluation | 2 h | le jury démarre et teste chaque rendu ; repos pour les équipes |
| **Annonce** | — | les **5 équipes sélectionnées** pour la suite de la compétition |

Les heures exactes ⚙️ (début, heure limite de remise, annonce) sont affichées sur place. La suite du programme est communiquée aux équipes sélectionnées lors de l'annonce.

## Ce que l'organisation vous fournit

- **un socle qui démarre tout de suite** : base TimescaleDB avec son schéma, trois stockages MinIO (dont deux déjà verrouillés en écriture), Prometheus, Grafana avec un tableau de bord de travail et **un tableau de bord par épreuve du jury** (lecture simple et lecture experte), quatre exporteurs de mesures, une API de départ et toutes les bibliothèques Python nécessaires, hors ligne ;
- **une bibliothèque de calculs vérifiée** (`hklib.py`) : signature, preuve de travail, arbre de Merkle, chaîne de garde, pseudonyme ;
- **un générateur de lots signés** pour tester, des exemples de bons et de mauvais lots, des résultats attendus ;
- **les images Docker** sur le réseau local ou une clé USB ⚙️ (aucun téléchargement de plusieurs Gio à faire) ;
- **des contrôles automatiques** de votre dossier avant la remise.

Vous n'avez **rien** à installer ou à configurer côté infrastructure : tout votre temps va au problème.

## Installation (15 minutes)

Prérequis : Docker Desktop (ou Docker Engine) avec Compose, Python 3.11 ou plus, 8 Gio de RAM libres.

Depuis ce dossier (`Phase 1 HK_2026/`) :

```bash
# 1. votre copie est complète ?
python KIT/scripts/verify-kit.py

# 2. votre poste est prêt ?
python KIT/scripts/doctor.py

# 3. charger les images Docker (dossier fourni sur place)
python KIT/offline-images/bundle_tool.py load --bundle <dossier-des-images>

# 4. créer le dossier de votre équipe, À CÔTÉ de ce dossier
python KIT/scripts/creer-equipe.py --team mon-equipe

# 5. démarrer le socle
cd ../HK2026_mon-equipe
docker compose build --pull=false
docker compose up -d --pull never
```

Au bout d'une minute environ :

- <http://localhost:19443/health> répond `"status": "healthy"` ;
- <http://localhost:19300> affiche la « Synthèse du jury » (encore vide) ; les tableaux de bord des épreuves et la « War Room » sont dans le menu Tableaux de bord.

Pour envoyer des lots de test depuis votre poste :

```bash
python -m pip install -r "../Phase 1 HK_2026/KIT/generator-dev/requirements.txt"
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" setup-keys
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" generate --count 25 --output lot.json
python "../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py" send --file lot.json
```

Le socle répond `501` à ce lot : c'est normal, c'est à vous de coder la réception (partie 2 du sujet).

Si une commande échoue, ne modifiez rien dans le kit : appelez un organisateur.

## Les deux dossiers

```text
Phase 1 HK_2026/      le kit : lecture seule, on n'y touche pas
HK2026_mon-equipe/    votre code : créé par creer-equipe.py, c'est lui que vous remettez
```

Dans votre dossier d'équipe, deux fichiers sont à tenir à jour : `README.md` (comment démarrer votre solution, vos choix) et `PREUVES.md` (les points à vérifier de chaque partie, cochés avec leur preuve).

## Questions

Posez vos questions aux organisateurs ⚙️ (canal indiqué sur place). Chaque réponse sur le sujet est affichée pour **toutes** les équipes.
