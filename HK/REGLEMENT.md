# Règlement — HK 2026 « Dataverse 5.0 » · Phase 1

La compétition se déroule sur place. Elle commence par la **Phase 1 « Chronique de confiance »**, ouverte à toutes les équipes, qui sert à **sélectionner les 5 équipes** admises à la suite de la compétition. Le sujet dit **quoi** construire ; ce règlement dit **comment** la Phase 1 se déroule. Les équipes sélectionnées reçoivent les documents de la suite lors de l'annonce de la sélection.

> Les valeurs marquées ⚙️ sont fixées par la cellule d'organisation et affichées avant le départ. Elles sont identiques pour toutes les équipes et ne changent plus ensuite.

## 1. Participants

- Étudiants en cycle ingénieur ou en master au moment de l'inscription.
- Équipes de **3 à 5 personnes** ; une personne appartient à une seule équipe ; les équipes peuvent mélanger les établissements.
- Chaque équipe désigne un **capitaine**, seul interlocuteur officiel de l'organisation.
- La composition est gelée au départ de la compétition. Un remplacement n'est possible qu'en cas de force majeure, avec accord écrit de l'organisation.

## 2. Déroulé de la Phase 1

| Étape | Durée | Qui |
|---|---|---|
| accueil, installation | 30 min | toutes les équipes |
| **Phase 1 « Chronique de confiance »** ([SUJET.md](SUJET.md)) | 14 h 30, jusqu'à l'heure limite de remise ⚙️ | toutes les équipes |
| évaluation des rendus | 2 h | jury |
| annonce des **5 équipes sélectionnées** et de la liste d'attente | — | — |

Les heures exactes ⚙️ sont affichées au départ. Le développement se fait avec Internet ; seule l'évaluation du jury est faite hors ligne.

## 3. Sélection

- Le jury applique à chaque rendu les mêmes épreuves (SUJET.md, « Comment le jury teste votre solution »), sur une machine neuve, sans Internet.
- Les **5 équipes dont la solution réussit le mieux ces épreuves** sont sélectionnées. Un rendu qui ne démarre pas sur la machine du jury ne peut pas être sélectionné.
- Égalité pour la 5ᵉ place : d'abord l'authenticité et l'intégrité (parties 2 à 4), puis la protection des personnes (parties 3 et 5), puis la performance, puis l'heure de remise.
- Une équipe sélectionnée qui ne se présente pas dans les 15 minutes suivant l'annonce est remplacée par la suivante de la liste d'attente.
- Chaque équipe reçoit après la compétition le compte rendu des vérifications faites sur son rendu.

**Transparence.** La pondération et les seuils du jury sont fixés avant le départ. Leur empreinte SHA-256 est affichée au départ ; le document complet est publié après la compétition, pour que chacun vérifie que rien n'a changé.

## 4. Prix « Infrastructure » ⚙️

La meilleure solution de la Phase 1, **parmi toutes les équipes** (sélectionnées ou non), reçoit le prix « Infrastructure » : 8 % de l'enveloppe des prix ⚙️. Les autres prix sont présentés aux équipes sélectionnées.

## 5. Remise

Une seule remise, par le capitaine, avant l'**heure limite de remise** ⚙️ :

1. **l'archive** du dossier d'équipe, sans `.env`, environnement virtuel, données ni clé privée : `python KIT/scripts/remettre.py ../HK2026_<equipe>` la fabrique ;
2. **son empreinte SHA-256** (fichier `.sha256` produit par le même script), envoyée **séparément** à l'organisation ⚙️ avant l'heure limite. Ce message horodaté fait foi : une archive dont l'empreinte ne correspond pas n'est pas évaluée ;
3. l'organisation accuse réception en recopiant l'empreinte : vérifiez-la.

Lieu de dépôt ⚙️ : plateforme ou partage local indiqué au départ. Retard : remise acceptée jusqu'à 30 min après l'heure limite avec un désavantage annoncé ⚙️, refusée au-delà. Après la remise, plus aucune modification. Seule exception : si le rendu ne démarre pas chez le jury, une correction **de configuration** (pas de code) peut être demandée une fois, avec un désavantage ⚙️.

## 6. Ce qui est autorisé

- Tout logiciel libre ou librement exécutable hors ligne, déclaré avec sa licence.
- Les assistants de programmation (IA générative comprise), **à condition** de les déclarer dans le README. L'équipe reste responsable de chaque ligne : n'importe quel membre peut être interrogé sur n'importe quelle partie du code.
- Les échanges d'idées générales entre équipes. Le partage de code entre équipes est interdit.

## 7. Ce qui est interdit

| Infraction | Sanction |
|---|---|
| code qui détecte l'évaluateur, le corpus ou la machine du jury pour se comporter différemment | exclusion |
| recherche ou utilisation des données cachées du jury | exclusion |
| partage de code entre équipes (analyse de similarité, puis vérification humaine) | rendu non évalué pour les équipes impliquées |
| tentative d'accès aux machines, réseaux ou fichiers de l'organisation | exclusion et signalement à l'établissement |

Une exclusion est prononcée par le comité d'organisation après avoir entendu le capitaine.

## 8. Équité

- Toutes les équipes reçoivent les mêmes documents au même moment ; chaque réponse à une question sur le sujet est affichée pour toutes.
- Le corpus caché du jury est généré **avant** le départ. Son empreinte SHA-256 est affichée au départ ; il est publié après la compétition.
- Les membres du jury déclarent tout lien avec une équipe et ne jugent pas cette équipe.
- Réclamation : par le capitaine, par écrit, dans l'heure qui suit l'annonce concernée, uniquement sur une erreur de mesure ou d'application du règlement. La décision du comité est définitive.

## 9. Propriété et données

- Chaque équipe reste propriétaire de son code ; elle autorise l'organisation à l'exécuter pour l'évaluation et à en citer des extraits anonymisés dans le bilan.
- Toutes les données fournies sont **synthétiques** ; aucune donnée réelle de personne ne doit être introduite.
- Les données de la compétition ne peuvent être réutilisées qu'à des fins pédagogiques et non commerciales, en citant HK 2026.
