# StageOps Backend

[![Backend checks](https://github.com/StageOps-EIP/StageOps-backend/actions/workflows/backend.yml/badge.svg)](https://github.com/StageOps-EIP/StageOps-backend/actions/workflows/backend.yml)

![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![Fiber v2](https://img.shields.io/badge/Fiber-v2-00ACD7)
![CouchDB 3.5](https://img.shields.io/badge/CouchDB-3.5-E42528?logo=apachecouchdb&logoColor=white)

**L’API de StageOps pour organiser les opérations techniques d’un théâtre.**

Ce service centralise les projets scéniques, le matériel, les incidents, les événements et les équipes. Il gère également les comptes utilisateurs, les droits d’accès et les sessions des applications clientes web et mobile.

Le backend est développé en **Go avec Fiber** et utilise **CouchDB** pour la persistance. Les données sont rattachées à un théâtre et les opérations sensibles sont contrôlées côté serveur.

| Je veux… | Aller à |
| --- | --- |
| Lancer l’API sur mon poste | [Démarrage local](#démarrage-local) |
| Intégrer l’API dans le Web ou le Mobile | [Premiers appels](#premiers-appels-api), [Routes](#référence-des-routes), [Corps des requêtes](#corps-des-requêtes), [Erreurs](#réponses-et-erreurs) |
| Comprendre qui a le droit de faire quoi | [Rôles, modules et isolation](#rôles-modules-et-isolation-des-données) |
| Déployer ou exploiter l’API | [Déploiement et exploitation](#déploiement-et-exploitation) |
| Savoir ce qui n’est pas encore disponible | [Limites connues](#limites-connues-et-travaux-restants) |

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Stack et architecture](#stack-et-architecture)
- [Démarrage local](#démarrage-local)
- [Premiers appels API](#premiers-appels-api)
- [Rôles, modules et isolation des données](#rôles-modules-et-isolation-des-données)
- [Référence des routes](#référence-des-routes)
- [Corps des requêtes](#corps-des-requêtes)
- [Réponses et erreurs](#réponses-et-erreurs)
- [Authentification et fonctionnement hors ligne](#authentification-et-fonctionnement-hors-ligne)
- [Sécurité](#sécurité)
- [Audit](#audit)
- [Configuration](#configuration)
- [Tests et intégration continue](#tests-et-intégration-continue)
- [Déploiement et exploitation](#déploiement-et-exploitation)
- [Dépannage](#dépannage)
- [Limites connues et travaux restants](#limites-connues-et-travaux-restants)
- [Documentation et contribution](#documentation-et-contribution)
- [Statut du projet](#statut-du-projet)

## Fonctionnalités

| Domaine | Fonctionnalités disponibles |
| --- | --- |
| Comptes et sessions | Invitation par le régisseur général, inscription facultative, vérification d’email, connexion, mot de passe oublié ou changé, désactivation, renouvellement des tokens et révocation des sessions. |
| Autorisations | Rôles techniques, attribution de plusieurs modules et contrôle des opérations selon la configuration du projet. |
| Projets | Création, consultation, modification et suppression ; lieu, dates et activation des modules lumière, son et plateau. |
| Matériel | Inventaire par projet et module, état, positions 3D, période de disponibilité, adressage DMX et détection des chevauchements de canaux. |
| Incidents | Suivi par projet pour la lumière, le son et le plateau, gravité, statut, jour d’exploitation, matériel associé et mise à jour automatique de son état. |
| Événements et équipes | Gestion des événements opérationnels et des fiches des membres d’équipe. |
| Isolation par théâtre | Utilisateurs, sessions et données métier rattachés à un `theatre_id` ; requêtes et cache des modules séparés par théâtre. |
| Appareils et hors ligne | Enregistrement et révocation des appareils, autorisations locales signées Ed25519 et publication des clés publiques. |
| Audit et exploitation | Journalisation des opérations sensibles, contrôles de santé, sauvegarde, restauration et migration des données historiques. |

**Périmètre du hors ligne :** l’API fournit les autorisations vérifiables localement. La passerelle de réplication distante entre PouchDB et CouchDB reste à implémenter. Voir [Authentification et fonctionnement hors ligne](#authentification-et-fonctionnement-hors-ligne).

## Stack et architecture

| Élément | Choix du dépôt |
| --- | --- |
| Langage | Go 1.27 ; image de compilation Docker épinglée sur Go 1.27.3. |
| Serveur HTTP | Fiber v2. |
| Base de données | CouchDB, interrogé via son API HTTP ; image de base `couchdb:3.5.2.1`. |
| Authentification | JWT HS256, mots de passe hachés avec bcrypt et refresh tokens persistants. |
| Autorisations hors ligne | Signatures Ed25519 et clés publiques au format JWKS. |
| Emails (vérification, invitation, mot de passe) | SMTP avec STARTTLS ou TLS implicite. |
| Production | Docker Compose, reverse proxy Caddy et HTTPS avec TLS 1.3. |
| Qualité | Tests Go, détecteur de courses, `go vet`, `govulncheck` et GitHub Actions. |

En production, les requêtes suivent ce parcours :

```mermaid
flowchart LR
    Client[Application web ou mobile] -->|HTTPS| Caddy[Caddy]
    Caddy -->|HTTP privé| API[API Go Fiber]
    API --> AuthDB[(CouchDB : identités et sessions)]
    API --> DataDB[(CouchDB : données métier)]
    API -->|Emails de compte| SMTP[Serveur SMTP]
```

Les deux bases CouchDB résident sur la même instance serveur, dans un volume persistant. CouchDB reste sur un réseau Docker privé en production.

```text
cmd/server/          Configuration, démarrage, routes HTTP et contrôles de santé
internal/
  auth/              Comptes, JWT, sessions, emails, appareils et autorisations
  projects/          Projets scéniques et configuration de leurs modules
  equipment/         Inventaire, positions 3D et contraintes DMX
  incidents/         Déclaration et suivi des incidents
  events/            Événements opérationnels
  team/              Fiches des membres d’équipe
  modules/           Configuration et cache des modules par théâtre
  tenant/            Propagation du théâtre dans le contexte des requêtes
  audit/             Persistance des événements d’audit
  couch/             Client HTTP CouchDB partagé
Dockerfile           Construction de l’image du backend
entrypoint.sh        Initialisation de CouchDB et lancement du serveur
docker-compose.prod.yml  Services et réseaux de production
deploy/              Déploiement, sauvegarde, restauration et migration
docs/                Guides et décisions d’architecture
.github/             Workflow CI et configuration d’intégration
```

Les domaines métier suivent le découpage **handler → service → repository** : le handler traite la requête HTTP, le service applique les règles métier et le repository accède à CouchDB.

### Parcours d’une requête métier

Exemple pour le matériel et les incidents :

```mermaid
flowchart TD
    A[Requête HTTP] --> B[Identifiant de requête, log, en-têtes de sécurité, CORS]
    B --> C{JWT valide, session et utilisateur connus ?}
    C -->|non| E401[401 UNAUTHORIZED]
    C -->|oui| D[Théâtre placé dans le contexte]
    D --> F{Rôle rg ou module attribué ?}
    F -->|non| E403[403 FORBIDDEN]
    F -->|oui| G{Écriture sur un module inactif dans le projet ou le théâtre ?}
    G -->|oui| M403[403 MODULE_INACTIVE]
    G -->|non| H[Handler] --> I[Service : règles métier] --> J[Repository : CouchDB]
```

### Stockage CouchDB

Les données sont réparties entre deux bases :

| Base | Documents | Préfixe d’identifiant |
| --- | --- | --- |
| `COUCHDB_AUTH_DB` | Utilisateurs, sessions, appareils, audits de comptes | `user::`, `session::`, `device::`, `audit::` |
| `COUCHDB_DB` | Projets, matériel, incidents, événements, équipe, modules, audits métier | `project::`, `equipment::`, `incident::`, `event::`, `member::`, `module::`, `audit::` |

- L’identifiant d’un utilisateur est un HMAC de son email ; celui d’un module est `module::<théâtre>::<nom>`. Les autres utilisent un UUID.
- Chaque document porte `type` et `theatre_id`. L’API expose `id` et ne renvoie jamais `_id` ni `_rev`.
- Les vues (`_design`) et les bases sont créées ou mises à jour par [`entrypoint.sh`](entrypoint.sh) au démarrage du conteneur.
- Les champs métier du projet, du matériel et des incidents sont décrits dans [`docs/domain-model.md`](docs/domain-model.md).

## Démarrage local

### Prérequis

- Git et Docker avec le plugin `docker compose`.
- Un terminal Bash ou compatible, par exemple sous Linux, macOS ou WSL.
- OpenSSL pour générer les secrets, `curl` et `jq` pour essayer l’API.
- Sous Windows : exécuter les commandes dans WSL ou Git Bash.
- Pour développer hors du conteneur : Go 1.27 ou compatible avec la directive de [go.mod](go.mod).

Les commandes suivantes s’exécutent à la racine du dépôt. La configuration locale utilise le port **3000** pour l’API et **5984** pour CouchDB, tous deux accessibles uniquement depuis la machine hôte.

### 1. Récupérer le projet et préparer la configuration

```bash
git clone https://github.com/StageOps-EIP/StageOps-backend.git
cd StageOps-backend
cp .env.example .env
```

Dans `.env`, remplacer les valeurs de `COUCHDB_PASSWORD`, `JWT_SECRET`, `USER_ID_SECRET` et `OFFLINE_SIGNING_KEY`. Utiliser une valeur distincte pour chaque secret :

```bash
# Exécuter séparément pour le mot de passe CouchDB et chacun des deux secrets.
openssl rand -base64 48

# Graine Ed25519 de 32 octets pour OFFLINE_SIGNING_KEY.
openssl rand -base64 32
```

Pour ce démarrage local, conserver `APP_PORT=3000`, `ALLOW_PUBLIC_REGISTRATION=true` et `AUTH_REQUIRE_EMAIL_VERIFICATION=false`. Cette dernière option permet de démarrer sans serveur SMTP.

### 2. Configurer le premier régisseur général

Ajouter ces deux variables à `.env`, en remplaçant le mot de passe d’exemple :

```dotenv
BOOTSTRAP_ADMIN_EMAIL=admin@example.com
BOOTSTRAP_ADMIN_PASSWORD=Change-This-Dev-Password-42!
```

Le mot de passe doit contenir **12 à 72 octets**, dont une minuscule, une majuscule, un chiffre et un caractère spécial. Au démarrage, le serveur crée ce compte uniquement lorsqu’aucun compte `rg` n’existe déjà. Une inscription publique crée un compte `plateau` ; elle ne crée pas d’administrateur.

### 3. Créer la configuration Docker locale

Créer le fichier suivant. `docker-compose.dev.yml` est volontairement ignoré par Git pour permettre une configuration propre à chaque poste.

```bash
cat > docker-compose.dev.yml <<'YAML'
name: stageops-dev

services:
  couchdb:
    image: couchdb:3.5.2.1
    environment:
      COUCHDB_USER: ${COUCHDB_USER:?COUCHDB_USER is required}
      COUCHDB_PASSWORD: ${COUCHDB_PASSWORD:?COUCHDB_PASSWORD is required}
    ports:
      - "127.0.0.1:5984:5984"
    volumes:
      - couchdb_dev_data:/opt/couchdb/data
      - ./deploy/couchdb/stageops.ini:/opt/couchdb/etc/local.d/stageops.ini:ro

  backend:
    build: .
    env_file: .env
    environment:
      COUCHDB_URL: http://couchdb:5984
    ports:
      - "127.0.0.1:3000:3000"
    depends_on:
      - couchdb

volumes:
  couchdb_dev_data:
YAML

docker compose --env-file .env -f docker-compose.dev.yml up --build -d --wait
```

L’entrypoint du backend attend CouchDB, crée les bases nécessaires, applique les vues et initialise les modules du théâtre. Le premier build télécharge les images et les dépendances Go. L’option `--wait` attend que le backend passe son contrôle de santé.

### 4. Vérifier le démarrage

```bash
docker compose -f docker-compose.dev.yml ps
docker compose -f docker-compose.dev.yml logs --tail=100 backend
curl --fail http://localhost:3000/api/health/ready
```

Lorsque l’API et CouchDB sont prêts, le dernier appel renvoie :

```json
{"status":"ok"}
```

La console d’administration CouchDB est accessible en local à l’adresse `http://localhost:5984/_utils/`, avec les identifiants `COUCHDB_USER` et `COUCHDB_PASSWORD`.

Pour arrêter les services en conservant les données :

```bash
docker compose -f docker-compose.dev.yml down
```

### Développer avec Go sur la machine hôte

Après un premier démarrage Docker réussi, il est possible de conserver CouchDB et d’exécuter l’API directement avec Go :

```bash
docker compose -f docker-compose.dev.yml stop backend

# Charger les variables : le serveur Go ne lit pas .env automatiquement.
set -a
. ./.env
set +a

go mod download
go run ./cmd/server
```

Dans ce mode, `COUCHDB_URL` doit pointer vers `http://localhost:5984`, comme dans `.env.example`. Les bases et les vues sont celles initialisées précédemment : **`go run` seul ne les crée pas**. Après une modification de `.env`, recharger les variables avant de relancer le processus.

## Premiers appels API

Les exemples supposent une API locale sur le port 3000 et le compte RG configuré ci-dessus. Adapter le mot de passe à celui choisi dans `.env`. Ils se suivent : chaque étape réutilise les variables de la précédente.

### Se connecter

```bash
API_URL=http://localhost:3000

curl --fail-with-body --silent --show-error \
  --request POST "$API_URL/api/auth/login" \
  --header 'Content-Type: application/json' \
  --data '{"email":"admin@example.com","password":"Change-This-Dev-Password-42!"}'
```

La réponse a cette forme (`expires_in` est en secondes) :

```json
{
  "access_token": "<jwt>",
  "refresh_token": "session::<uuid>.<aléatoire>",
  "token_type": "Bearer",
  "expires_in": 900,
  "token": "<jwt>"
}
```

`token` est un alias temporaire de `access_token`, présent à la connexion et à l’inscription pour les anciens clients : utiliser `access_token`.

Conserver l’access token pour les appels suivants :

```bash
ACCESS_TOKEN=$(curl --fail-with-body --silent --show-error \
  --request POST "$API_URL/api/auth/login" \
  --header 'Content-Type: application/json' \
  --data '{"email":"admin@example.com","password":"Change-This-Dev-Password-42!"}' \
  | jq -r .access_token)

curl --fail-with-body --silent --show-error \
  "$API_URL/api/auth/me" \
  --header "Authorization: Bearer $ACCESS_TOKEN"
```

### Créer un projet

```bash
PROJECT_ID=$(curl --fail-with-body --silent --show-error \
  --request POST "$API_URL/api/projects/" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' \
  --data '{
    "name": "Festival StageOps",
    "venue": "Grande salle",
    "start_date": "2027-06-10",
    "end_date": "2027-06-14",
    "modules_config": {"lighting": true, "audio": true, "stage": true}
  }' | jq -r .id)
```

Les dates des projets utilisent le format `YYYY-MM-DD`. Relire le projet créé :

```bash
curl --fail-with-body --silent --show-error \
  "$API_URL/api/projects/$PROJECT_ID" \
  --header "Authorization: Bearer $ACCESS_TOKEN"
```

### Ajouter un équipement lumière

```bash
EQUIPMENT_ID=$(curl --fail-with-body --silent --show-error \
  --request POST "$API_URL/api/projects/$PROJECT_ID/equipment/lighting/" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' \
  --data '{
    "name": "Lyre face jardin",
    "kind": "moving-head",
    "dmx_universe": 1,
    "dmx_address": 100,
    "dmx_channels": 16,
    "position": {"x": 2.5, "y": 4, "z": 1}
  }' | jq -r .id)
```

Cet équipement occupe les adresses **100 à 115** de l’univers 1. Une plage chevauchante dans le même projet et module est refusée avec `409 DMX_CONFLICT`. Une plage doit rester comprise entre 1 et 512 ; l’adressage DMX est réservé au module `lighting`.

### Déclarer un incident

```bash
curl --fail-with-body --silent --show-error \
  --request POST "$API_URL/api/projects/$PROJECT_ID/incidents/lighting/" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' \
  --data "$(jq -n --arg equipment "$EQUIPMENT_ID" '{
    title: "Projecteur sans réponse",
    description: "La lyre ne répond plus aux commandes DMX.",
    severity: "high",
    status: "open",
    date: "2027-06-11",
    equipment_id: $equipment
  }')"
```

Pour les incidents, les gravités sont `low`, `medium`, `high`, `critical` et les statuts sont `open`, `in-progress`, `resolved`, `closed`. Le champ `date` (jour d’exploitation, `YYYY-MM-DD`) est obligatoire à la création et doit être compris dans les dates du projet.

L’équipement lié passe alors de `ok` à `to-check`. Afficher ce qui est visible un jour donné :

```bash
curl --fail-with-body --silent --show-error \
  "$API_URL/api/projects/$PROJECT_ID/equipment/lighting/?date=2027-06-11" \
  --header "Authorization: Bearer $ACCESS_TOKEN"
```

### Modifier sans tout renvoyer

Seuls les champs envoyés changent. Déclarer l’équipement hors service, puis retirer son adressage DMX :

```bash
curl --fail-with-body --silent --show-error \
  --request PATCH "$API_URL/api/projects/$PROJECT_ID/equipment/lighting/$EQUIPMENT_ID" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' --data '{"status":"hs"}'

curl --fail-with-body --silent --show-error \
  --request PATCH "$API_URL/api/projects/$PROJECT_ID/equipment/lighting/$EQUIPMENT_ID" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' --data '{"dmx_universe":null,"dmx_address":null}'
```

### Donner des droits à un technicien

En local, sans serveur SMTP, créer un compte par l’inscription publique, puis lui attribuer un rôle et des modules avec le compte RG :

```bash
curl --fail-with-body --silent --show-error \
  --request POST "$API_URL/api/auth/register" \
  --header 'Content-Type: application/json' \
  --data '{"email":"son@example.com","password":"Change-This-Tech-Password-42!"}'

USER_ID=$(curl --fail-with-body --silent --show-error \
  "$API_URL/api/users/" --header "Authorization: Bearer $ACCESS_TOKEN" \
  | jq -r '.[] | select(.email == "son@example.com") | .id')

curl --fail-with-body --silent --show-error \
  --request PATCH "$API_URL/api/users/$USER_ID/role" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' --data '{"role":"son"}'

curl --fail-with-body --silent --show-error \
  --request PATCH "$API_URL/api/users/$USER_ID/modules" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' --data '{"assigned_modules":["son"]}'
```

Les deux derniers appels sont nécessaires : changer le rôle ne modifie pas les modules attribués.

En production, où l’inscription publique est fermée, le RG invite la personne en une seule requête. Elle reçoit un lien pour choisir son mot de passe :

```bash
curl --fail-with-body --silent --show-error \
  --request POST "$API_URL/api/users/" \
  --header "Authorization: Bearer $ACCESS_TOKEN" \
  --header 'Content-Type: application/json' \
  --data '{"email":"lumiere@example.com","role":"lumiere"}'
```

Cet appel répond `503 EMAIL_UNAVAILABLE` si l’envoi d’emails n’est pas configuré (`AUTH_INVITATION_URL` et SMTP).

## Rôles, modules et isolation des données

### Correspondance des noms

| Domaine | Rôle ou module attribué à un utilisateur | Clé dans les projets et routes métier |
| --- | --- | --- |
| Régie générale | `rg` | Administration des projets et des comptes du théâtre. |
| Lumière | `lumiere` | `lighting` |
| Son | `son` | `audio` |
| Plateau | `plateau` | `stage` |

Un utilisateur possède un rôle et peut recevoir plusieurs modules dans `assigned_modules`. Par exemple, `{"assigned_modules":["lumiere","son"]}` permet de lui attribuer les deux domaines. Le RG retrouve les comptes de son théâtre avec `GET /api/users`, puis modifie leur rôle et leurs modules via `/api/users/:id/role` et `/api/users/:id/modules`.

### Matrice des droits

| Ressource | `rg` | `lumiere`, `son`, `plateau` |
| --- | --- | --- |
| Utilisateurs, modules du théâtre | Lecture, invitation, modification, désactivation | Aucun accès |
| Projets | Lecture, création, modification, suppression | Lecture |
| Matériel (`lighting`, `audio`, `stage`) | Lecture ; écriture si le module est actif dans le projet | Idem, sur les modules attribués seulement |
| Incidents (`lighting`, `audio`, `stage`) | Lecture ; écriture si le module est actif dans le projet | Idem, sur les modules attribués seulement |
| Événements | Lecture, création, modification, suppression | Lecture, création, modification |
| Équipe | Lecture, création, modification, suppression | Lecture |
| Son compte, ses sessions, ses appareils | Oui | Oui |

L’accès au matériel et aux incidents dépend des **modules attribués**, pas du nom du rôle. Un compte créé par l’inscription publique reçoit le rôle et le module `plateau` ; un compte invité reçoit ceux choisis par le RG.

### Règles principales

- Le RG gère les projets, les rôles, les attributions et la configuration des modules de son théâtre.
- Pour accéder au matériel ou aux incidents d’un module, un technicien doit avoir ce module attribué. Le RG peut accéder à tous les modules.
- Les créations, modifications et suppressions de matériel ou d’incidents nécessitent aussi que le module soit actif dans le projet et dans le théâtre, y compris pour le RG. La lecture reste possible pour un utilisateur autorisé lorsque ce module est désactivé.
- Le matériel et les incidents prennent en charge `lighting`, `audio` et `stage`.
- Le théâtre de la requête provient de l’identité authentifiée. Un client ne choisit pas son théâtre en ajoutant un `theatre_id` dans un payload métier.

Pour écrire du matériel ou des incidents, le module doit être actif **dans le projet** (`modules_config`) **et dans le théâtre** (`/api/modules/`). Un théâtre qui n’a jamais réglé un module l’a actif. La lecture reste toujours possible. Un changement au niveau du théâtre est immédiat sur l’instance qui le traite.

Les fiches gérées par `/api/team/` décrivent les membres d’équipe. La création d’une fiche ne crée pas de compte d’authentification.

## Référence des routes

Les requêtes avec un corps utilisent `Content-Type: application/json`. Les routes protégées attendent `Authorization: Bearer <access_token>`.

Dans les tableaux, **authentifié** signifie « session valide et données du même théâtre » ; **RG** désigne le rôle `rg`. Le préfixe `/api` s’applique à toutes les routes ci-dessous, sauf `/.well-known/jwks.json`.

### Authentification et appareils

| Méthode | Route | Accès / usage |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Public si l’inscription est activée ; email et mot de passe. |
| `POST` | `/api/auth/verify-email` | Public ; token de vérification dans le champ `token`. |
| `POST` | `/api/auth/resend-verification` | Public ; demande de renvoi pour un `email`. |
| `POST` | `/api/auth/accept-invitation` | Public ; mot de passe choisi par une personne invitée, ouvre sa première session. |
| `POST` | `/api/auth/forgot-password` | Public ; demande un lien de réinitialisation, réponse identique dans tous les cas. |
| `POST` | `/api/auth/reset-password` | Public ; nouveau mot de passe, révoque toutes les sessions. |
| `POST` | `/api/auth/login` | Public ; renvoie une paire access/refresh. |
| `POST` | `/api/auth/refresh` | Refresh token dans le corps ; renouvelle les tokens. |
| `POST` | `/api/auth/logout` | Refresh token dans le corps ; révoque sa session. |
| `POST` | `/api/auth/logout-all` | Authentifié ; révoque toutes les sessions du compte. |
| `POST` | `/api/auth/change-password` | Authentifié ; nouveau mot de passe, révoque les sessions et renvoie de nouveaux tokens. |
| `GET` | `/api/auth/me` | Authentifié ; profil courant. |
| `GET` | `/api/auth/devices` | Authentifié ; appareils du compte. |
| `POST` | `/api/auth/offline-grants` | Authentifié ; nom d’appareil dans `name`, renvoie une autorisation signée. |
| `DELETE` | `/api/auth/devices/:id` | Authentifié ; révoque un appareil du compte. |
| `GET` | `/.well-known/jwks.json` | Public ; clés publiques de vérification Ed25519. |

Pour `refresh` et `logout`, le corps est `{"refresh_token":"<valeur>"}`. Les routes d’authentification appliquent une validation JSON stricte et une limite de 16 Kio par corps de requête.

### Administration et projets

| Méthode | Route | Accès / usage |
| --- | --- | --- |
| `GET` | `/api/users?limit=&offset=` | RG ; utilisateurs du théâtre triés par email (50 par défaut, 200 max). |
| `POST` | `/api/users` | RG ; invite une personne dans son théâtre. |
| `POST` | `/api/users/:id/invitation` | RG ; renvoie une invitation en attente et annule le lien précédent. |
| `PATCH` | `/api/users/:id/role` | RG ; `{"role":"son"}` par exemple. |
| `PATCH` | `/api/users/:id/modules` | RG ; tableau `assigned_modules`. |
| `PATCH` | `/api/users/:id/status` | RG ; `{"active":false}` désactive le compte, `true` le réactive. |
| `GET` | `/api/modules/` | RG ; modules du théâtre. |
| `PATCH` | `/api/modules/:name/toggle` | RG ; inverse l’état de `lumiere`, `son` ou `plateau`. |
| `GET` | `/api/projects/` | Authentifié ; liste des projets. |
| `POST` | `/api/projects/` | RG ; création d’un projet. |
| `GET` | `/api/projects/:id` | Authentifié ; détail d’un projet. |
| `PATCH`, `DELETE` | `/api/projects/:id` | RG ; modification, ou suppression d’un projet sans matériel ni incident. |

### Matériel et incidents

| Méthode | Route | Accès / usage |
| --- | --- | --- |
| `GET`, `POST` | `/api/projects/:projectId/equipment/:module/` | Liste ou création de matériel dans un module autorisé. |
| `GET`, `PATCH`, `DELETE` | `/api/projects/:projectId/equipment/:module/:id` | Lecture, modification ou suppression d’un équipement. |
| `GET`, `POST` | `/api/projects/:projectId/incidents/:module/` | Liste ou déclaration d’incidents dans un module autorisé. |
| `GET`, `PATCH`, `DELETE` | `/api/projects/:projectId/incidents/:module/:id` | Lecture, modification ou suppression d’un incident. |

Les règles de module actif et d’attribution décrites plus haut s’appliquent à ces routes.

Les listes de matériel et d’incidents acceptent `?date=YYYY-MM-DD` pour n’afficher que ce qui est visible ce jour-là : fenêtre `available_from`/`available_to` du matériel, champ `date` de l’incident (obligatoire à la création, compris dans les dates du projet). Un incident actif lié à un équipement fait passer celui-ci de `ok` à `to-check`, et il redevient `ok` quand son dernier incident actif est résolu ou clos. Les champs sont décrits dans [`docs/domain-model.md`](docs/domain-model.md).

### Événements, équipes et santé

| Méthode | Route | Accès / usage |
| --- | --- | --- |
| `GET`, `POST` | `/api/events/` | Authentifié ; liste ou création d’un événement. |
| `GET`, `PATCH` | `/api/events/:id` | Authentifié ; lecture ou modification. |
| `DELETE` | `/api/events/:id` | RG ; suppression. |
| `GET` | `/api/team/` | Authentifié ; liste des membres d’équipe. |
| `POST` | `/api/team/` | RG ; création d’une fiche. |
| `GET` | `/api/team/:id` | Authentifié ; détail d’un membre. |
| `PATCH`, `DELETE` | `/api/team/:id` | RG ; modification ou suppression. |
| `GET` | `/api/health/live` | Public ; processus HTTP disponible. |
| `GET` | `/api/health/ready` | Public ; processus HTTP et CouchDB disponibles. |
| `GET` | `/api/health` | Alias public de `ready`. |

## Corps des requêtes

Les champs marqués **requis** le sont à la création. Les horodatages sont en RFC 3339, les jours en `YYYY-MM-DD`.

### Comptes

| Route | Champs |
| --- | --- |
| `register`, `login` | `email` et `password` **requis** |
| `refresh`, `logout` | `refresh_token` **requis** |
| `verify-email` | `token` **requis** |
| `resend-verification` | `email` **requis** |
| `POST /api/users` | `email` et `role` **requis** ; `assigned_modules` facultatif : le module du rôle par défaut, aucun pour `rg` |
| `accept-invitation`, `reset-password` | `token` et `password` **requis** |
| `forgot-password` | `email` **requis** |
| `change-password` | `current_password` et `new_password` **requis** |
| `users/:id/status` | `active` **requis**, booléen |
| `offline-grants` | `name` **requis**, 2 à 100 caractères ; chaque appel enregistre un nouvel appareil |
| `users/:id/role` | `role` : `rg`, `lumiere`, `son`, `plateau` |
| `users/:id/modules` | `assigned_modules` : liste de `lumiere`, `son`, `plateau` ; remplace la liste existante |

`register` renvoie des tokens, ou `{"status":"verification_required"}` si la vérification d’email est active. `resend-verification` et `forgot-password` ne révèlent pas si un compte existe : ils renvoient `202` dans les deux cas. `GET /api/users` ajoute `"invitation_pending": true` aux comptes invités qui n’ont pas encore choisi leur mot de passe, et `disabled_at` aux comptes désactivés.

### Projet

| Champ | Règle |
| --- | --- |
| `name`, `venue` | **Requis** |
| `start_date`, `end_date` | **Requis** ; `end_date` postérieure ou égale à `start_date` |
| `modules_config` | `{"lighting","audio","stage"}` booléens ; tous actifs si l’objet est absent à la création. À la modification, l’objet fourni remplace l’ancien en entier |

### Matériel

| Champ | Règle |
| --- | --- |
| `name` | **Requis**, unique dans le projet et le module, sans tenir compte de la casse |
| `kind` | **Requis**. `lighting` : `moving-head`, `fixed`, `laser`, `other` ; `audio` : `microphone`, `wireless`, `console`, `speaker`, `other` ; `stage` : `set`, `safety`, `rigging`, `other` |
| `status` | `ok` (défaut), `to-check`, `hs`, `repair` |
| `position` | `{"x","y","z"}` ; absente tant que le matériel n’est pas placé |
| `available_from`, `available_to` | Jours compris dans les dates du projet |
| `dmx_universe`, `dmx_address`, `dmx_channels` | `lighting` seulement ; univers ≥ 0, plage dans 1–512, univers et adresse requis ensemble, 1 canal par défaut |
| `qr_code`, `location`, `zone`, `responsible_person`, `last_check`, `notes` | Facultatifs |

### Incident

| Champ | Règle |
| --- | --- |
| `title`, `description` | **Requis** |
| `severity` | **Requis** : `low`, `medium`, `high`, `critical` |
| `date` | **Requis** à la création, compris dans les dates du projet |
| `status` | `open` (défaut), `in-progress`, `resolved`, `closed` |
| `equipment_id` | Matériel du même projet et du même module |
| `resolved_at`, `resolution_notes` | `resolved_at` est renseigné automatiquement à la résolution et effacé à la réouverture |
| `images` | Liste de chaînes ; l’API ne reçoit pas de fichier |

### Événement et équipe

| Ressource | Champs |
| --- | --- |
| Événement | `title` **requis** ; `startDate`, `endDate`, `venue`, `stage`, `checklistProgress`, `equipmentIds`, `teamMembers` ; `status` : `planning` (défaut), `setup`, `running`, `strike`, `completed` |
| Membre d’équipe | `name` et `email` **requis** ; `role`, `avatar`, `phone`, `permissions` |

### Modifications (`PATCH`)

| Ressource | Champ absent | Effacer une valeur |
| --- | --- | --- |
| Projet | Conservé | Sans objet : tous les champs sont requis |
| Matériel | Conservé | `""` pour `qr_code`, `location`, `zone`, `responsible_person`, `notes`, `available_from`, `available_to` ; `{"dmx_universe":null,"dmx_address":null}` pour le DMX |
| Incident | Conservé | `{"equipment_id":""}` détache le matériel ; `[]` vide `images` ; `""` vide `resolution_notes` |
| Événement, membre d’équipe | Conservé | `""` ou `[]` pour un champ facultatif |

- `null` équivaut à un champ absent, sauf pour `dmx_universe` et `dmx_address`. Un corps `{}` n’écrit rien, sauf pour un projet, dont `updated_at` change.
- Un `status` vide est ignoré pour le matériel et les événements, mais remet un incident à `open`.
- L’objet fusionné est validé en entier : changer seulement l’univers DMX peut entrer en conflit avec l’adresse enregistrée.

## Réponses et erreurs

Les lectures et mises à jour réussies renvoient généralement `200`, les créations `201` et les suppressions `204` sans corps. Les erreurs utilisent cette enveloppe, éventuellement enrichie d’un objet `fields` pour la validation des champs :

```json
{
  "error": {
    "code": "DMX_CONFLICT",
    "message": "Cette plage DMX chevauche un équipement existant."
  }
}
```

| Statut HTTP | Interprétation habituelle |
| --- | --- |
| `400` | Corps invalide ou règle de validation non respectée. |
| `401` | Authentification absente, token invalide, session expirée ou révoquée. |
| `403` | Droits insuffisants, module inactif ou email non vérifié. |
| `404` | Route inconnue, ressource introuvable ou masquée parce qu’elle appartient à un autre théâtre. |
| `405` | Méthode non autorisée pour cette route. |
| `409` | Email ou nom déjà utilisé, invitation déjà acceptée, conflit de révision CouchDB ou chevauchement DMX. |
| `413` | Corps de requête trop volumineux. |
| `429` | Limite de requêtes atteinte ou compte temporairement verrouillé. |
| `500` | Erreur interne lors du traitement. |
| `503` | Vérification des sessions/autorisations ou envoi d’emails indisponible, ou CouchDB indisponible sur la route de disponibilité. |

### Codes d’erreur

| Code | Statut | Origine |
| --- | --- | --- |
| `VALIDATION_ERROR` | `400` | Corps ou champ invalide |
| `INVALID_VERIFICATION_TOKEN` | `400` | Lien de vérification invalide ou expiré |
| `INVALID_INVITATION_TOKEN` | `400` | Invitation invalide, expirée ou déjà utilisée |
| `INVALID_RESET_TOKEN` | `400` | Lien de réinitialisation invalide, expiré ou déjà utilisé |
| `INVALID_CURRENT_PASSWORD` | `400` | Mot de passe actuel incorrect |
| `REQUEST_ERROR` | `4xx` | Autre requête refusée avant d’atteindre une route |
| `UNAUTHORIZED` | `401` | Token absent, invalide, expiré ou session révoquée |
| `INVALID_CREDENTIALS` | `401` | Email ou mot de passe incorrect |
| `INVALID_REFRESH_TOKEN` | `401` | Refresh token invalide, expiré ou déjà utilisé |
| `FORBIDDEN` | `403` | Rôle insuffisant, module non attribué ou autre théâtre |
| `MODULE_INACTIVE` | `403` | Écriture sur un module désactivé dans le projet ou dans le théâtre |
| `ACCOUNT_DISABLED` | `403` | Compte désactivé par un RG |
| `EMAIL_NOT_VERIFIED` | `403` | Email à confirmer avant connexion |
| `NOT_FOUND` | `404` | Route ou ressource absente, ou hors du périmètre |
| `METHOD_NOT_ALLOWED` | `405` | Méthode non autorisée pour cette route |
| `EMAIL_ALREADY_EXISTS` | `409` | Compte déjà créé avec cet email |
| `DUPLICATE_NAME` | `409` | Nom de matériel déjà utilisé dans le module |
| `PROJECT_NOT_EMPTY` | `409` | Suppression d’un projet qui contient encore du matériel ou des incidents |
| `DMX_CONFLICT` | `409` | Plage DMX déjà occupée |
| `INVITATION_NOT_PENDING` | `409` | Renvoi demandé pour un compte déjà activé ou désactivé |
| `LAST_RG` | `409` | Le dernier RG actif du théâtre perdrait son accès |
| `SELF_DEACTIVATION` | `409` | Un RG tente de désactiver son propre compte |
| `CONFLICT` | `409` | Projet, matériel, incident, événement, membre d’équipe ou compte modifié entre-temps ; relire puis réessayer |
| `PAYLOAD_TOO_LARGE` | `413` | Corps de plus de 2 Mio |
| `RATE_LIMIT_EXCEEDED` | `429` | Trop de requêtes, ou invitation renvoyée trop tôt |
| `ACCOUNT_LOCKED` | `429` | 5 échecs de mot de passe ; compte bloqué 15 minutes |
| `INTERNAL_ERROR` | `500` | Erreur interne, sans détail exposé |
| `AUTH_UNAVAILABLE` | `503` | Session ou utilisateur impossible à vérifier |
| `EMAIL_UNAVAILABLE` | `503` | Envoi d’emails non configuré ou en échec |

## Authentification et fonctionnement hors ligne

### Création d’un compte

| Voie | Quand | Théâtre, rôle et modules |
| --- | --- | --- |
| Premier RG | Au démarrage, avec `BOOTSTRAP_ADMIN_*`, si aucun RG n’existe | `DEFAULT_THEATRE_ID`, `rg` |
| Invitation | `POST /api/users` par un RG | Théâtre du RG, rôle et modules choisis par le RG |
| Inscription publique | `POST /api/auth/register`, si `ALLOW_PUBLIC_REGISTRATION` | `DEFAULT_THEATRE_ID`, `plateau` |

Une invitation est valable 72 heures et ne sert qu’une fois. Le RG ne connaît jamais le mot de passe, et le compte ne peut pas se connecter avant l’acceptation. Si l’envoi échoue, le compte reste en attente : utiliser `POST /api/users/:id/invitation`.

### Mot de passe oublié

`forgot-password` envoie un lien valable 30 minutes, au plus un par minute et par compte. La recherche et l’envoi se font en arrière-plan. `reset-password` change le mot de passe, lève le verrouillage, valide l’email et révoque toutes les sessions ; l’utilisateur se reconnecte ensuite. Les autorisations hors ligne déjà délivrées restent valables jusqu’à leur expiration.

### Désactivation et dernier RG

Désactiver un compte ferme tous ses accès en ligne et révoque ses sessions, sans effacer ses données ; le réactiver ne rouvre pas les anciennes sessions. Un théâtre garde toujours un RG actif : retirer ce rôle au dernier, ou le désactiver, est refusé.

### Cycle d’une session

1. Une personne invitée obtient sa première session en choisissant son mot de passe ; les autres comptes passent par l’inscription ou la connexion.
2. Lorsque la vérification d’email est activée, l’inscription publique demande cette vérification avant de permettre la connexion. Un lien à usage unique est envoyé par SMTP ; la validation du token crée une première session.
3. La connexion renvoie un **access token de 15 minutes** et un **refresh token de 30 jours**.
4. `/api/auth/refresh` remplace le refresh token par un nouveau. La réutilisation d’un ancien refresh token révoque la famille de session concernée.
5. `/api/auth/logout` révoque une session ; `/api/auth/logout-all` révoque toutes les sessions de l’utilisateur.

Le middleware relit la session et l’utilisateur dans CouchDB. Une révocation ou un changement de droits prend donc effet sur les requêtes protégées suivantes. Les mots de passe sont hachés avec bcrypt ; les refresh tokens et les tokens envoyés par email sont stockés sous forme de hash.

L’application cliente doit conserver ses refresh tokens dans le stockage sécurisé de sa plateforme et ses access tokens en mémoire. Le guide [Authentification](docs/authentication.md) détaille les flux, le stockage et les propriétés de sécurité.

### Autorisations locales

`POST /api/auth/offline-grants` délivre une autorisation Ed25519 liée à un utilisateur, un théâtre, un appareil et ses modules, valable au maximum sept jours. Le client peut la vérifier sans contacter l’API grâce aux clés de `/.well-known/jwks.json`.

Cette autorisation permet au client de contrôler l’accès à sa base locale. Elle n’est pas acceptée comme access token par l’API et ne donne pas un accès administrateur à CouchDB. Un appareil déconnecté conserve son autorisation déjà téléchargée jusqu’à son expiration ; une révocation ne peut lui être transmise qu’à la reconnexion.

**La réplication distante PouchDB ↔ CouchDB n’est pas encore disponible.** Elle nécessite un accès client dédié, filtré par théâtre/projet et excluant les données d’identité, sessions et audits d’authentification.

## Sécurité

| Protection | Mise en œuvre |
| --- | --- |
| Mots de passe | bcrypt coût 12 ; 12 à 72 octets avec minuscule, majuscule, chiffre et caractère spécial |
| Access token | JWT HS256 de 15 minutes, émetteur et audience vérifiés |
| Refresh token | 30 jours, à usage unique, stocké sous forme de hash SHA-256 ; un rejeu révoque la session |
| Verrouillage | 15 minutes après 5 échecs de connexion ou de changement de mot de passe |
| Limite `register` | 10 requêtes par minute et par IP |
| Liens envoyés par email | Usage unique ; vérification 24 h, invitation 72 h, réinitialisation 30 min ; token placé dans le fragment de l’URL |
| Limite `login`, `refresh`, `verify-email`, `resend-verification`, `accept-invitation`, `forgot-password`, `reset-password` | 5 requêtes par minute et par IP, quota commun à ces routes |
| Limite des invitations | 20 requêtes par minute et par RG ; un renvoi par minute et par compte |
| Limite `change-password` | 5 requêtes par minute et par utilisateur |
| Taille des corps | 16 Kio sur les routes de comptes et d’administration des utilisateurs, 2 Mio ailleurs |
| Délais HTTP | Lecture 15 s, écriture 30 s, inactivité 60 s |
| En-têtes | `X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security` ; Caddy ajoute `Referrer-Policy` |
| CORS | Origines de `CORS_ORIGINS` ; méthodes `GET`, `POST`, `PATCH`, `DELETE`, `OPTIONS` |
| Réseau | TLS 1.3 par Caddy ; CouchDB sur un réseau Docker interne |
| Conteneur backend | Utilisateur non root, système de fichiers en lecture seule, `no-new-privileges` |

- L’adresse IP du client est lue dans `X-Forwarded-For` : ne pas exposer le backend sans un proxy de confiance comme Caddy, sinon la limite de requêtes peut être contournée.
- Les compteurs de limite sont en mémoire : ils repartent à zéro au redémarrage et ne sont pas partagés entre plusieurs instances.
- Les réponses ne contiennent jamais de détail interne. Les mots de passe et les tokens ne sont pas journalisés.

## Audit

Les actions sensibles créent un document `audit::<uuid>` avec l’action, l’auteur, son rôle, la cible, le théâtre, la date et, selon l’action, des détails.

| Domaine | Actions | Base |
| --- | --- | --- |
| Comptes | `USER_REGISTERED`, `USER_INVITED`, `INVITATION_RESENT`, `INVITATION_ACCEPTED`, `EMAIL_VERIFIED`, `PASSWORD_RESET_REQUESTED`, `PASSWORD_RESET`, `PASSWORD_CHANGED`, `LOGIN_SUCCEEDED`, `LOGIN_FAILED` | `COUCHDB_AUTH_DB` |
| Sessions et appareils | `SESSION_REFRESHED`, `SESSION_REVOKED`, `ALL_SESSIONS_REVOKED`, `OFFLINE_GRANT_ISSUED`, `DEVICE_REVOKED` | `COUCHDB_AUTH_DB` |
| Droits | `ROLE_CHANGED`, `USER_MODULES_UPDATED`, `USER_DEACTIVATED`, `USER_REACTIVATED` | `COUCHDB_AUTH_DB` |
| Modules | `MODULE_TOGGLED` | `COUCHDB_DB` |
| Projets | `PROJECT_CREATED`, `PROJECT_UPDATED`, `PROJECT_DELETED` | `COUCHDB_DB` |
| Matériel | `EQUIPMENT_CREATED`, `MATERIAL_UPDATED`, `EQUIPMENT_DELETED` | `COUCHDB_DB` |
| Incidents | `INCIDENT_REPORTED`, `INCIDENT_UPDATED`, `INCIDENT_DELETED` | `COUCHDB_DB` |
| Événements et équipe | `EVENT_CREATED`, `EVENT_UPDATED`, `EVENT_DELETED`, `MEMBER_CREATED`, `MEMBER_UPDATED`, `MEMBER_DELETED` | `COUCHDB_DB` |

L’écriture est faite au mieux : un échec d’audit ne bloque pas l’opération. Aucune route ne permet de lire l’audit.

## Configuration

[.env.example](.env.example) fournit les valeurs de développement ; [.env.production.example](.env.production.example) décrit la configuration de production. Les valeurs par défaut ci-dessous sont celles du serveur, sauf indication contraire.

### Base de données et identité

| Variable | Valeur par défaut / contrainte | Usage |
| --- | --- | --- |
| `COUCHDB_URL` | Requise | URL de CouchDB ; `http://localhost:5984` depuis la machine hôte, `http://couchdb:5984` dans Compose. |
| `COUCHDB_DB` | Requise | Base des données métier. |
| `COUCHDB_AUTH_DB` | `stageops_auth` | Base des utilisateurs, sessions, appareils et audits d’authentification. |
| `COUCHDB_USER`, `COUCHDB_PASSWORD` | Requis | Identifiants CouchDB utilisés par le backend. |
| `JWT_SECRET` | Requis, au moins 32 caractères | Signature des access tokens HS256. |
| `USER_ID_SECRET` | Requis, au moins 32 caractères | Secret HMAC distinct pour les identifiants utilisateurs. |
| `JWT_ISSUER` | `stageops-api` | Émetteur attendu des JWT. |
| `JWT_AUDIENCE` | `stageops-clients` | Audience attendue des access tokens. |
| `DEFAULT_THEATRE_ID` | Requis | Théâtre de l’inscription publique, du bootstrap et des données historiques migrées. |
| `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD` | Facultatifs, à fournir ensemble | Création initiale du premier RG. Retirer ces valeurs après l’initialisation de production. |

Conserver `USER_ID_SECRET` stable pour une base existante : il intervient dans la construction des identifiants. Le changement des secrets et du théâtre d’une instance existante doit être préparé comme une opération de migration.

### Inscription, emails et appareils

| Variable | Valeur par défaut / contrainte | Usage |
| --- | --- | --- |
| `ALLOW_PUBLIC_REGISTRATION` | `true` dans le serveur ; `false` dans Compose de production | Active l’inscription publique dans le théâtre par défaut. |
| `AUTH_REQUIRE_EMAIL_VERIFICATION` | `true` ; `false` dans l’exemple local | Exige la vérification de l’email. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM` | Requis si la vérification, les invitations ou la réinitialisation sont activées | Serveur, port et expéditeur ; port `587` dans les exemples. |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | Facultatifs | Identifiants SMTP. |
| `SMTP_IMPLICIT_TLS` | `false` | Utilise STARTTLS par défaut ; `true` sélectionne TLS dès la connexion. |
| `AUTH_VERIFICATION_URL` | Requise lorsque la vérification est activée | URL cliente utilisée pour construire le lien de confirmation. |
| `AUTH_INVITATION_URL` | Vide : invitations désactivées ; requise par le Compose de production | Page HTTPS où une personne invitée choisit son mot de passe. |
| `AUTH_PASSWORD_RESET_URL` | Vide : réinitialisation désactivée ; requise par le Compose de production | Page HTTPS où choisir un nouveau mot de passe. |
| `OFFLINE_SIGNING_KEY` | Requise | Graine Ed25519 de 32 octets encodée en base64. |
| `OFFLINE_KEY_ID` | `offline-2026-01` | Identifiant public de la clé de signature. |
| `OFFLINE_AUDIENCE` | `stageops-offline` | Audience des autorisations locales. |

### Serveur HTTP et conteneurs

| Variable | Valeur par défaut / contrainte | Usage |
| --- | --- | --- |
| `APP_PORT` | `3000` | Port HTTP ; le Compose de production fixe cette valeur à `3000`. |
| `CORS_ORIGINS` | `http://localhost:8080` dans le serveur | Origines clientes autorisées, séparées par des virgules. |
| `TLS_CERT`, `TLS_KEY` | Facultatifs, à fournir ensemble | TLS directement dans Fiber ; en production, Caddy termine HTTPS. |
| `COUCHDB_STARTUP_ATTEMPTS` | `60` | Nombre d’essais de l’entrypoint, espacés de deux secondes, pour attendre CouchDB. |
| `API_DOMAIN` | Requis par le Compose de production | Domaine public de l’API pour Caddy. |
| `BACKEND_CPUS`, `BACKEND_MEMORY` | `1.0`, `512m` | Limites du conteneur backend en production. |
| `COUCHDB_CPUS`, `COUCHDB_MEMORY` | `1.0`, `1g` | Limites du conteneur CouchDB en production. |

## Tests et intégration continue

### Vérifications locales

Avec Go installé :

```bash
go test ./...
go vet ./...
go test -race ./...
```

Les tests unitaires utilisent des doubles de test ou des serveurs HTTP locaux et ne nécessitent pas d’instance CouchDB. Le détecteur de courses nécessite une chaîne de compilation C compatible.

```bash
# Un seul domaine, avec le détail et la couverture.
go test -v -cover ./internal/equipment

# Formatage et vulnérabilités, comme dans la CI.
gofmt -l $(git ls-files '*.go')
go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
"$(go env GOPATH)/bin/govulncheck" ./...
```

Les tests sont placés à côté du code (`service_test.go`, `handler_test.go`, `repository_test.go`). Les repositories sont remplacés par des doubles dans les tests de service.

### Test d’intégration CouchDB

Avec CouchDB local démarré et les variables de `.env` chargées :

```bash
set -a
. ./.env
set +a

COUCHDB_TEST_URL=http://localhost:5984 \
COUCHDB_TEST_USER="$COUCHDB_USER" \
COUCHDB_TEST_PASSWORD="$COUCHDB_PASSWORD" \
  go test -race -tags=integration ./internal/auth
```

Ces tests créent puis suppriment des bases temporaires. Ils vérifient notamment les inscriptions concurrentes, la persistance des sessions, la rotation des refresh tokens, le rejeu, la déconnexion, l’acceptation unique d’une invitation et la révocation des sessions après une réinitialisation. Les identifiants fournis doivent permettre la création et la suppression de cette base de test.

### GitHub Actions

Le workflow [Backend checks](.github/workflows/backend.yml) s’exécute sur les pull requests et les pushes vers `main`, `feat/**`, `fix/**` et `chore/**`. Il contrôle :

- le formatage Go, les tests avec `-race` et `go vet` ;
- les vulnérabilités atteignables avec `govulncheck` ;
- la syntaxe des scripts shell et les configurations Compose/Caddy ;
- la construction des images de production ;
- le démarrage réel de CouchDB et du backend, puis le [parcours métier](.github/integration/test_business_flow.py) : connexion, droits, modules, projet, matériel, incident, sessions et vie du compte ;
- la migration des données historiques exécutée deux fois et les tests d’intégration CouchDB ;
- une sauvegarde, ses droits d’accès, puis la restauration des données d’origine.

## Déploiement et exploitation

### Première installation sur un VPS

Préparer un VPS Linux avec Docker Compose, un domaine pointant vers le serveur, un serveur SMTP et les ports 80/443 accessibles. La stack de production fournit Caddy, le backend sans privilèges root et CouchDB sur un réseau privé.

```bash
cp .env.production.example .env.production
chmod 600 .env.production
# Renseigner les domaines, les pages des emails, le théâtre, les secrets, SMTP et le premier RG.
sh ./deploy/deploy.sh
```

Le script refuse de déployer tant que des placeholders `replace-with` ou `example.com` subsistent dans le fichier. Il valide la configuration, construit les images et démarre les services. Caddy obtient et renouvelle le certificat HTTPS ; la configuration impose TLS 1.3.

Les fichiers d’environnement et les certificats sont exclus de Git. Les identifiants administrateur CouchDB restent réservés au backend.

### Santé et logs

```bash
docker compose --env-file .env.production -f docker-compose.prod.yml ps
docker compose --env-file .env.production -f docker-compose.prod.yml logs --tail=100 backend
curl --fail https://votre-domaine-api/api/health/ready
```

`live` vérifie le processus HTTP ; `ready` vérifie aussi CouchDB et répond `503` si la base est indisponible. Les logs HTTP incluent un identifiant de requête (`request_id`) pour faciliter le diagnostic.

### Mises à jour et migration des données historiques

Une installation qui utilise encore les anciens documents sans `theatre_id` doit exécuter la migration **avant** le déploiement standard :

```bash
sh ./deploy/migrate-theatre.sh --confirm
```

La migration sauvegarde le volume, déplace les identités historiques vers la base d’authentification et affecte les documents concernés à `DEFAULT_THEATRE_ID`. Elle préserve l’état des modules et accepte une réexécution. Vérifier le théâtre cible avant de confirmer ; en cas d’échec, le backend reste arrêté jusqu’à résolution ou restauration.

Pour les mises à jour suivantes sur une base déjà migrée :

```bash
git pull --ff-only
sh ./deploy/deploy.sh
```

### Sauvegarde et restauration

```bash
sh ./deploy/backup.sh

# Remplace les données courantes : utiliser une archive et un environnement vérifiés.
sh ./deploy/restore.sh /chemin/absolu/vers/la-sauvegarde.tar.gz --confirm
```

La sauvegarde arrête brièvement le backend et CouchDB pour archiver le volume `stageops_couchdb_data`, qui contient les deux bases. Les archives sont écrites dans `backups/`, lisibles par leur seul propriétaire, et ne sont pas chiffrées. Une archive n’apparaît sous son nom définitif qu’une fois complète. Prévoir un stockage extérieur au VPS et tester la restauration sur un environnement séparé.

Les scripts utilisent `.env.production` par défaut ; `ENV_FILE` permet de fournir un autre fichier. `BACKUP_DIR` permet de changer le répertoire des archives.

La procédure détaillée, les prérequis du VPS et les mécanismes de restauration sont décrits dans le [guide de déploiement](docs/vps-deployment.md).

## Dépannage

| Symptôme | Vérification à effectuer |
| --- | --- |
| Variable obligatoire manquante au démarrage | Compléter le fichier d’environnement ; avec Go natif, le charger explicitement dans le terminal. |
| `configuring offline grants` | Vérifier que `OFFLINE_SIGNING_KEY` contient exactement une graine de 32 octets encodée en base64, et non le placeholder. |
| Le backend attend CouchDB | Vérifier les logs CouchDB, l’URL et ses identifiants. Dans Docker, `localhost` désigne le conteneur courant : utiliser le nom du service `couchdb`. |
| `/api/health/ready` répond `503` | Le processus HTTP fonctionne mais ne parvient pas à joindre CouchDB. |
| Inscription introuvable | Vérifier `ALLOW_PUBLIC_REGISTRATION`. La route n’est pas enregistrée lorsque cette option vaut `false`. |
| Impossible de créer un projet après inscription | Le compte créé est `plateau`. Utiliser le RG initial pour gérer les projets et les droits. |
| `EMAIL_NOT_VERIFIED` | Confirmer l’email ; en développement uniquement, `.env.example` désactive cette exigence. |
| `EMAIL_UNAVAILABLE` | Renseigner `AUTH_INVITATION_URL` ou `AUTH_PASSWORD_RESET_URL` et SMTP ; sinon, chercher l’échec d’envoi dans les logs du backend. |
| Invitation non reçue | Corriger SMTP, puis `POST /api/users/:id/invitation` ; l’identifiant est dans `GET /api/users`. |
| Aucun email de réinitialisation | Vérifier que le compte est activé, attendre une minute entre deux demandes et consulter les logs : un échec d’envoi n’est pas signalé au client. |
| `MODULE_INACTIVE` ou `403` sur du matériel | Vérifier les modules attribués au compte, `modules_config` dans le projet et `GET /api/modules/` pour le théâtre. |
| `PROJECT_NOT_EMPTY` | Supprimer d’abord le matériel et les incidents, en réactivant si besoin les modules désactivés. |
| `404` sur une ressource existante | Vérifier l’identifiant utilisé et le théâtre du compte connecté. |
| `401` après une déconnexion ou à expiration | Utiliser les tokens d’une session valide ; un refresh token consommé ne doit pas être réutilisé. |
| `429` lors des essais d’authentification | Attendre la fin de la fenêtre de limitation ou du verrouillage du compte. |
| Erreur CORS dans le navigateur | Renseigner l’origine exacte du frontend dans `CORS_ORIGINS`, puis redémarrer le backend. |

## Limites connues et travaux restants

### Comportements à connaître

| Sujet | Comportement actuel |
| --- | --- |
| Unicité du nom et conflit DMX | Garantis pour une seule instance de l’API ; plusieurs instances demanderaient un verrou partagé |
| `/api/modules/` | Réglable seulement pour les modules créés au démarrage dans `DEFAULT_THEATRE_ID` |
| Suppression d’un projet | Du matériel créé exactement au même moment peut échapper au contrôle ; pas d’archivage |
| Comptes | Désactivation sans suppression définitive ; le contrôle du dernier RG vaut pour une seule instance de l’API |

### Fonctionnalités non disponibles

- réplication PouchDB ↔ CouchDB ([contrat proposé](docs/adr/0002-offline-sync-contract.md)) ;
- notifications temps réel ;
- export CSV ou PDF côté serveur ;
- envoi de photos d’incident ;
- suivi de durée de vie du matériel (RUL) ;
- lecture de l’audit par l’API.

Les issues du projet sont suivies dans le dépôt [StageOps](https://github.com/StageOps-EIP/StageOps/issues).

## Documentation et contribution

| Document | Contenu |
| --- | --- |
| [Authentification](docs/authentication.md) | Invitations, mot de passe oublié, sessions, vérification d’email, stockage client, appareils et autorisations hors ligne. |
| [Modèle de données](docs/domain-model.md) | Projet, matériel, incidents et règles de statut. |
| [Déploiement VPS](docs/vps-deployment.md) | Configuration de production, migration, sauvegarde et restauration. |
| [Décision d’architecture](docs/adr/0001-go-fiber-pouchdb-couchdb.md) | Choix Go Fiber et PouchDB/CouchDB. |
| [Contrat de synchronisation](docs/adr/0002-offline-sync-contract.md) | Proposition pour les incidents hors ligne. |
| [Mapping RNCP Bloc 2](docs/rncp-block-2.md) | Correspondance entre les réalisations backend et les compétences documentées. |

| Autre dépôt | Rôle |
| --- | --- |
| [StageOps](https://github.com/StageOps-EIP/StageOps) | Issues, jalons et [wiki](https://github.com/StageOps-EIP/StageOps/wiki) du projet. |
| [StageOps-web-app](https://github.com/StageOps-EIP/StageOps-web-app) | Application Web. |
| [StageOps-mobile-app](https://github.com/StageOps-EIP/StageOps-mobile-app) | Application mobile. |

Pour contribuer :

1. Créer une branche `feat/<sujet>`, `fix/<sujet>` ou `chore/<sujet>` depuis `main` à jour ; une issue par branche.
2. Respecter la séparation entre traitement HTTP, règles métier et persistance. Propager le contexte du théâtre lors des accès aux données.
3. Ajouter ou adapter les tests qui démontrent le comportement modifié et mettre à jour la documentation concernée.
4. Formater les fichiers Go modifiés avec `gofmt` et exécuter les vérifications locales.
5. Ouvrir une pull request décrivant le changement et les vérifications réalisées. Utiliser des commits Conventional Commits, par exemple `feat(projects): add project validation`.

### Ajouter un domaine métier

1. Créer `internal/<domaine>/` avec `models.go`, `repository.go`, `service.go` et `handler.go`.
2. Dans le repository, lire le théâtre avec `tenant.RequireTheatreID` et filtrer toutes les lectures.
3. Ajouter la vue `by_theatre` dans `entrypoint.sh`.
4. Déclarer les routes et leurs contrôles d’accès dans `cmd/server/main.go`.
5. Tester le cas nominal, la validation, les erreurs et l’accès depuis un autre théâtre.
6. Mettre à jour ce README et `docs/domain-model.md`.

## Statut du projet

StageOps est un **projet académique EIP**. Ce dépôt contient le backend ; les interfaces clientes et leur stockage local sont développés séparément.

Aucune licence de diffusion n’est actuellement définie par un fichier de licence dans ce dépôt.
