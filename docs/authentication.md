# Sécurité et authentification

Le backend Go Fiber est l'autorité d'identité de StageOps. Les documents d'identité, sessions, appareils et audits d'authentification sont stockés dans `COUCHDB_AUTH_DB`. Les données opérationnelles restent dans `COUCHDB_DB` et sont isolées par `theatre_id`.

## Flux principal

```mermaid
sequenceDiagram
    participant Client as Web ou mobile
    participant API as API Go Fiber
    participant AuthDB as CouchDB Auth
    participant SMTP as Serveur SMTP

    Client->>API: POST /api/auth/register
    API->>AuthDB: utilisateur + hash bcrypt + hash de vérification
    API->>SMTP: lien de vérification à usage unique
    API-->>Client: verification_required
    Client->>API: POST /api/auth/verify-email
    API->>AuthDB: consomme le token et crée une session
    API-->>Client: access_token + refresh_token
    Client->>API: requête avec access_token
    API->>AuthDB: contrôle session + utilisateur courant
    API-->>Client: ressource du même théâtre
    Client->>API: POST /api/auth/refresh
    API->>AuthDB: rotation atomique du refresh token
    API-->>Client: nouvelle paire de tokens
```

## Propriétés de sécurité

- Les mots de passe sont hachés avec bcrypt, coût 12, et ne sont jamais journalisés.
- La politique impose 12 à 72 octets, avec minuscule, majuscule, chiffre et caractère spécial.
- L'identifiant CouchDB d'un utilisateur est un HMAC de l'email avec `USER_ID_SECRET`; l'email n'apparaît pas dans `_id`.
- Les access tokens HS256 durent 15 minutes et portent `iss`, `aud`, `sub`, `jti`, `token_type` et `theatre_id`.
- Les refresh tokens durent 30 jours, sont aléatoires, rotatifs et stockés uniquement sous forme de hash SHA-256.
- La réutilisation de n'importe quel ancien refresh token révoque sa famille de session.
- `logout` révoque une session; `logout-all` révoque toutes les sessions de l'utilisateur.
- Le middleware relit la session et l'utilisateur dans CouchDB : une session révoquée ou un rôle modifié prend effet immédiatement.
- Les tokens de vérification email sont à usage unique, hachés et valables 24 heures.
- Les réponses de renvoi d'email ne révèlent pas l'existence d'un compte.
- Les requêtes JSON d'authentification sont limitées à 16 Kio et refusent les champs inconnus.
- Les échanges publics sont terminés par Caddy avec TLS 1.3 exclusivement.

## Création de comptes par le régisseur général

1. Le RG appelle `POST /api/users` avec `email`, `role` et, si besoin, `assigned_modules`. Sans ce champ, un technicien reçoit le module de son rôle et un `rg` n'en reçoit aucun.
2. Le compte est créé dans le théâtre du RG, sans mot de passe, et un lien à usage unique valable 72 heures est envoyé à l'adresse indiquée.
3. La personne invitée choisit son mot de passe avec `POST /api/auth/accept-invitation` (`token`, `password`). Son email est alors considéré comme vérifié et une première session est ouverte.

Tant que l'invitation n'est pas acceptée, la connexion est refusée et `GET /api/users` renvoie `invitation_pending: true`. `POST /api/users/:id/invitation` envoie un nouveau lien et invalide le précédent. Le RG ne connaît jamais le mot de passe.

| Code | Statut | Cas |
|---|---|---|
| `EMAIL_ALREADY_EXISTS` | 409 | un compte utilise déjà cet email |
| `INVALID_INVITATION_TOKEN` | 400 | lien invalide, expiré ou déjà utilisé |
| `INVITATION_NOT_PENDING` | 409 | renvoi demandé pour un compte déjà activé |
| `CONFLICT` | 409 | compte modifié par une autre requête |
| `EMAIL_UNAVAILABLE` | 503 | envoi non configuré ou en échec |

Si l'envoi échoue après la création, le compte reste en attente : utiliser le renvoi. Sans `AUTH_INVITATION_URL`, aucun compte n'est créé par cette route. L'inscription publique est indépendante et peut rester désactivée. Le lien porte l'identifiant opaque du compte et un secret aléatoire dont seul le hash est stocké.

## Réinitialisation du mot de passe

1. `POST /api/auth/forgot-password` (`email`) répond toujours `202`, que le compte existe ou non. La recherche et l'envoi se font en arrière-plan ; un échec est seulement journalisé côté serveur.
2. Un lien à usage unique valable 30 minutes est envoyé. Un même compte ne reçoit pas plus d'un lien par minute, et un nouveau lien remplace le précédent.
3. `POST /api/auth/reset-password` (`token`, `password`) répond `204`. Le mot de passe est remplacé, le verrouillage levé, l'email considéré comme vérifié et toutes les sessions révoquées. L'utilisateur se reconnecte ensuite.

Un compte invité qui n'a pas encore choisi de mot de passe doit utiliser son invitation. Les autorisations hors ligne déjà délivrées restent valables jusqu'à leur expiration ; révoquer les appareils concernés si le compte a été compromis.

| Code | Statut | Cas |
|---|---|---|
| `INVALID_RESET_TOKEN` | 400 | lien invalide, expiré ou déjà utilisé |
| `VALIDATION_ERROR` | 400 | email ou mot de passe invalide ; le lien reste utilisable |
| `EMAIL_UNAVAILABLE` | 503 | `AUTH_PASSWORD_RESET_URL` non configurée |

## Vie d'un compte

### Désactivation

`PATCH /api/users/:id/status` (RG, `{"active": false}`) ferme l'accès d'un compte de son théâtre sans l'effacer : sessions révoquées, connexion, renouvellement, invitation, vérification d'email et réinitialisation refusés. `{"active": true}` le rouvre ; les anciennes sessions restent révoquées. `GET /api/users` renvoie `disabled_at`.

- Un compte désactivé reçoit `403 ACCOUNT_DISABLED` à la connexion, seulement si le mot de passe est juste.
- Un RG ne peut pas désactiver son propre compte (`409 SELF_DEACTIVATION`).
- Les autorisations hors ligne déjà délivrées restent valables jusqu'à leur expiration.

### Dernier régisseur général

Un théâtre garde toujours un RG actif : retirer ce rôle au dernier, ou le désactiver, renvoie `409 LAST_RG`. Un compte désactivé, invité ou dont l'email reste à vérifier ne compte pas. Le contrôle tient pour des demandes simultanées sur une seule instance de l'API.

### Changement de mot de passe

`POST /api/auth/change-password` (connecté, `current_password`, `new_password`) révoque toutes les sessions, annule un éventuel lien de réinitialisation et renvoie une nouvelle paire de tokens. Un mot de passe actuel incorrect renvoie `400 INVALID_CURRENT_PASSWORD` et compte comme un échec de connexion.

### Limites

| Route | Limite |
|---|---|
| `POST /api/users` et `POST /api/users/:id/invitation` | 20 requêtes par minute et par RG, quota commun |
| `POST /api/users/:id/invitation` | un envoi par minute et par compte |
| `POST /api/auth/change-password` | 5 requêtes par minute et par utilisateur |

## Autorisation hors-ligne

Après une connexion en ligne réussie, un client authentifié peut enregistrer un appareil via `POST /api/auth/offline-grants`. L'API renvoie une autorisation signée Ed25519, valable au maximum sept jours, contenant l'utilisateur, le théâtre, le rôle, les modules et l'appareil.

La clé publique est disponible sur `GET /.well-known/jwks.json`. Une application peut donc vérifier localement l'autorisation sans embarquer de secret serveur. Un grant offline n'est jamais accepté comme access token par l'API en ligne.

Une révocation d'appareil empêche son usage en ligne et la délivrance de nouvelles autorisations. Un appareil réellement déconnecté ne peut pas recevoir cette révocation : son grant déjà téléchargé reste valable jusqu'à son expiration. Les clients doivent supprimer les données locales à l'expiration ou lors d'une révocation reçue après reconnexion.

L'autorisation offline permet l'ouverture contrôlée de la base PouchDB locale. Elle ne donne pas un accès direct au compte administrateur CouchDB. La réplication distante doit passer par un mécanisme de synchronisation dédié et filtré par théâtre; les bases d'authentification et d'audit ne doivent jamais être répliquées vers les clients.

## Routes

| Méthode | Route | Accès | Résultat |
|---|---|---|---|
| `POST` | `/api/auth/register` | public si activé | compte en attente de vérification |
| `POST` | `/api/auth/verify-email` | public, limité | première paire de tokens |
| `POST` | `/api/auth/resend-verification` | public, limité | réponse générique |
| `POST` | `/api/auth/accept-invitation` | public, limité | mot de passe choisi et première paire de tokens |
| `POST` | `/api/auth/forgot-password` | public, limité | réponse générique |
| `POST` | `/api/auth/reset-password` | public, limité | mot de passe remplacé, sessions révoquées |
| `POST` | `/api/auth/change-password` | access token | mot de passe remplacé et nouvelle paire de tokens |
| `POST` | `/api/users` | RG | compte invité |
| `PATCH` | `/api/users/:id/status` | RG | compte désactivé ou réactivé |
| `POST` | `/api/users/:id/invitation` | RG | nouveau lien d'invitation |
| `POST` | `/api/auth/login` | public, limité | paire access/refresh |
| `POST` | `/api/auth/refresh` | refresh token | paire renouvelée |
| `POST` | `/api/auth/logout` | refresh token | révocation d'une session |
| `POST` | `/api/auth/logout-all` | access token | révocation de toutes les sessions |
| `GET` | `/api/auth/me` | access token | utilisateur courant |
| `GET` | `/api/auth/devices` | access token | appareils du compte |
| `POST` | `/api/auth/offline-grants` | access token | grant offline et appareil |
| `DELETE` | `/api/auth/devices/:id` | access token | révocation d'un appareil |
| `GET` | `/.well-known/jwks.json` | public | clé Ed25519 publique |

## Compatibilité avec le Web actuel

Les réponses de connexion et d’inscription qui ouvrent une session incluent
temporairement `token` comme alias de `access_token`. Les nouveaux clients
doivent lire `access_token` et `refresh_token`. Retirer cet alias après la
migration des clients.

Lorsque l’inscription renvoie `{"status":"verification_required"}`, le client
affiche l’étape de vérification sans appeler `/api/auth/me`. La validation du
lien utilise `POST /api/auth/verify-email` avec le champ `token` et renvoie
la paire canonique `access_token` / `refresh_token`.

## Persistance côté client

Le client doit conserver le refresh token dans le stockage sécurisé de la plateforme, jamais dans une base PouchDB répliquée ni dans `localStorage` sur le web. Au redémarrage, il appelle `/api/auth/refresh`. L'access token reste en mémoire. Le grant offline et la clé publique JWKS peuvent être conservés avec les métadonnées de la base locale.

## Audit

Les créations de compte, succès et échecs de connexion, validations d'email, rotations et révocations de session, créations de grants et révocations d'appareil produisent des entrées d'audit rattachées au théâtre. Aucun mot de passe, email brut, access token, refresh token ou token de vérification n'est écrit dans ces événements.
