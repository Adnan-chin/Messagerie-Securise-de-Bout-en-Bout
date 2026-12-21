# MessagerieE2E (Secureline) — Guide technique : serveur et client

*Rapport réaligné sur l'archive `Messagerie-Securise-de-Bout-en-Bout.zip` (analysée le 19–20 novembre 2026). Tout ce qui suit décrit `server/src/`, `client/`, `docker-compose.yml`, `scripts/` et `.env.example` tels qu'ils sont dans l'archive. Les chiffres de tests, de lint et de build proviennent d'exécutions réelles (section 16). Mise à jour du 28 novembre 2026 : haute disponibilité (Redis), conteneurs renommés, deux ports client, `key_version` exploité, lint à zéro erreur, et nouvelles sections 20 à 24 (modèle de menace, séquences, arbre HKDF, comparaison avec Signal, limites).*

> **Nommage.** `ecc_db`, `ecc_server` et `ecc_client` sont les noms des **conteneurs** (plus `ecc_redis` et `ecc_server_2` pour la haute disponibilité, §13). `app_ecc` est le **rôle** PostgreSQL avec lequel le serveur se connecte. `app_db` est la base. Aucun conteneur ne porte le nom du rôle : la plupart des erreurs de connexion rencontrées jusqu'ici venaient de cette confusion (l'ancien conteneur s'appelait `ecc_app`, trop proche de `app_ecc`).

Lire les sections 1 à 3 d'abord ; le reste sert de référence. La section 17 liste les écarts entre l'ancienne version du rapport et le projet, et la section 18 l'état des incohérences repérées dans l'archive. Les sections 20 à 24 (modèle de menace, diagrammes de séquence, arbre HKDF, comparaison avec Signal, limites) répondent aux exigences du guide du cours.

---

## Table des matières

**Partie A : serveur** — 1 Rôle du serveur · 2 Carte des dossiers · 3 Vie d'une requête · 4 Base de données · 5 Rôles PostgreSQL · 6 Authentification · 7 E-mail de récupération et codes à usage unique · 8 Annuaire `/users` · 9 Boîte aux lettres `/messages` · 10 Passerelle WebSocket · 11 Sécurité transversale · 12 Configuration `.env` · 13 Déploiement Docker + Caddy (HTTPS) · 14 Exploitation et dépannage

**Partie B : client** — 15 Le client en détail

**Transversal** — 16 Tests et vérifications · 17 Écarts corrigés dans ce rapport · 18 Incohérences restantes dans l'archive · 19 Limites connues et suite · 20 Modèle de menace · 21 Diagrammes de séquence · 22 Arbre de dérivation HKDF · 23 Comparaison avec Signal · 24 Limites (synthèse)

---

# PARTIE A — SERVEUR

## 1. Ce que fait le serveur (et ce qu'il ne fait jamais)

Le serveur est un **relais et une boîte aux lettres** pour une messagerie chiffrée de bout en bout. Toute la cryptographie qui protège le contenu a lieu dans le navigateur. Le serveur :

- tient un **annuaire de clés publiques** (qui existe, quelles clés, public ou privé) ;
- **authentifie** les utilisateurs sans mot de passe, par défi-signature Ed25519, puis délivre des JWT post-quantiques (ML-DSA-65) ;
- **relaie** les trames de handshake, de rotation et de chat entre deux utilisateurs en ligne par WebSocket ;
- **stocke des chiffrés** pour les utilisateurs hors ligne et les supprime une fois livrés ;
- suit la **présence** (qui est en ligne), filtrée selon le caractère public ou privé du compte ;
- gère un **e-mail de récupération facultatif** : codes de confirmation et de récupération à usage unique, envoyés par SMTP (nouveau).

Le serveur ne voit **jamais** une clé privée, un message en clair, une clé de session ou un mot de passe. Si la base fuit, l'attaquant obtient des clés publiques, des noms d'utilisateur, des chiffrés, des métadonnées de temps et, pour les comptes qui l'ont renseignée, l'**adresse e-mail de récupération** (seule donnée personnelle, voir §4 et §19).

### Modèle de confiance

Le client ne doit **pas** faire confiance aveuglément au serveur. Un serveur malveillant pourrait substituer les clés d'un utilisateur. D'où :

- chaque bundle de clés est signé (`bundle_sig`) par la clé d'identité Ed25519 de l'utilisateur, et le client le vérifie ; **depuis l'audit §4.2, la signature est étiquetée et liée au nom d'utilisateur** (voir §6) ;
- les messages de handshake sont signés de bout en bout ; le serveur ne vérifie que leur **taille**, jamais leur contenu ;
- le client **épingle** (TOFU) la clé d'identité de chaque contact et affiche un **numéro de sécurité** de 60 chiffres pour détecter une substitution.

Le rôle du serveur est d'être **correct et robuste**, pas d'être cru sur la confidentialité.

### Architecture

```mermaid
flowchart LR
  subgraph Browser["Navigateur (React)"]
    C[Crypto : Ed25519, X25519, ML-KEM-768, XChaCha20-Poly1305]
  end
  subgraph Docker["docker compose (réseau backend)"]
    N["ecc_client : Caddy 2<br/>HTTPS automatique, sert le client compilé<br/>répartition de charge + vérification /health"]
    subgraph S1["ecc_server (Node 22)"]
      E1["Express 5 REST + WebSocket /ws"]
    end
    subgraph S2["ecc_server_2 (même image)"]
      E2["Express 5 REST + WebSocket /ws"]
    end
    R[("ecc_redis : Redis 7<br/>présence, routes de handshake,<br/>compteurs de débit (état volatil)")]
    DB[(PostgreSQL 16<br/>ecc_db, base app_db)]
  end
  C -- "HTTPS :443 (+ HTTP :80)" --> N
  N -- "least_conn" --> E1
  N -- "least_conn" --> E2
  E1 -- rôle app_ecc --> DB
  E2 -- rôle app_ecc --> DB
  E1 <--> R
  E2 <--> R
  E1 -. SMTP .-> Ext[(Serveur SMTP)]
```

REST et WebSocket partagent **un seul port** (4040) dans chaque instance : `index.js` crée le serveur HTTP et la passerelle s'y attache. Devant, **Caddy** (conteneur `ecc_client`) termine TLS (certificats obtenus et renouvelés automatiquement), sert le client React compilé et répartit `/auth`, `/users`, `/messages` et `/ws` entre `ecc_server` et `ecc_server_2` : le navigateur ne parle qu'à **une seule origine** (voir §13). Deux utilisateurs connectés à des instances différentes se voient et échangent leurs handshakes grâce à Redis (§10, « Haute disponibilité »).

---

## 2. Carte des dossiers

| Chemin | Rôle |
|---|---|
| `index.js` | Point d'entrée : configuration, HTTP + WebSocket, branchement du push `inbox` et de la visibilité, contrôle SMTP au démarrage, arrêt propre. |
| `app.js` | Construit l'application Express (middlewares, routes, 404, gestionnaire d'erreurs) **sans la démarrer** (utilisé par `index.js` et les tests). |
| `routes/auth.js` | `/auth/*` : inscription, défi, vérification, rafraîchissement, déconnexion, `me`, **e-mail de récupération, récupération de compte** (691 lignes). |
| `routes/users.js` | `/users` : liste/recherche avec présence, **visibilité public/privé**, bundles de clés publiques. |
| `routes/messages.js` | `/messages` : dépôt, lecture et acquittement des messages chiffrés. |
| `routes/health.js` | `/health` : vivacité + test base de données (+ Redis quand il est configuré). |
| `ws/gateway.js` | Serveur WebSocket : authentification, présence filtrée, relais, **routage des handshakes par onglet**, trame `watch`, battement de cœur, contrôle d'`Origin`, push `inbox` ; l'état partagé passe par l'interface `cluster`. |
| `ws/frames.js` | Validation des trames relayées (types, tailles, formats), 9 types dont `hs_confirm`. |
| `ws/cluster.js` | Interface « grappe » (présence, annuaire des sockets, routes de handshake, diffusion entre instances) et `createClusterFromEnv` : mémoire si `REDIS_URL` est vide, Redis sinon. |
| `ws/cluster_local.js` | Implémentation **mémoire** (une seule instance ; celle des tests par défaut). Remplace l'ancien `ws/presence.js`. |
| `ws/cluster_redis.js` | Implémentation **Redis** : scripts Lua atomiques, canaux pub/sub, battement d'instance, ramasse-miettes des instances mortes, resynchronisation. |
| `lib/redis.js` | Seul endroit qui crée un client ioredis (erreurs journalisées sans l'URL, qui contient le mot de passe). |
| `lib/budgets_redis.js` | Seaux de jetons « relais » et « watch » **partagés** (script Lua, horloge `TIME` de Redis). |
| `middleware/jwt.js` | JWT d'accès PQ, jetons de rafraîchissement, cookie, `requireAuth`. |
| `middleware/rate_limiter.js` | Fabrique unique des limites de débit HTTP. |
| `lib/validation.js` | Règles d'entrée partagées : nom d'utilisateur, base64 strict, entiers, **e-mail** (`normalizeEmail`, `maskEmail`). |
| `lib/otp.js` | **Codes à usage unique** (3 lettres + 3 chiffres), HMAC avec poivre, tentatives, délai de renvoi. |
| `lib/mailer.js` | **Envoi SMTP** (nodemailer), diagnostic des erreurs, contrôle au démarrage. |
| `lib/relay_budget.js` | **Limite de débit des trames relayées** (deux seaux de jetons par utilisateur). |
| `lib/watch_budget.js` | **Limite de débit des trames `watch`** (anti-énumération des comptes privés). |
| `db/db.js` | Pool de connexions PostgreSQL. |
| `db/init/01_schema.sql` | Tables, contraintes, index. Exécuté au premier démarrage. |
| `db/init/02_app_role.sh` | Crée le rôle à moindres privilèges (`APP_DB_USER`, ici `app_ecc`) au premier démarrage. |
| `db/create_app_role.sql` | Même chose, à lancer à la main sur une base existante. |
| `db/migrations/002_visibility_and_recovery.sql` | Migration d'une base antérieure : colonnes e-mail/visibilité/version de clé + table `email_otps`. |
| `db/migrations/003_email_update_grant.sql` | `GRANT UPDATE (email)` pour la modification de l'e-mail après connexion. |
| `db/seed_description.txt` | Ancienne description du schéma, **obsolète** (voir §18). |
| `fix-db.ps1` | Script PowerShell de réparation d'une base existante (§14). |
| `jwt/gen_key.js` | Génère une paire ML-DSA-65 (`npm run gen-keys`). |
| `test/` | Tests unitaires et d'intégration (§16). |
| `.env.example` (racine **et** `server/src/`) | Modèles de configuration. Celui de la racine est celui de Docker Compose. |
| `../../docker-compose.yml` | Orchestration des trois services (db, app, caddy). Dockerfiles **en ligne**. |
| `../../caddy/` (`Caddyfile.dev`, `Caddyfile.prod`, `common.caddy`) | Configuration Caddy (dev : CA locale ; prod : Let's Encrypt). |
| `../../scripts/trust-caddy-ca.ps1` | Installe la CA locale de Caddy dans les racines de confiance Windows (dev, une fois). |

Dépendances serveur (`package.json`, `"type": "module"`, Node ≥ 22) : `express` 5, `ws` 8, `pg` 8, `helmet` 8, `express-rate-limit` 8, `cookie-parser`, `dotenv` 18, `nodemailer` 7, `@noble/curves` 2.4, `@pq-jwt/core` 1.0.6.

---

## 3. Vie d'une requête

### Ordre des middlewares (`app.js`)

1. **`trust proxy`** (seulement si `TRUST_PROXY` est défini). Un nombre = nombre de sauts de proxy ; `true` est traité comme **1 saut** ; toute autre valeur (ex. `loopback`) est transmise telle quelle à Express. Sans proxy, doit rester vide : sinon n'importe quel client pourrait falsifier son IP avec `X-Forwarded-For` et contourner les limites. *(Corrigé : `Number('true')` valait `NaN` et désactivait silencieusement le réglage.)*
2. **`helmet()`** : en-têtes de sécurité, retire `X-Powered-By`.
3. **`GET /`** répond `Secure messaging API` en texte brut.
4. **Routeurs** (`/auth`, `/health`, `/users`, `/messages`). Chacun installe **son propre analyseur JSON** avec sa limite. Il n'y a volontairement **pas de `express.json()` global** :

   | Routeur | Limite du corps | Particularité |
   |---|---|---|
   | `/auth` | 16 Ko | analyseur de cookies (`cookie-parser`) ; `Cache-Control: no-store` sur toutes les réponses |
   | `/users` | 1 Ko | seul le `PATCH /me/visibility` a un corps (`{"is_public":false}`) |
   | `/messages` | 128 Ko | **authentification d'abord**, puis analyse du corps : un anonyme ne peut pas faire analyser de gros corps |

5. **404** : `{"error":"not_found","message":"route not found"}`.
6. **Gestionnaire d'erreurs central** : JSON invalide (400), corps trop gros (413), exception inattendue (500). Un 500 ne renvoie que `{"error":"server_error"}` ; l'erreur réelle va au journal, jamais au client (une erreur Postgres peut révéler tables ou SQL). Les erreurs 4xx de l'analyseur répondent `{"error":"invalid_input","message":…}`.

### Format d'erreur

La plupart des routes répondent `{ "error": "<code>", "message": "<texte>" }`. `/users` suit le format du contrat `{ "error": { "code", "message" } }` (codes en majuscules : `BAD_REQUEST`, `NOT_FOUND`, `SERVER_ERROR`). Statuts utilisés :

| Statut | Signification |
|---|---|
| 400 | Entrée invalide (taille, base64, nom, e-mail, JSON, `bundle_sig` invalide) |
| 401 | Non authentifié, signature fausse, nonce utilisé/expiré (`invalid_challenge`), code e-mail invalide/utilisé/expiré (`invalid_code`) |
| 404 | Route ou utilisateur introuvable |
| 409 | Conflit : nom pris, compteur de message déjà utilisé, rafraîchissement en cours |
| 413 | Corps trop gros |
| 429 | Limite de débit (`rate_limited`), boîte pleine (`mailbox_full`), délai de renvoi d'un code (`cooldown`) |
| 500 | Bogue serveur (détails dans le journal seulement) |
| 503 | Base injoignable (`/health`) ; e-mail impossible à envoyer (`mail_unavailable`, sur `POST /auth/email/resend`) |

### Démarrage et arrêt (`index.js`)

Au démarrage, `index.js` :

1. lit `PORT` (défaut 4040) et `ALLOWED_ORIGINS`, et **refuse de démarrer** si `RATE_LIMIT_OFF=1` en production ;
2. démarre le serveur HTTP ;
3. lance `verifyMailer()` : le journal indique `[mail] SMTP ready` ou la raison exacte pour laquelle aucun e-mail ne peut partir (ne bloque jamais le démarrage) ;
4. attache la passerelle WebSocket sur `/ws` ;
5. branche `POST /messages` à la passerelle (`setMessageNotifier(gateway.notifyInbox)`) et `PATCH /users/me/visibility` aussi (`setVisibilityNotifier(gateway.setVisibility)`).

Au `SIGTERM` (`docker stop`) ou `SIGINT` (Ctrl+C), l'arrêt suit un ordre fixe : WebSockets fermés avec le code **1001**, puis le serveur HTTP termine les requêtes en cours, puis le pool de base se ferme. Si quelque chose bloque, le processus est forcé à sortir après 10 secondes. Un rejet de promesse non géré est traité comme un bogue : journalisé, puis arrêt ; `restart: unless-stopped` relance dans un état propre.

---

## 4. Base de données

Le schéma est dans `db/init/01_schema.sql`. **Cinq tables** (l'ancienne version du rapport n'en comptait que quatre).

```mermaid
erDiagram
  users ||--o{ messages : "envoie (sender_id)"
  users ||--o{ messages : "reçoit (receiver_id)"
  users ||--o{ refresh_tokens : possède
  users ||--o{ email_otps : possède
  users {
    serial id PK
    text username UK
    bytea sign_pub "32 o Ed25519"
    bytea x25519_pub "32 o"
    bytea kem_pub "1184 o ML-KEM-768"
    bytea bundle_sig "64 o"
    bool is_public
    text email "optionnel, minuscules"
    bool email_verified
    int key_version
    timestamptz keys_updated_at
    timestamptz created_at
  }
  auth_challenges {
    bytea nonce PK "32 o"
    text username
    timestamptz expires_at
    bool used
    timestamptz created_at
  }
  email_otps {
    serial id PK
    int user_id FK
    text purpose "verify_email | recovery"
    bytea code_hash "HMAC-SHA256, 32 o"
    smallint attempts
    bool used
    timestamptz expires_at
    timestamptz created_at
  }
  messages {
    bigserial id PK
    int sender_id FK
    int receiver_id FK
    uuid session_id
    int epoch
    int counter
    bytea header "1 à 4096 o"
    bytea nonce "24 o"
    bytea ciphertext "16 o à 64 Kio"
    timestamptz created_at
  }
  refresh_tokens {
    bytea token_hash PK "SHA-256"
    uuid family_id
    int user_id FK
    timestamptz expires_at
    timestamptz family_expires_at
    timestamptz used_at
    timestamptz created_at
  }
```

### `users` : l'annuaire de clés publiques

Une ligne par compte. Elle ne contient que des clés **publiques**, plus quatre colonnes de profil :

- `sign_pub` : clé d'identité Ed25519 (32 o). Vérifie les connexions et chaque message de handshake signé.
- `x25519_pub` : clé X25519 (32 o), moitié classique de l'échange hybride.
- `kem_pub` : clé d'encapsulation ML-KEM-768 (1184 o), moitié post-quantique. Ces deux clés **long terme** servent à l'**ouverture de session hors ligne** (§15.5) ; dans le handshake interactif, c'est une clé ML-KEM **éphémère** qui est utilisée.
- `bundle_sig` : signature Ed25519 de `("bundle-v2", username, sign_pub, x25519_pub, kem_pub)` encodés avec préfixe de longueur (64 o). Prouve que le bundle appartient à la clé d'identité **et à ce nom**.
- `is_public` (défaut `TRUE`) : `TRUE` = listé dans `GET /users` et trouvable par préfixe ; `FALSE` = trouvable seulement par **nom exact**.
- `email` (nullable, ≤ 254 car., **forcément en minuscules** par `CHECK`) et `email_verified` : adresse de récupération facultative. Jamais renvoyée par les routes `/users` ; `GET /auth/email` ne renvoie qu'une version masquée (`a***e@exemple.com`).
- `key_version` (défaut 1, ≥ 1) et `keys_updated_at` : incrémentés quand les clés sont remplacées par la récupération (§7). Servis par `GET /users/:username/keys`.
- Contrainte `users_verified_needs_email` : un e-mail « vérifié » sans e-mail n'a pas de sens.
- Index partiel `users_public_username_prefix_idx` (`text_pattern_ops`, `WHERE is_public`) pour la recherche par préfixe.

### `auth_challenges` : nonces de connexion

Une ligne par `/auth/challenge`. Nonce à usage unique, valable 60 s. **Pas de clé étrangère** vers `users` : des défis sont aussi émis pour des noms inexistants, afin que l'endpoint ne révèle pas qui est inscrit. Purge toutes les minutes. `/auth/recovery/complete` **brûle** tous les défis en attente du nom (index partiel sur `username WHERE NOT used`).

### `email_otps` : codes à usage unique (nouveau)

Une ligne par code actif. **Un seul code actif** par couple (utilisateur, motif) : garanti par l'index unique partiel `email_otps_one_active_idx (user_id, purpose) WHERE used = FALSE`, dont `issueOtp()` dépend pour son `ON CONFLICT`. Seul un **HMAC-SHA256** du code (avec `OTP_PEPPER`) est stocké. `ON DELETE CASCADE` depuis `users`.

### `messages` : la boîte aux lettres

Messages chiffrés en attente pour un destinataire hors ligne. Chaque ligne stocke ce que le client a produit : `header` (1 à 4096 o), `nonce` (24 o, XChaCha20) et `ciphertext` (16 o à 64 Kio, tag Poly1305 inclus). `session_id`, `epoch` et `counter` situent le message dans le ratchet. Lignes supprimées à l'acquittement du destinataire, ou après 30 jours.

### `refresh_tokens` : connexion longue durée

Jetons opaques stockés uniquement sous forme de **hash SHA-256**. Colonnes : `expires_at` (ce jeton, 7 jours max) **et `family_expires_at` (limite absolue de la connexion, 30 jours)**. Voir §6.

### Contraintes et pourquoi elles existent

La base applique les règles **même si une route l'oublie** (défense en profondeur).

| Contrainte | Pourquoi |
|---|---|
| `CHECK (octet_length(...) = N)` sur chaque clé, nonce, signature, hash | Une clé de mauvaise taille ne peut jamais être stockée. |
| `CHECK (username ~ '^[a-z0-9_]{3,20}$')` (`users`, `auth_challenges`) | Même règle que le code. Avant correction, `/auth` acceptait `Alice` alors que `/users` la refusait : comptes injoignables. |
| `CHECK (email IS NULL OR (length(email) <= 254 AND email = lower(email)))` | Adresse normalisée et bornée. |
| `users_verified_needs_email` | Cohérence e-mail / vérification. |
| `messages_no_replay UNIQUE (session_id, sender_id, epoch, counter)` | **Anti-rejeu côté serveur.** `POST /messages` en dépend pour `ON CONFLICT` ; sans elle chaque envoi échoue (erreur Postgres 42P10). |
| `messages_not_self CHECK (sender_id <> receiver_id)` | Personne ne s'écrit à soi-même. |
| `CHECK (epoch >= 0)`, `CHECK (counter >= 0)` | Pas de compteur négatif. |
| `refresh_tokens` : `token_hash` de 32 o | Hash SHA-256 uniquement. |
| `email_otps.purpose IN ('verify_email','recovery')`, `attempts >= 0` | Motifs fermés. |

### Index

`(receiver_id, id)` pour « mes messages après l'id X » ; `(receiver_id, sender_id)` pour le plafond de file ; `created_at` (messages) et `expires_at` (défis, jetons, codes) pour les purges ; `user_id`, `family_id` sur `refresh_tokens` ; `(user_id, purpose)` partiel sur `email_otps`.

### Quand le schéma s'exécute

L'image `postgres` exécute les fichiers de `/docker-entrypoint-initdb.d/` **uniquement quand le volume de données est vide**. Après toute modification de `db/init/`, il faut réinitialiser le volume (**efface les données**) :

```bash
docker compose down
docker volume rm messagerie-e2e_pgdata   # garde les volumes Caddy (CA / certificats)
docker compose up -d --build
```

**Migrer une base existante sans la perdre** : appliquer `db/migrations/002_visibility_and_recovery.sql` (colonnes + `email_otps`), puis `db/create_app_role.sql` (grants), puis `db/migrations/003_email_update_grant.sql` (droit de modifier l'e-mail). Détail en §14 : `fix-db.ps1` **n'applique pas** la migration 002.

---

## 5. Rôles PostgreSQL : moindres privilèges

Il y a deux rôles.

- **L'administrateur** (`POSTGRES_USER`, ici `root`) crée le schéma. C'est un super-utilisateur : le serveur Node ne doit **jamais** l'utiliser.
- **Le rôle applicatif** (`APP_DB_USER`, ici **`app_ecc`**) est celui avec lequel le serveur se connecte : seulement ce que les routes exigent.

Si le serveur est compromis, l'attaquant obtient les droits d'`app_ecc`, pas ceux d'un super-utilisateur.

### Ce qu'`app_ecc` peut faire

| Table | Accordé | Volontairement refusé |
|---|---|---|
| `users` | SELECT, INSERT, **UPDATE limité aux colonnes** `is_public, email, email_verified, sign_pub, x25519_pub, kem_pub, bundle_sig, key_version, keys_updated_at` | DELETE ; UPDATE de `username`, `id`, `created_at` |
| `auth_challenges` | SELECT, INSERT, DELETE, UPDATE de la colonne `used` seulement | Modifier `expires_at` ou `username` |
| `messages` | SELECT, INSERT, DELETE | UPDATE : un chiffré stocké n'est jamais modifié |
| `refresh_tokens` | SELECT, INSERT, DELETE, UPDATE de `used_at` seulement | Modifier l'expiration ou le propriétaire |
| `email_otps` | SELECT, INSERT, UPDATE, DELETE | — |
| séquences | USAGE sur `users_id_seq`, `messages_id_seq`, `email_otps_id_seq` | — |
| tout | — | DROP, TRUNCATE, CREATE, ALTER, tout DDL |

Pourquoi `UPDATE` sur `users` depuis la version précédente : `PATCH /users/me/visibility` (`is_public`), la confirmation d'e-mail (`email_verified`), `PUT /auth/email` (`email`) et la récupération de clés (colonnes de clés + `key_version`). Le test `least privilege of the app role` vérifie que le rôle peut mettre à jour `is_public` et `email` mais **jamais** `username` ni `created_at`.

Le rôle a aussi `CONNECTION LIMIT 20`, `statement_timeout = 10s` et `idle_in_transaction_session_timeout = 30s`. Il est créé `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS` ; `CREATE` sur le schéma `public` est retiré à `PUBLIC`.

### Comment il est créé

- **Volume neuf** : `db/init/02_app_role.sh` s'exécute après le schéma et lit `APP_DB_USER` / `APP_DB_PASSWORD` dans `.env`. Les valeurs passent à `psql` comme **variables** (`-v`), donc un guillemet dans le mot de passe ne peut ni casser ni injecter du SQL.
- **Base existante** : `fix-db.ps1` (§14). À la main : `db/create_app_role.sql` (idempotent : si le rôle existe, `CREATE ROLE` est ignoré, **son mot de passe n'est pas changé**, seuls les grants s'appliquent). Pour changer le mot de passe : `ALTER ROLE app_ecc PASSWORD '...'` en administrateur.

### La règle à retenir

**Modifier `.env` ne change jamais une base existante.** Postgres lit `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` et exécute `db/init/` seulement à la création du volume. Deux façons de réaligner : garder les données (`fix-db.ps1` ou `ALTER ROLE ... PASSWORD`) ou les perdre (`docker compose down`, `docker volume rm messagerie-e2e_pgdata` puis `up`, ou `fix-db.ps1 -Reset` ; évitez `down -v` qui supprime aussi les volumes Caddy).

`DATABASE_URL` doit utiliser le rôle applicatif, avec le même mot de passe qu'`APP_DB_PASSWORD`, et la base `app_db`.

---

## 6. Authentification

La connexion est **sans mot de passe**. Le navigateur détient une clé privée Ed25519 ; le serveur n'a que la clé publique. Pour se connecter, le client prouve qu'il détient la clé privée en signant une valeur aléatoire fraîche.

### Inscription — `POST /auth/register`

Corps : `{ username, sign_pub, x25519_pub, kem_pub, bundle_sig, is_public?, email? }`, clés en base64 standard. `is_public` (booléen strict, défaut `true`) et `email` (facultatif) sont nouveaux.

1. Valider le nom, décoder chaque clé à sa taille **exacte**, valider `is_public` et normaliser l'e-mail. Tout défaut → 400, avant toute crypto ou SQL.
2. Vérifier `bundle_sig` avec `sign_pub` sur le message **étiqueté** :

   ```
   bundleMessage = part("bundle-v2") ‖ part(username) ‖ part(sign_pub) ‖ part(x25519_pub) ‖ part(kem_pub)
   part(b)       = uint32_BE(len(b)) ‖ b
   ```

   Invalide → 400. Cela prouve que le client détient la clé d'identité et que les deux autres clés lui appartiennent **sous ce nom**. Le client (`crypto/bundle.js`, `encodeParts`) signe exactement ces octets.
3. `INSERT ... ON CONFLICT (username) DO NOTHING`. Nom pris → 409. La contrainte UNIQUE tranche : deux inscriptions simultanées du même nom ne peuvent pas réussir toutes les deux.
4. Si un e-mail est fourni, un code de confirmation est envoyé **avec un délai maximal de 8 s** (`MAIL_DEADLINE_MS`). Réponse **201** : `{ username, is_public, email_verification }` où `email_verification` vaut `sent | pending | failed | none`. Le compte existe dans tous les cas (*corrigé : la réponse disait « sent » même quand le SMTP avait refusé le message*).

Limite : 5 par heure et par IP.

### Connexion — défi puis vérification

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Serveur
  participant D as Postgres
  C->>S: POST /auth/challenge {username}
  S->>D: INSERT nonce (32 o aléatoires), expire dans 60 s
  S-->>C: {nonce, expires_in: 60, username}
  Note over C: sig = Ed25519("auth-v1" ‖ nonce ‖ username)
  C->>S: POST /auth/verify {username, nonce, signature}
  S->>D: UPDATE used=TRUE WHERE nonce AND username AND used=FALSE AND non expiré
  alt 0 ligne
    S-->>C: 401 invalid_challenge
  else 1 ligne
    S->>D: SELECT sign_pub
    S->>S: vérifier la signature
    S-->>C: 200 {token} + Set-Cookie rt (httpOnly)
  end
```

Points clés :

- **Consommation atomique.** Le nonce est consommé par un seul `UPDATE ... WHERE used = FALSE`. Si cinq requêtes arrivent avec le même nonce simultanément, une seule correspond. Le nonce est brûlé **même si la signature est fausse**.
- **Séparation de domaine.** Le message signé commence par `auth-v1` et inclut le nom : une signature de connexion ne peut pas être confondue avec une signature de handshake, ni avec une preuve `email-v1`, et une signature pour `alice` ne connecte pas `bob`.
- **Pas d'énumération.** `/challenge` répond pareil pour un inconnu ; `/verify` vérifie contre une clé factice si l'utilisateur n'existe pas, donc le temps ne révèle rien.
- Limites : `/challenge` 10 par minute et par IP, `/verify` 20 par 15 minutes et par IP.

### Jetons d'accès : PQ-JWT (ML-DSA-65)

Après connexion, le client reçoit un **jeton d'accès** : un JWT signé en **ML-DSA-65** (signature post-quantique NIST FIPS 204) avec `@pq-jwt/core`.

- Revendications : `sub` (id utilisateur), `username`, `typ: "access"`, `iat`, `exp`, `iss: "secure-messenger"`.
- Durée : **15 minutes**.
- Envoyé en `Authorization: Bearer <jeton>` en REST et dans la première trame WebSocket.
- `pq_jwt_verify` **fixe l'algorithme** : un jeton dont l'en-tête annonce autre chose que `ML-DSA-65` est rejeté avant d'atteindre la bibliothèque (anti « confusion d'algorithme »). Un jeton dont `typ` n'est pas `access` est aussi rejeté.
- Sans état : le serveur ne garde aucune liste. Conséquence : la déconnexion ne tue pas un jeton déjà émis, il expire en 15 minutes au plus.

La paire de clés vient de `PQ_JWT_PUBLIC_KEY` / `PQ_JWT_SECRET_KEY` (ou des secrets Docker `/run/secrets/pq_jwt_public`, `pq_jwt_secret`). Sans elles, en développement, le serveur génère des clés temporaires (tous les jetons meurent au redémarrage). En production, des clés manquantes **arrêtent** le serveur. L'usage d'une bibliothèque JWT post-quantique tierce est un écart par rapport au guide du cours : à justifier dans le rapport.

### Jetons de rafraîchissement

- 32 octets aléatoires, dans un cookie **httpOnly** `rt`, `SameSite=Strict`, limité au chemin `/auth`. **`Secure`** si `COOKIE_SECURE=1`, sinon par défaut si `NODE_ENV=production` ; **Docker Compose force `COOKIE_SECURE=1`** (le navigateur parle HTTPS à Caddy).
- Stockés sous forme de hash SHA-256 seulement.
- **À usage unique et tournants** : chaque `POST /auth/refresh` consomme le jeton présenté et en émet un nouveau, plus un nouveau jeton d'accès.
- **Familles** : tous les jetons issus d'une connexion partagent un `family_id`. Chaque jeton vit **7 jours** au plus ; la famille **30 jours** au plus (`family_expires_at`).
- **Détection de vol** : si un jeton déjà utilisé est représenté **plus de 10 secondes** après, le serveur suppose un vol et **révoque toute la famille**. Dans les 10 secondes : réponse 409 `refresh_in_progress` (deux onglets peuvent rafraîchir en même temps), sans effacer le cookie.
- La rotation tourne dans une transaction avec `SELECT ... FOR UPDATE` : deux rafraîchissements concurrents sont sérialisés.

`POST /auth/logout` révoque la famille courante (répond toujours **204**, même sans cookie). `POST /auth/logout-all` (authentifié) révoque toutes les familles de l'utilisateur. `GET /auth/me` répond `{ userId, username }` : c'est ce que le client utilise pour savoir « à qui est ce jeton ».

### Récapitulatif des routes `/auth`

| Route | Auth | Limite | Rôle |
|---|---|---|---|
| `POST /register` | — | 5/h/IP | Inscription (+ `is_public`, `email`) |
| `POST /challenge` | — | 10/min/IP | Émet un nonce de 60 s |
| `POST /verify` | — | 20/15 min/IP | Vérifie la signature, émet jeton + cookie |
| `POST /refresh` | cookie | 60/15 min/IP | Fait tourner le cookie |
| `POST /logout`, `/logout-all` | cookie / jeton | — | Révocation |
| `GET /me` | jeton | — | Identité du jeton |
| `GET /email` | jeton | 10/15 min/IP | État de l'e-mail (masqué) |
| `POST /email/confirm` | jeton | 10/15 min/IP | Confirme l'e-mail avec le code |
| `POST /email/resend` | jeton | 10/15 min/IP | Renvoie le code (cooldown 60 s) |
| `PUT /email` | jeton + preuve de clé | 10/15 min/IP **et** 5/h/**utilisateur** | Définit, change ou supprime l'e-mail |
| `POST /recovery/start` | — | 3/h/IP | Envoie un code de récupération |
| `POST /recovery/complete` | — | 10/15 min/IP | Code + **nouveau** bundle → clés remplacées |

---

## 7. E-mail de récupération et codes à usage unique

### Principe

Le serveur ne voit jamais de clé privée : la « récupération » **ne peut pas rendre** une clé privée perdue. Elle permet au propriétaire d'une adresse **vérifiée** de **lier un nouveau bundle de clés** au même nom d'utilisateur. L'ancienne identité cryptographique est perdue (les anciennes conversations restent illisibles) ; `key_version` est incrémenté pour que les contacts puissent être avertis.

### Codes (`lib/otp.js`)

- Format : **3 lettres + 3 chiffres mélangés** (ex. `K7M4P2`, affiché `K7M-4P2`), tirés avec un générateur cryptographique (`crypto.randomInt`, mélange de Fisher–Yates). Les lettres excluent `I` et `O` (24 lettres) : espace ≈ 20 × 24³ × 10³ ≈ **276 millions** de codes.
- Stockage : `HMAC-SHA256(OTP_PEPPER, motif ‖ 0x00 ‖ user_id ‖ 0x00 ‖ code)` : une fuite de la base seule ne permet pas de forcer les codes en attente. **`OTP_PEPPER` (≥ 32 caractères) est obligatoire** : le serveur refuse de démarrer sans.
- Validité **10 minutes**, **5 essais faux** brûlent le code, **60 secondes** entre deux envois (cooldown). Comparaison en temps constant (`timingSafeEqual`). Les essais faux sont **validés** en base même en cas d'échec.
- Motifs : `verify_email` et `recovery`.

### Confirmation de l'e-mail

À l'inscription (ou après `PUT /auth/email`) un code est envoyé. Le client connecté le saisit : `POST /auth/email/confirm {code}`. Tant que l'adresse n'est pas confirmée, la récupération est impossible. Si l'envoi échoue, le code est **supprimé** pour que le cooldown de 60 s ne bloque pas le nouvel essai d'un code que personne n'a reçu.

### Modifier l'e-mail après connexion — `PUT /auth/email`

Corps : `{ email: string | null, nonce, signature }`. Un jeton d'accès volé (15 min) **ne suffit pas** : changer l'e-mail revient à prendre le contrôle de l'identité (la récupération remplace les clés). Le client doit donc **prouver qu'il détient la clé d'identité** :

```
signature = Ed25519( "email-v1" ‖ nonce(32) ‖ utf8(username) ‖ 0x00 ‖ utf8(email ou "") )
```

avec un nonce issu de `POST /auth/challenge` (usage unique, 60 s). L'adresse est dans les octets signés (la preuve ne vaut que pour cette adresse) et le préfixe `email-v1` empêche de la rejouer comme signature de connexion. Effets : la nouvelle adresse démarre **non vérifiée** ; tous les codes en attente sont supprimés (un code envoyé à l'ancienne adresse ne peut pas confirmer la nouvelle) ; un code de confirmation part vers la nouvelle adresse ; **l'ancienne adresse vérifiée est prévenue** du changement. `email: null` supprime l'adresse (récupération fermée). Même adresse déjà vérifiée : rien ne change.

### Récupération de compte

1. `POST /auth/recovery/start {username, email?}` répond **toujours 202** : il ne révèle ni l'existence du compte, ni la présence d'un e-mail vérifié, ni l'exactitude de l'adresse saisie. Le code part seulement vers l'adresse **stockée**, en tâche de fond (même temps de réponse dans tous les cas).
2. `POST /auth/recovery/complete {username, code, sign_pub, x25519_pub, kem_pub, bundle_sig}` : le client a généré **localement** un nouveau bundle et l'a signé comme à l'inscription. Si le code est bon : clés remplacées, `key_version + 1`, `keys_updated_at = now()`, **tous les défis de connexion en attente brûlés**, **tous les jetons de rafraîchissement révoqués**, e-mail de notification envoyé. Le client se connecte ensuite normalement avec la nouvelle clé. Les jetons d'accès déjà émis restent valables jusqu'à 15 minutes (comme pour `logout-all`).

### Envoi des e-mails (`lib/mailer.js`)

- `SMTP_HOST` vide en développement : le message est **affiché dans le journal** (`[dev mail]`), rien n'est envoyé. **Refusé en production** (erreur).
- Gmail : port 587 + STARTTLS (`SMTP_SECURE=false`), `SMTP_PASS` = **mot de passe d'application** de 16 caractères (les espaces sont ignorés), `MAIL_FROM` = la même adresse. Port 465 = TLS implicite (déduit si `SMTP_SECURE` est vide).
- **IPv4 par défaut** (`SMTP_FAMILY=4`) : Docker n'a généralement pas de route IPv6 et Gmail résout d'abord en IPv6. `SMTP_REQUIRE_TLS` : STARTTLS **exigé** dès que `SMTP_USER` est défini (sauf localhost). `SMTP_TIMEOUT_MS` (défaut 10 000). TLS ≥ 1.2.
- Un destinataire doit être **une seule adresse simple** (pas d'espace, virgule, chevron, saut de ligne) : pas d'injection d'en-tête.
- Une nouvelle tentative après 1 s pour les erreurs transitoires ; en cas d'échec, le journal explique la cause sans identifiants (`explainMailError` : `EAUTH`, délai, DNS, expéditeur refusé, TLS). Adresse masquée dans les journaux.

---

## 8. Annuaire — `/users`

Les routes exigent un jeton d'accès valide.

- **`GET /users`** renvoie `[{ username, online }]` (jamais les ids internes), sans l'appelant, triés par nom. **Seuls les comptes publics** sont listés, plus un compte privé **si `q` est exactement son nom**. Paramètres facultatifs :
  - `q` : préfixe (`^[a-z0-9_]{0,20}$`), insensible à la casse ;
  - `after` : curseur par nom (pagination par clé) ;
  - `limit` : 1 à 200 (défaut 200).
  Le corps reste un simple tableau ; quand une page suivante existe, le curseur est dans l'en-tête **`X-Next-After`**. `online` vient de la table de présence en mémoire. `is_public` n'est jamais renvoyé (on ne distingue pas un compte privé d'un public trouvé par nom exact).
- **`GET /users/me/visibility`** → `{ is_public }` ; **`PATCH /users/me/visibility`** `{ is_public: booléen strict }` → `{ is_public }`. Après l'écriture, la passerelle est avertie (`setVisibility`) : la présence en direct suit tout de suite (public → privé : les sockets qui ne peuvent plus voir l'utilisateur reçoivent `{presence, online:false, hidden:true}`).
- **`GET /users/:username/keys`** renvoie `{ username, sign_pub, x25519_pub, kem_pub, bundle_sig, key_version, keys_updated_at }`. Fonctionne aussi pour un compte privé (il faut son nom exact). Le client doit vérifier lui-même `bundle_sig`. `Cache-Control: no-store`.

**Limites par utilisateur** (pas par IP : un campus entier peut partager une IP). Un compte privé n'est trouvé que par nom exact ; la recherche et la route des clés (200 contre 404) répondent toutes deux à « ce nom existe-t-il ? », donc sans limite un client connecté pourrait tester des milliers de noms :

| Route | Limite |
|---|---|
| tout `GET /users` | 120 / minute |
| `GET /users?q=…` | 30 / minute |
| `GET /users/:name/keys` | 60 / minute |

Limite connue (audit §4.2) : tout utilisateur authentifié peut lister tous les comptes **publics** et leur présence ; c'est une exposition de métadonnées à discuter dans le rapport (atténuée pour les comptes privés).

---

## 9. Messages : stocker et transmettre — `/messages`

Utilisé quand le destinataire est **hors ligne**, ou comme chemin durable. Le chiffré est produit par le client ; le serveur stocke des octets opaques.

### `POST /messages` — dépôt

Corps : `{ to, session_id (UUID), epoch, counter, header, nonce, ciphertext }`.

1. **Validation** : nom valide et différent de soi, UUID, `epoch` et `counter` dans 0..2³¹−1, `header` 1 à 4 Ko, `nonce` exactement 24 o, `ciphertext` 16 o à 64 Ko.
2. Résoudre le destinataire (404 si inconnu).
3. **Plafond de file** : au plus **1000** messages non livrés d'un expéditeur vers un destinataire (429 `mailbox_full`).
4. `INSERT ... ON CONFLICT (session_id, sender_id, epoch, counter) DO NOTHING`.
5. Issues :
   - inséré → **201** `{id, created_at}`, et le destinataire reçoit un push `inbox` s'il est en ligne ;
   - conflit avec des **octets identiques** (même destinataire, header, nonce, ciphertext) → **200** `{id, created_at, duplicate: true}` : un client qui réessaie après une erreur réseau ne casse rien ;
   - conflit avec des **octets différents** (ou ligne déjà acquittée) → **409** : rejeu ou bogue client ; la ligne stockée l'emporte.

L'expéditeur vient toujours du jeton (`req.userId`), jamais du corps. Limite : **120 messages par minute et par utilisateur**.

### `GET /messages?after=<id>&limit=<n>` — lecture

Renvoie les seuls messages de l'appelant dont l'id est supérieur à `after`, du plus ancien au plus récent, **défaut 50, maximum 100** par page. Réponse : `{ messages: [{id, from, session_id, epoch, counter, header, nonce, ciphertext, created_at}], next_after, more }`. Rappeler avec `after = next_after` tant que `more` vaut true. Les ids sont des **chaînes** (un `BIGINT` peut dépasser l'entier sûr de JavaScript). **Boîte vide : `next_after` vaut `"0"`** (le client le rejetait à tort : corrigé côté client, §15.6).

### `POST /messages/ack` — acquittement

Corps : `{ ids: [...] }`, jusqu'à 500. Supprime ces lignes **seulement si l'appelant est le destinataire** ; les ids d'autrui sont ignorés en silence. Réponse `{ deleted: n }`. Le client ne doit acquitter **qu'après** avoir déchiffré et sauvegardé le message localement.

### Rétention

Une tâche horaire supprime les messages de plus de 30 jours. Le serveur est une boîte aux lettres, pas une archive.

### Push `inbox`

À chaque dépôt, `notifyInbox(receiverId, id, from)` envoie `{ "type": "inbox", "id": "...", "from": "alice" }` à tous les sockets ouverts du destinataire. Aucun chiffré dans la trame : le client appelle ensuite `GET /messages`. Si le destinataire est hors ligne, rien ne se passe ; il lira à sa prochaine connexion.

### Anti-rejeu : qui fait quoi

| Couche | Protection |
|---|---|
| Base | `UNIQUE (session_id, sender_id, epoch, counter)` : un compteur ne peut jamais être stocké deux fois. |
| Route | Mêmes octets → 200, octets différents → 409. |
| Client | Vérifie compteurs et époques dans le ratchet (rejeu, trou > 200). Doit rester la défense principale : le serveur n'est pas de confiance. |

---

## 10. Passerelle WebSocket — `/ws`

La passerelle porte le trafic temps réel : présence, handshakes, rotations de clés et messages de chat entre utilisateurs **en ligne**.

### Cycle de vie d'une connexion

```mermaid
sequenceDiagram
  participant A as Alice
  participant G as Passerelle
  participant B as Bob
  A->>G: Upgrade HTTP (Origin vérifié)
  A->>G: {type:"auth", token, channel, peer?, tabId?}
  G->>G: lit users.is_public (1 requête par connexion)
  G-->>A: présence des utilisateurs publics déjà en ligne
  G-->>B: {type:"presence", user:"alice", online:true} (si Bob peut voir Alice)
  A->>G: {type:"watch", users:[...]}
  G-->>A: présence des comptes privés suivis
  A->>G: {type:"hs_hello", to:"bob", ...}
  G->>G: budget de relais + validateRelayFrame
  G-->>B: {type:"hs_hello", ..., from:"alice"}
  Note over G: toutes les 10 s : ping , pas de pong au tour suivant → terminate
```

1. **Upgrade.** Si `ALLOWED_ORIGINS` est défini, un navigateur d'une autre origine est refusé (HTTP 403) avant l'existence du socket. Les requêtes **sans en-tête `Origin`** (tests, outils en ligne de commande) passent : ce ne sont pas des navigateurs, et le contrôle du jeton s'applique toujours. Derrière Docker Compose, les origines autorisées sont calculées : `https://localhost:<HTTPS_PORT>`, `https://127.0.0.1:<HTTPS_PORT>` et `PUBLIC_ORIGIN` s'il est défini.
2. **La première trame doit être `{type:"auth", token}`**, dans les **5 secondes** ; sinon fermeture **4401**. Champs facultatifs, non secrets : `channel` (`"chat"` ou, par défaut, `"presence"`), `peer` (le contact de la conversation) et `tabId` (32 hex, identité de routage aléatoire d'un onglet). Le jeton n'est jamais mis dans l'URL.
3. Succès : `is_public` de l'utilisateur est lu en base **une fois par connexion** (en cas d'erreur de lecture, le compte est traité comme **privé** : *fail closed*), le nouveau socket reçoit la présence des utilisateurs qu'il peut voir, les autres reçoivent une trame `presence`. Un utilisateur avec plusieurs onglets est « en ligne » tant qu'un onglet est ouvert.
4. Un minuteur ferme le socket en **4401** à l'expiration du jeton ; le client doit se reconnecter avec un jeton frais.

### Trames

**Client → client (relayées)** — 9 types :

| Type | Rôle |
|---|---|
| `hs_hello`, `hs_response`, `hs_finish`, **`hs_confirm`** | **Handshake hybride à 4 trames** (X25519 + ML-KEM-768), signé de bout en bout ; `hs_confirm` porte un MAC (32 o) de la clé racine |
| `message` | Message de chat chiffré (XChaCha20-Poly1305) |
| `rekey_init`, `rekey_response`, `rekey_finish` | Rotation de clés en 3 étapes |
| `ack` | Accusé de réception (validé mais pas encore utilisé par le client) |

**Client → serveur seulement** : `auth`, **`watch`** (`{users:[…]}`, jusqu'à 500 noms, remplace la liste précédente).
**Serveur → client seulement** : `presence` (avec `hidden:true` quand un compte devient privé), `error`, `inbox`.

### Règles de relais

- **Validation** (`ws/frames.js`) : chaque type a un schéma ; chaque champ doit être présent, du bon type et de la **taille décodée exacte** (`eA_pub` 32 o, `ekB` 1184, `ct` ML-KEM 1088, signatures 64, `proof` 32, `nonce` 24). `sid` : UUID v4 transmis sous forme de **ses 16 octets en base64**, avec contrôle des bits de version et de variante. Le chiffré d'un `message` : 16 o à **32 Kio** (la route REST accepte 64 Ko). Les champs hors schéma sont **supprimés**.
- **`from` est posé par le serveur** depuis le socket authentifié ; un `from` envoyé par le client est jeté : personne ne peut usurper un expéditeur.
- Le serveur ne vérifie **jamais** de signature et ne déchiffre rien.
- **Ordre** : les trames d'un socket sont traitées **une à une**, dans l'ordre d'arrivée (chaîne de promesses par socket). Sans cela, une requête base pourrait laisser `hs_finish` dépasser `hs_hello`. File maximale : 100 trames en attente.
- **Routage des handshakes par onglet** (nouveau) : un `hs_hello` est dirigé vers **un seul** socket du destinataire (préférence : socket `chat` ouvert pour cet expéditeur, puis socket `presence` du tableau de bord, puis un autre) ; la route `(initiateur, répondeur, sid)` est **épinglée** à une paire de sockets, avec une durée de vie de **120 s**. Les trames suivantes ne suivent que cette route ; un autre onglet reçoit `HANDSHAKE_CONFLICT` / `HANDSHAKE_OWNED`, une route périmée `HANDSHAKE_ROUTE_EXPIRED`. Si le `hello` est arrivé au socket de présence du tableau de bord et que l'utilisateur accepte, **seul le socket de conversation ouvert par le même onglet** (`tabId` identique, `peer` correct) peut reprendre la route. Une nouvelle tentative utilise toujours un `sid` neuf et retire les anciennes routes de ce socket. La route est supprimée à la fermeture du socket propriétaire et après `hs_confirm`. Les trames **non handshake** continuent d'être distribuées à tous les onglets.
- **Destinataire hors ligne** : les trames de handshake et de rotation sont interactives et **ne sont pas stockées**. L'expéditeur reçoit `PEER_OFFLINE` (ou `NOT_FOUND` si l'utilisateur n'existe pas). Les messages de chat pour un hors-ligne passent par `POST /messages`.
- Envoi à soi-même → `BAD_REQUEST`, le socket reste ouvert.

### Présence publique / privée

Une trame `presence` sur X n'est envoyée à un socket que s'il peut voir X : X est **public**, ou le socket **suit** X (X listé par nom exact dans une trame `watch`). `is_public` est gardé en mémoire pendant la connexion de l'utilisateur ; `PATCH /users/me/visibility` le met à jour en direct. La trame `watch` répond par un `presence online:true` pour chaque suivi en ligne ; les hors-ligne ne reçoivent rien (le client affiche « hors ligne » par défaut).

### Limites de débit des trames

**Partagées entre les instances** quand `REDIS_URL` est défini (en mémoire sinon), désactivées par `RATE_LIMIT_OFF=1`. Trame refusée : erreur **`RATE_LIMITED`** (avec le délai de réessai), trame ignorée, **socket conservé**.

| Limite | Détail |
|---|---|
| **Relais** (`lib/relay_budget.js`), **par utilisateur** (tous ses sockets partagent le budget : ouvrir des onglets ne sert à rien) | Deux seaux de jetons. **`hs_*` et `rekey_*`** : rafale 30, puis 0,5/s (**30/min**). **`message` et `ack`** : rafale 120, puis 10/s (**600/min**). Après **50 refus consécutifs**, fermeture **1008**. |
| **`watch`** (`lib/watch_budget.js`), **par utilisateur** | Au plus **20 trames/minute** ; seau de **500 nouveaux noms** (recharge 20 noms/minute) ; un nom déjà suivi récemment est gratuit, donc renvoyer la même liste (reconnexion, nouvel onglet) ne coûte rien. L'état survit au socket. But : empêcher de deviner en masse des comptes privés. |
| File par socket | 100 trames en attente, sinon fermeture 1008 |
| Taille | 64 Kio par trame (refus par la bibliothèque `ws`) |

### Codes de fermeture

| Code | Signification | Que doit faire le client |
|---|---|---|
| 4401 | Non authentifié, jeton invalide ou expiré, délai d'authentification | Rafraîchir le jeton, se reconnecter |
| 4400 | Trame mal formée ou invalide (précédée d'une trame `error`) | Bogue côté client |
| 1008 | Plus de 100 trames en attente, ou 50 refus de débit consécutifs | Ralentir |
| 1011 | Erreur serveur inattendue (ferme **ce** socket seulement ; le serveur continue) | Se reconnecter |
| 1001 | Arrêt du serveur | Se reconnecter après un délai |

### Vivacité

**Battement de cœur toutes les 10 secondes** : le serveur envoie un ping à chaque socket ; un socket qui n'a pas répondu au ping précédent est terminé. Un portable fermé disparaît donc de la présence en **20 secondes au plus** (l'ancienne version du rapport disait 30 s et 60 s).

### Haute disponibilité : plusieurs instances derrière Caddy (`ws/cluster*.js`)

**Principe.** Chaque instance garde en mémoire **ses propres sockets** ; tout ce que les *autres* instances doivent savoir est dans Redis. `REDIS_URL` vide = mode instance unique (comportement historique, tests par défaut). `REDIS_URL` défini = mode partagé ; `INSTANCE_ID` (`ecc_server`, `ecc_server_2`) identifie l'instance.

| État partagé | Clé / canal Redis | Détail |
|---|---|---|
| **Présence** | table `userId → {instance, socket}` (scripts Lua `register`/`unregister`) | Un utilisateur est « en ligne » tant qu'**au moins un socket** existe, sur n'importe quelle instance. La fermeture du dernier onglet, même sur une autre instance, produit l'événement « hors ligne » une seule fois. |
| **Routes de handshake** | `{instance, socketId}` par `initiateur:répondeur:sid`, TTL **120 s** | La trame `hs_response` doit atteindre **le bon onglet** de l'initiateur, qui peut être sur l'autre instance. Le premier répondeur « réclame » la route de façon atomique (`ROUTE_CLAIM`, TTL conservé) ; les autres onglets ne peuvent plus répondre. |
| **Diffusion** | canal `ecc:ev` (présence, visibilité) ; canal `ecc:i:<instance>` (trame destinée à un socket précis) | Un relais `message`/`hs_*`/`rekey_*` fait un `lookup` du destinataire (choix du socket : onglet de chat dont `peer` = expéditeur, sinon canal présence, sinon le plus ancien) puis livre en local ou publie vers l'instance propriétaire. |
| **Compteurs de débit** | seaux de jetons `relay` et `watch` (Lua, horloge Redis) ; limiteurs HTTP (`rate-limit-redis`, préfixe `rl:<nom>:`, **fail closed**) | Un utilisateur ne multiplie pas son budget en tombant sur plusieurs instances. |
| **Vivacité des instances** | battement toutes les **5 s**, instance déclarée morte après **15 s** | Un « ramasse-miettes » (script Lua) supprime les sockets d'une instance morte et **annonce hors ligne** les utilisateurs qui n'ont plus aucun socket. |

**Pannes.** (1) *Une instance tombe* : Caddy la retire (vérification active de `/health`, `lb_try_duration` pour ne pas perdre les requêtes en cours) ; les clients se reconnectent sur l'autre instance (le client le fait déjà) ; la présence de l'instance morte est nettoyée en ≤ 15 s. (2) *Redis redémarre ou perd ses données* : tout est de l'**état volatil**, donc rien d'important n'est perdu ; chaque instance **ré-enregistre ses sockets** dès la reconnexion (« resync »), et un handshake en cours échoue avec `HANDSHAKE_ROUTE_EXPIRED` puis le client réessaie (§15.4). Redis est lancé **sans persistance** (`--save "" --appendonly no`) avec mot de passe. (3) *Arrêt propre* : fermeture 1001 des sockets, désinscription auprès du cluster.

**Garanties testées** (`test/integration/ha.test.js`, 12 tests, Redis réel) : présence entre instances ; dernier onglet ; diffusion vers 3 instances ; handshake à 4 trames complet entre deux instances ; transfert présence → chat ; déconnexion du répondeur épinglé ; budgets partagés ; instance morte nettoyée ; visibilité et push `inbox` via l'autre instance ; perte de données Redis ; arrêt propre. En outre `TEST_REDIS_URL` fait rejouer **toute** la suite passerelle sur le backend Redis. Un essai réel à deux processus Node, avec arrêt brutal de l'un d'eux, a été mené pendant le développement.

**Ce qui ne change pas** : la sécurité de bout en bout. Redis ne voit que des identifiants, des numéros de socket et des compteurs ; jamais de clé, de contenu ni de transcript.

---

## 11. Sécurité transversale

### Un seul jeu de règles d'entrée (`lib/validation.js`)

- **Nom d'utilisateur** : `^[a-z0-9_]{3,20}$`, utilisé par toutes les routes, la passerelle, le client et la contrainte SQL.
- **Base64 strict** : alphabet standard avec remplissage. `Buffer.from(x, 'base64')` seul **n'est pas** un validateur (il ignore les caractères invalides : `"AAAA!!!!"` se décoderait). Chaque champ base64 passe par `decodeB64`, qui vérifie aussi la longueur décodée.
- **E-mail** : `normalizeEmail` (rognage, minuscules, ≤ 254 car., partie locale ≤ 64, atomes RFC 5322, domaine à labels, TLD alphabétique de 2+ car., Unicode accepté, **aucun** espace, guillemet ou chevron : impossible de sortir d'un en-tête). Le client reprend la même règle.
- Les **messages d'erreur** ne nomment que le champ, jamais la valeur reçue.

### Limites de débit HTTP

| Point d'accès | Limite | Compté par |
|---|---|---|
| `POST /auth/register` | 5 / heure | IP |
| `POST /auth/challenge` | 10 / minute | IP |
| `POST /auth/verify` | 20 / 15 min | IP |
| `POST /auth/refresh` | 60 / 15 min | IP |
| `/auth/email*` (GET, confirm, resend, PUT) | 10 / 15 min | IP |
| `PUT /auth/email` (en plus) | 5 / heure | **utilisateur** |
| `POST /auth/recovery/start` | 3 / heure | IP |
| `POST /auth/recovery/complete` | 10 / 15 min | IP |
| `GET /users` | 120 / minute | utilisateur |
| `GET /users?q=` | 30 / minute | utilisateur |
| `GET /users/:name/keys` | 60 / minute | utilisateur |
| `POST /messages` | 120 / minute | utilisateur |
| Trames WebSocket | voir §10 | utilisateur |

Les compteurs sont en mémoire (une instance). Derrière un proxy, `TRUST_PROXY` doit être défini, sinon tous les utilisateurs partagent le compteur du proxy (Docker Compose le fixe à 1). Les tests désactivent les limites avec `RATE_LIMIT_OFF=1`. Pour des essais manuels en développement, mettre `RATE_LIMIT_OFF=1` dans `.env` plutôt que retirer les limiteurs du code ; le serveur refuse de démarrer avec ce drapeau si `NODE_ENV=production`.

### Autres mesures

- `helmet()` ; `Cache-Control: no-store` sur toute réponse qui porte jetons ou clés.
- SQL paramétré partout (`$1, $2`), aucune concaténation : pas d'injection SQL ; `LIKE` avec échappement de `\`, `%`, `_` dans la recherche.
- Aucun détail d'erreur renvoyé aux clients ; adresses e-mail masquées dans les journaux.
- Pool Postgres : connexion 5 s, requête 10 s.
- Les conteneurs `app` et `client` tournent sous un utilisateur **sans privilèges** (`node`, Caddy gère ses certificats dans le volume `caddy_data`, sans rien exposer d'autre que 80/443).
- **Aucun port Postgres publié** (la base n'est joignable que par `app` sur le réseau `backend`) ; l'API n'est publiée que sur `127.0.0.1:4040` (débogage). Pour `psql` depuis l'hôte, décommenter la ligne `ports` du service `db`.
- Les secrets ne sont jamais dans les images : `.dockerignore` exclut `.env`, les tests et `node_modules`.

---

## 12. Configuration (`.env`)

`.env.example` (racine du dépôt) est le modèle utilisé par Docker Compose ; celui de `server/src/` est équivalent, sans la section HTTPS.

| Variable | Utilisée par | Valeur / sens |
|---|---|---|
| `POSTGRES_USER` | conteneur db | `root`. Administrateur, utilisé seulement pour créer le schéma et les rôles. |
| `POSTGRES_PASSWORD` | conteneur db | Mot de passe administrateur. Appliqué seulement à la création du volume (§5). |
| `DB_NAME` | conteneur db | `app_db`. Compose le passe comme `POSTGRES_DB`. |
| `APP_DB_USER` / `APP_DB_PASSWORD` | scripts de rôle | `app_ecc` et son mot de passe. |
| `DATABASE_URL` | app | `postgresql://app_ecc:<APP_DB_PASSWORD>@db:5432/app_db` (valeurs écrites en toutes lettres : pas d'expansion `${VAR}`). |
| `NODE_ENV` | app | `development`. `production` : cookie sécurisé par défaut, clés JWT obligatoires, SMTP obligatoire, `RATE_LIMIT_OFF` interdit. |
| `PORT` | app | `4040`. |
| `ALLOWED_ORIGINS` | passerelle | Origines navigateur autorisées sur `/ws`, séparées par des virgules ; vide = pas de contrôle (développement). **Sous Compose, la valeur est recalculée** depuis `HTTPS_PORT` et `PUBLIC_ORIGIN` et ignore celle de `.env`. |
| `COOKIE_SECURE` | app | `1` = cookie `rt` `Secure`. Compose le force à `1`. `0` seulement en développement HTTP sans Compose. |
| `TRUST_PROXY` | app | Vide hors proxy. Compose le fixe à `1` (Caddy devant). |
| `RATE_LIMIT_OFF` | app | `1` désactive les limites, développement seulement. |
| `PQ_JWT_PUBLIC_KEY`, `PQ_JWT_SECRET_KEY` | `jwt.js` | Paire ML-DSA-65 (`npm run gen-keys`). Les changer déconnecte tout le monde. |
| **`OTP_PEPPER`** | `otp.js` | **Obligatoire**, ≥ 32 caractères aléatoires : `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`. Sans lui, le serveur ne démarre pas. |
| **`SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`** | `mailer.js` | Envoi des codes. `SMTP_HOST` vide = journal en développement, erreur en production. Réglages facultatifs : `SMTP_FAMILY`, `SMTP_REQUIRE_TLS`, `SMTP_TIMEOUT_MS`. |
| **`CADDY_MODE`** (dev), **`DOMAIN`**, **`ACME_EMAIL`**, `ACME_CA` | Compose | Mode Caddy ; en prod : domaine public et e-mail Let's Encrypt. |
| `HTTP_PORT` (80), `HTTPS_PORT` (443), `BIND_ADDRESS` (0.0.0.0), `WS_ORIGINS` | Compose | Ports publiés par Caddy, adresse d'écoute, origines WebSocket (remplace le calcul automatique). |
| **`PUBLIC_ORIGIN`** | Compose | Nom public en production (ex. `https://chat.exemple.org`), ajouté aux origines WebSocket. |
| **`VITE_DEMO_MODE`**, **`VITE_PEER_ABSENCE_TIMEOUT_MS`** | build du client | Mode démonstration ; délai d'absence du contact (défaut 60 000 ms, minimum 5 000). |

### Règles qui évitent les erreurs rencontrées

- **Pas de ligne `POSTGRES_DB`.** Le nom de la base vient de `DB_NAME`. Un second nom (`ecc_db`) faisait pointer `DATABASE_URL` vers une base inexistante.
- **Mots de passe : lettres, chiffres, `-` et `_` seulement**, 16 caractères ou plus. Des caractères comme `& + @ # : / ?` cassent `DATABASE_URL` ou les commandes PowerShell. Générer : `node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))"`.
- **Le nom du rôle doit être identique partout** : `APP_DB_USER`, `DATABASE_URL`, et le rôle dans Postgres. `app_ecc` ≠ `ecc_app`.
- **Fins de ligne LF** pour `.env` et tous les `.sh` (imposé par `.gitattributes`).
- Après modification de `.env`, le conteneur `app` doit être **recréé** (`docker compose up -d --force-recreate app`) : un simple redémarrage garde les anciennes valeurs.
- **Ne jamais committer `.env`** (couvert par `.gitignore`) **ni l'inclure dans une archive envoyée.** L'archive analysée contient un fichier `.env` à la racine avec de vraies valeurs (mots de passe, clés JWT, `OTP_PEPPER`, identifiants SMTP) : considérez-les comme compromises et régénérez-les (§18).

---

## 13. Déploiement Docker + Caddy (HTTPS)

Un **seul** `docker-compose.yml` (projet `messagerie-e2e`) décrit cinq services, **sans Dockerfile séparé** (`dockerfile_inline`, Compose ≥ 2.17), avec des ancres YAML pour que les deux instances serveur partagent exactement la même définition. La configuration de Caddy est dans `caddy/` (aucun secret, montée en lecture seule).

| Service | Conteneur | Image / rôle | Ports |
|---|---|---|---|
| `db` | `ecc_db` | `postgres:16`, volume `pgdata`, scripts de `db/init/` montés en lecture seule, healthcheck `pg_isready` | aucun publié |
| `redis` | `ecc_redis` | `redis:7-alpine`, mot de passe `REDIS_PASSWORD`, **sans persistance**, healthcheck | aucun publié |
| `server` | `ecc_server` | `node:22-alpine`, `npm ci --omit=dev`, utilisateur `node`, healthcheck `/health`, `INSTANCE_ID=ecc_server`, démarre quand `db` et `redis` sont sains | aucun publié (ligne `127.0.0.1:4040` commentée, pour le débogage) |
| `server_2` | `ecc_server_2` | **même image** et même configuration, `INSTANCE_ID=ecc_server_2` | aucun publié |
| `client` | `ecc_client` | build Vite puis `caddy:2-alpine` (client dans `/srv`), volumes `caddy_data` et `caddy_config`, démarre quand les deux serveurs sont sains | **exactement deux** : `HTTP_PORT` (80 → 80) et `HTTPS_PORT` (443 → 443) |

**Deux ports côté client, faciles à activer ou désactiver.** Le service `client` n'expose que HTTP et HTTPS. Dans `docker-compose.yml`, chacune des deux lignes `ports:` peut être commentée (par exemple HTTP seul pour un test, ou HTTPS seul en production quand le port 80 est pris) ; `BIND_ADDRESS` (défaut `0.0.0.0`) restreint l'écoute (`127.0.0.1` en local). HTTP/3 (UDP 443) est **désactivé** (`servers { protocols h1 h2 }` dans les deux Caddyfile) pour qu'aucun troisième port ne soit nécessaire. Note : en production avec défi ACME HTTP-01, le port 80 doit rester ouvert.

**Répartition de charge** (`caddy/common.caddy`, snippet `(backend)`) : upstreams `{$UPSTREAMS:server:4040 server_2:4040}` (modifiable dans `.env`), politique `least_conn`, vérification active `GET /health` toutes les quelques secondes, `lb_try_duration` pour réessayer sur l'autre instance. Les WebSockets n'ont pas besoin d'affinité de session grâce à Redis : un client peut atterrir sur n'importe quelle instance.

**Statut de validation.** `docker compose config` valide le fichier ; les images n'ont pas pu être construites dans l'environnement de rédaction (pas de démon Docker). La haute disponibilité a été validée avec un vrai Redis 7, un vrai PostgreSQL 16 et deux processus serveur, et Caddy en local devant eux.

### Caddy

- Au démarrage, une vérification shell contrôle `CADDY_MODE` (dev|prod) et, en prod, `DOMAIN` (nom public) et `ACME_EMAIL`, puis lance `Caddyfile.dev` ou `Caddyfile.prod`.
- Port 80 : redirection vers HTTPS (et défi ACME en prod).
- En-têtes (`common.caddy`) : `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Server` retiré. `Strict-Transport-Security` (1 an) **uniquement en prod** (sur localhost, il resterait collé dans le navigateur).
- `/ws` : relais WebSocket (Upgrade géré automatiquement) vers l'une des deux instances. `/auth`, `/users`, `/messages` : relais REST, corps limité à 256 Ko. `/health` n'est pas exposé à l'extérieur (utilisé seulement par les vérifications de Caddy).
- `/assets/*` : cache long et immuable ; tout le reste `Cache-Control: no-store`, avec repli sur `index.html`. Compression zstd/gzip.
- Caddy remplace tout `X-Forwarded-For` envoyé par le client, ce qui sécurise `TRUST_PROXY=1`.

La **CSP applicative** est injectée dans `index.html` **au build seulement** (le serveur de développement Vite a besoin de scripts inline) : `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; form-action 'self'`. `frame-ancestors` est ignoré dans une balise `<meta>`, donc envoyé en en-tête par Caddy.

**Même origine** pour page, REST et WebSocket : le cookie `rt` en `SameSite=Strict` fonctionne, la CSP reste stricte, et le jeton n'a jamais à aller dans une URL.

### Certificats

- **Dev (`CADDY_MODE=dev`)** : Caddy émet un certificat `localhost` / `127.0.0.1` avec sa **CA locale** (`tls internal`, volume `caddy_data`). Sous Windows, `scripts/trust-caddy-ca.ps1` (une seule fois, conteneur `ecc_client`) copie le certificat **public** de la CA, vérifie qu'il s'agit d'une CA « Caddy Local Authority », l'installe dans `LocalMachine\Root` (élévation UAC automatique), détecte les CA obsolètes et teste `https://localhost`. Installer la CA seulement dans Docker ne suffirait pas : c'est le système hôte qui doit lui faire confiance.
- **Prod (`CADDY_MODE=prod`)** : `DOMAIN` + `ACME_EMAIL`, ports 80/443 ouverts ; Let's Encrypt, renouvellement automatique, certificats persistés dans `caddy_data`. `ACME_CA` permet d'utiliser l'environnement de test.
- Aucune clé ni certificat dans git (`.gitignore`). `docker compose down -v` supprime les volumes Caddy : à éviter en prod.
- **Statut de validation** : la syntaxe des Caddyfile et le script PowerShell n'ont pas pu être exécutés dans l'environnement de rédaction (pas de démon Docker) ; seules la configuration Compose et la validation shell de `CADDY_MODE`/`DOMAIN` ont été testées.

---

## 14. Exploitation et dépannage

### Premier démarrage (volume vide)

```powershell
copy .env.example .env      # puis remplir (mots de passe, clés JWT, OTP_PEPPER, SMTP)
docker compose up -d --build
# -> https://localhost
.\scripts\trust-caddy-ca.ps1   # une seule fois (Windows)
```

Compose attend que Postgres soit sain (ce qui inclut les scripts d'initialisation) avant de lancer l'app, puis que l'app réponde sur `/health` avant Caddy. Pour ne lancer que le serveur : `docker compose up -d --build db app` (développement avec `npm run dev` du client, Vite proxifie vers `localhost:4040`).

### Réparer une installation existante : `fix-db.ps1` (dans `server/src/`)

```powershell
powershell -ExecutionPolicy Bypass -File .\fix-db.ps1          # garde les données
powershell -ExecutionPolicy Bypass -File .\fix-db.ps1 -Reset   # efface tout, départ neuf
```

Dans l'ordre, il :

1. vérifie `.env` (variables requises dont `REDIS_PASSWORD`, pas de `POSTGRES_DB`, mots de passe sûrs, `DATABASE_URL` cohérente, conversion CRLF → LF) ;
2. démarre la base et crée `app_db` si absente ;
3. charge `01_schema.sql` si la table `users` n'existe pas ; sinon **vérifie les éléments du schéma récent** (`messages_no_replay`, colonnes `is_public`/`email`/`key_version`, table `email_otps`) ;
4. **applique `002_visibility_and_recovery.sql`** si ces éléments manquent (le script est idempotent : le rejouer est sans danger) ;
5. crée ou met à jour le rôle applicatif, ses grants (via `create_app_role.sql`) et son mot de passe ;
6. **applique `003_email_update_grant.sql`** (droit `UPDATE(email)` pour un rôle créé avant cette migration) ;
7. fixe le mot de passe administrateur d'après `.env` ;
8. supprime le rôle résiduel `ecc_app` ;
9. reconstruit et recrée `redis`, `server`, `server_2` et `client` ;
10. vérifie qu'`app_ecc` se connecte, qu'il **ne peut pas** supprimer une table, et que `/health` répond `{"status":"ok","db":true}` **pour chaque instance** (`docker exec`).

**Ordre des migrations** (documenté aussi dans l'en-tête de `003`) : **002 → rôle applicatif → 003**. `002` crée colonnes et table ; le rôle ne peut recevoir de droits que sur ce qui existe ; `003` ajoute un droit de colonne que seul un rôle déjà créé peut avoir manqué. `fix-db.ps1` enchaîne cet ordre automatiquement ; à la main, respecter le même ordre.

> **Non testé ici.** Le script PowerShell n'a pas pu être exécuté (pas de PowerShell dans l'environnement de rédaction) ; la logique SQL qu'il appelle, elle, a été exécutée sur une vraie base ancienne, puis rejouée.

### Vérifier que `db/init/` a bien été pris en compte

```powershell
docker exec ecc_db ls /docker-entrypoint-initdb.d                        # 01_schema.sql, 02_app_role.sh
docker logs ecc_db 2>&1 | Select-String "initdb.d|role .* ready|ERROR"   # deux fichiers "running", puis "ready"
docker exec -it ecc_db psql -U root -d app_db -c '\dt'                   # 5 tables
docker exec -it ecc_db psql -U root -d app_db -c '\du'                   # root + app_ecc seulement
```

Aucune ligne `running /docker-entrypoint-initdb.d/...` dans le journal : le volume existait déjà, l'initialisation a été sautée.

### PowerShell contre bash

- PowerShell n'a **pas de redirection `<`**. Au lieu de `psql ... < fichier.sql` : `Get-Content fichier.sql -Raw | docker exec -i ecc_db psql ...`.
- `Select-String` à la place de `grep`.

### Commandes utiles

```bash
docker compose ps                                   # trois conteneurs, "healthy"
docker logs -f ecc_server                              # journal serveur
docker compose logs app | grep "\[mail\]"           # SMTP prêt, ou la raison exacte
docker logs ecc_db 2>&1 | grep initdb.d
docker exec -it ecc_db psql -U root -d app_db -c '\dt'
curl http://localhost:4040/health                   # {"status":"ok","db":true}
```

### Dépannage

| Symptôme | Cause probable | Correctif |
|---|---|---|
| `\dt` ne montre aucune table | Volume créé avant le montage des fichiers d'init | `docker compose down`, `docker volume rm messagerie-e2e_pgdata`, puis relancer |
| `docker logs ecc_db` : `$'\r': command not found` | `02_app_role.sh` en fins de ligne Windows | Convertir en LF (`.gitattributes` le fait au checkout) |
| Journal app : `password authentication failed for user "app_ecc"` | Le rôle a un autre mot de passe, ou n'existe pas (ex. `ecc_app` créé à la place) | `fix-db.ps1` |
| Journal app : `database "ecc_db" does not exist` | `DATABASE_URL` finit par le nom du conteneur | Doit finir par `/app_db` ; retirer `POSTGRES_DB` de `.env` |
| Le serveur ne démarre pas : `OTP_PEPPER must be set` | Variable absente ou trop courte | Générer 32 octets base64url dans `.env` |
| `.env` modifié, rien ne change | Le volume garde les anciens rôles ; le conteneur garde l'ancien env | `fix-db.ps1`, ou au moins `docker compose up -d --force-recreate app` |
| Le mot de passe marche dans psql mais pas dans l'app | Caractère spécial (`&`, `+`, `@`, `#`) dans `DATABASE_URL` | Mot de passe base64url, puis `fix-db.ps1` |
| `docker exec ... < fichier.sql` ne fait rien ou échoue sous PowerShell | Pas de redirection `<` | `Get-Content fichier.sql -Raw \| docker exec -i ecc_db psql ...` |
| `POST /auth/register` → `{"error":"server_error"}` | L'erreur réelle n'est que dans le journal | `docker logs ecc_server --tail 50`, chercher `register failed:` |
| Journal : `permission denied for table ...` | Une requête exige un droit qu'`app_ecc` n'a pas, ou grants lancés avant la création des tables | `fix-db.ps1` (réapplique les grants) ; tout nouveau GRANT va dans les **deux** fichiers de rôle |
| **`PUT /auth/email` → 500** sur une base existante | Droit `UPDATE (email)` absent | Appliquer `db/migrations/003_email_update_grant.sql` |
| Erreurs `column "email" does not exist` / `relation "email_otps" does not exist` | Base créée avant la fonction e-mail | Appliquer `002_visibility_and_recovery.sql` (§14), ou `-Reset` |
| Aucun e-mail reçu | SMTP non configuré ou refusé | `docker compose logs app \| grep "\[mail\]"` : le message nomme la cause (mot de passe d'application, port, IPv4, MAIL_FROM) |
| En développement, pas d'e-mail mais pas d'erreur | `SMTP_HOST` vide : le code est **dans le journal** (`[dev mail]`) | Lire `docker logs ecc_server` |
| `/health` → 503 | Base injoignable | `docker compose ps` ; hôte de `DATABASE_URL` = `db` |
| Tous les jetons invalides après redémarrage | Pas de clés JWT dans `.env` : clés temporaires | Renseigner `PQ_JWT_PUBLIC_KEY` / `PQ_JWT_SECRET_KEY` |
| WebSocket refusé (403) | Origine absente de `ALLOWED_ORIGINS` | Sous Compose : `PUBLIC_ORIGIN` / `HTTPS_PORT` ; en dev sans Compose : l'origine exacte (schéma, hôte, port) |
| Cookie de rafraîchissement jamais envoyé | `COOKIE_SECURE=1` en HTTP, ou `SameSite=Strict` entre origines différentes | Utiliser HTTPS (`https://localhost`) ou le proxy Vite en développement |
| Nombreux 429 pendant les tests | Limites (ex. 5 inscriptions/heure/IP) | `RATE_LIMIT_OFF=1` dans `.env` (développement) et recréer l'app ; ne pas retirer les limiteurs du code |
| Nombreux 429 en production | Tous les utilisateurs derrière une IP de proxy | `TRUST_PROXY=1` si un proxy est devant (déjà fait par Compose) |
| `RATE_LIMITED` sur le WebSocket | Budget de trames ou de `watch` épuisé | Attendre le délai indiqué ; le socket reste ouvert |
| Tous les utilisateurs déconnectés d'un coup | Clés JWT changées | Normal : se reconnecter |

---

# PARTIE B — CLIENT

## 15. Le client en détail

Le client (`client/`, React 19 + Vite 8, Node ≥ 22 pour les tests) est **le seul endroit où l'on chiffre, déchiffre, vérifie les signatures et protège contre le rejeu**. Dépendances : `@noble/ciphers` 2.4.0, `@noble/curves` 2.4.0, `@noble/hashes` 2.4.0, `@noble/post-quantum` 0.7.1 (versions **figées**) ; `libsodium-wrappers-sumo` en devDependency, uniquement pour un test d'interopérabilité.

### 15.1 Vue d'ensemble

| Domaine | Fichiers | Rôle |
|---|---|---|
| Identité | `crypto/keygen.js`, `bundle.js`, `keystore.js`, `identity-cache.js` | Ed25519 + X25519 + ML-KEM-768 ; stockage **chiffré** (AES-GCM, clé Web Crypto non extractible) dans IndexedDB |
| Signatures | `crypto/signatures.js`, `transcript.js`, `bytes.js` | Défi `auth-v1`, preuve `email-v1`, bundle `bundle-v2`, signatures de handshake et de rotation, encodage canonique |
| Authentification | `services/api.js`, `use-auth-session.js`, `auth-storage.js` | Défi-signature, JWT d'accès **en mémoire**, cookie `rt` HttpOnly, renouvellement automatique |
| Handshake interactif | `crypto/handshake.js`, `hybrid.js`, `session.js` | **4 trames** hybrides signées (X25519 + ML-KEM-768), les deux en ligne |
| Ouverture hors ligne | `crypto/offline-init.js`, `session.js` | Première session avec un contact **déconnecté** |
| Messages | `crypto/ratchet.js`, `aead.js`, `padding.js` | Ratchet symétrique, XChaCha20-Poly1305, remplissage par blocs de 256 o |
| Rotation | `crypto/rotation.js`, `session.js` | Renouvellement hybride des clés en 3 trames |
| Vérification d'identité | `crypto/fingerprint.js`, `services/contact-pins.js`, `components/SecurityPanel.jsx` | Numéro de sécurité, épinglage TOFU |
| Transport | `services/socket.js`, `resilient-socket.js` | WebSocket authentifié, reconnexion à délai croissant, renouvellement du jeton sur 4401 |
| Annuaire | `services/contact-directory.js`, `contact-favorites.js`, `presence.js` | Contacts privés trouvés par nom exact, favoris, présence |
| Boîte serveur | `api.js` (`/messages`), `ChatWindow.jsx`, `message-outbox.js` | Dépôt, récupération, ACK après sauvegarde locale |
| Sauvegarde d'identité | `services/backup-file.js`, `keystore.js`, `App.jsx` | Export / import JSON chiffré (PBKDF2 + AES-GCM) |
| Stockage de session | `chat-history.js`, `chat-view-storage.js`, `session-resume.js`, `opaque-tag.js` | Historique chiffré par onglet ; marqueurs **opaques** |
| Interface | `App.jsx`, `components/`, `theme.css` | Page à onglets, tableau de bord, fenêtre de conversation, panneau de sécurité |
| Extensions futures | `crypto/future-extensions.js` | Points d'extension (prékeys, double ratchet, signatures PQ) **non activés** |

### 15.2 Identité et sauvegarde

- `generateIdentity(username)` produit `signPriv/signPub` (Ed25519, 32 o), `xPriv/xPub` (X25519, 32 o), `kemPriv/kemPub` (ML-KEM-768 : 2400 o / 1184 o) et `bundleSig` (64 o, signature `bundle-v2`). Seule la **partie publique** part vers le serveur.
- **Stockage local** : IndexedDB `secure-messenger` (version 2), chiffré en **AES-GCM par une `CryptoKey` Web Crypto non extractible**. Le mot de passe **n'est pas** utilisé pour chiffrer l'identité locale courante. Les anciens formats Argon2id / XChaCha20-Poly1305 restent lisibles pour la migration et pour d'anciens exports. Les secrets sont écrasés (`.fill(0)`) au mieux (JavaScript ne garantit pas l'effacement de toutes les copies).
- **Export / import JSON** (`secureline-identity`, version 2) : **PBKDF2-SHA-256, 600 000 itérations**, chiffrement **AES-256-GCM**. Mot de passe de sauvegarde : **10 caractères minimum** (alerte si trop court à l'export). Taille du fichier ≤ 1 Mio. **La sélection du fichier ne lance jamais l'import** : 1) choisir le fichier (le nom du compte est lu dans le JSON et prérempli), 2) saisir le mot de passe, 3) cliquer « Restaurer et se connecter » ; l'import local est suivi du défi Ed25519 sur le compte existant. Même mécanique (« Importer la sauvegarde ») depuis le tableau de bord.
- **Cache d'identité** (`identity-cache.js`) : identité déverrouillée gardée en mémoire. `setUnlockedIdentity` **n'efface plus** les clés quand on lui repasse le même objet (voir §15.9, cause d'instabilité n° 1).

### 15.3 Authentification côté client

- **Connexion** : `login()` charge l'identité locale, demande un défi (`/auth/challenge`), signe `"auth-v1" ‖ nonce ‖ username` et envoie (`/auth/verify`). Le JWT reste **en mémoire** ; `sessionStorage` ne garde **aucun nom d'utilisateur** (l'ancienne clé `secureline.auth-session.v1` n'est plus jamais écrite et est purgée au démarrage).
- **Reprise au rechargement** : `POST /auth/refresh` (cookie HttpOnly) puis `GET /auth/me` donnent le compte. Si le cookie n'a pas de session valide (401), on retombe sur le formulaire sans erreur.
- **Renouvellement** : un seul planificateur renouvelle le JWT environ 60 s avant son expiration, et au retour de visibilité de la page. `refreshAccessToken` partage **une seule requête**, utilise un verrou **Web Locks** entre onglets et **réessaie 3 fois** sur 409 `refresh_in_progress`. Il **vérifie que le JWT reçu est celui du compte attendu** (`setSessionOwner`).
- **Plusieurs onglets / comptes** : la déconnexion d'un onglet se propage par `BroadcastChannel` (nom du compte inclus : déconnecter Bob ne déconnecte pas Alice).
- **Écran d'accueil à onglets** : **Connexion** (clé de cet appareil), **Créer** (inscription, avec visibilité public/privé et e-mail facultatif), **Récupérer** (clé perdue : récupération par e-mail, §7), **Importer** (restaurer une sauvegarde JSON chiffrée).
- **E-mail** (`api.js`) : `getEmailStatus`, `confirmEmail`, `resendEmailCode`, `setRecoveryEmail` (défi + signature `email-v1`), `startRecovery`, `recoverAndLogin` (génère localement un nouveau bundle). Même règle d'e-mail et de code que le serveur (`normalizeEmailInput`, `normalizeOtpInput`).
- **Visibilité** : `getMyVisibility` / `setMyVisibility` (bascule dans le tableau de bord).
- **Limites de débit** : un 429 affiche « Trop de requêtes… Réessayez dans N s » (au lieu du texte anglais brut).

### 15.4 Handshake interactif (les deux utilisateurs en ligne)

Quatre trames, toutes signées ou authentifiées ; le serveur n'en lit que les tailles.

```
1. Alice → Bob : hs_hello    sid, eA_pub, sigA            sigA  = Ed25519(« hs-1 » ‖ sid ‖ idA ‖ idB ‖ eA_pub)
2. Bob → Alice : hs_response sid, eB_pub, ekB, sigB       sigB  = Ed25519(« hs-2 » ‖ sid ‖ idA ‖ idB ‖ eA_pub ‖ eB_pub ‖ ekB)
                 (ekB : clé ML-KEM ÉPHÉMÈRE générée par Bob pour ce handshake)
3. Alice → Bob : hs_finish   sid, ct, sigA2               sigA2 = Ed25519(« hs-3 » ‖ sid ‖ idA ‖ idB ‖ eA_pub ‖ eB_pub ‖ ekB ‖ ct)
4. Bob → Alice : hs_confirm  sid, proof                   proof = HMAC-SHA256(root, « secure-messenger/v1/hs-confirm » ‖ sid)
```

Racine hybride (`crypto/hybrid.js`) :

```
ikm  = ss_mlkem ‖ ss_x25519           (32 + 32 octets)
salt = SHA-256(transcript)            transcript = sid ‖ idA ‖ idB ‖ eA_pub ‖ eB_pub ‖ ekB ‖ ct
root = HKDF-SHA-256(ikm, salt, info = « secure-messenger/v1/root », 32)
```

Alice ne passe à l'état **`keyReady` qu'après vérification du MAC `hs_confirm`** (comparaison de tous les octets) ; les messages applicatifs restent bloqués jusque-là. Les secrets intermédiaires (`ss_*`, `ikm`, `salt`, clés éphémères, clé KEM éphémère) sont écrasés dès que la racine est dérivée, y compris dans les `finally`.

**Délais et reprises** (`session.js`) : **12 s par tentative, 3 tentatives**, avec un `sid` neuf à chaque nouvelle tentative (une trame retardée d'une tentative précédente n'est plus routée). Le routage multi-onglet décrit au §10 s'appuie sur `channel`, `peer` et `tabId` envoyés dans la trame `auth`.

### 15.5 Envoi à un contact hors ligne

**Session existante** : `sendText` → `POST /messages` ; le contact lit à son retour (ratchet restauré depuis IndexedDB). L'en-tête `header` d'un message ordinaire est `SLM1` (`U0xNMQ==`). La session n'est plus détruite par l'absence du contact : seule la rotation est différée.

**Aucune session** (premier contact, ou après « Déconnecter ») et contact hors ligne : **ouverture de session hors ligne** (`offline-init.js`) :

```
ss_x = X25519(eA, x25519_pub_B)                eA : clé éphémère de l'expéditeur
(ct, ss_k) = ML-KEM-768.Encaps(kem_pub_B)      clés long terme de l'annuaire, déjà signées (bundle_sig)
root = HKDF(ss_k ‖ ss_x, SHA-256(« off-1 » ‖ transcript))      (même fonction combine() que le handshake)
sig  = Ed25519(sign_priv_A, « off-sig-1 » ‖ transcript)
header = « SLM2 » ‖ eA_pub ‖ ct ‖ sig           (4 + 32 + 1088 + 64 = 1188 octets, champ `header` de POST /messages)
```

Le transcript lie le `sid`, les deux clés d'identité, `eA_pub`, les clés long terme du destinataire et `ct` : substitution de clés, de destinataire ou de `ct` → signature ou AEAD invalide. Le destinataire, à sa connexion, trouve l'en-tête dans la boîte, vérifie la signature d'Alice (clé épinglée TOFU), décapsule avec ses clés privées, retrouve la même racine, puis traite les messages normalement. L'en-tête est joint à chaque message jusqu'à la première réponse du contact (ou la première rotation) et conservé dans le snapshot chiffré. Si le destinataire a déjà une session active **différente**, le message est laissé dans la boîte et le bandeau « Resynchroniser » apparaît : rien n'est écrasé silencieusement.

**Compromis de sécurité (à écrire dans le rapport)** :

- Sans prékey à usage unique (le serveur n'en stocke pas), la confidentialité persistante du **premier envol** dépend des clés privées long terme du destinataire (équivalent de PQXDH sans prékey à usage unique). La première **rotation interactive** (clés éphémères neuves) rétablit la forward secrecy dès que les deux sont en ligne.
- Le serveur voit un `header` de 1188 octets au lieu de 4 : métadonnée « premier message d'une session », sans effet sur la confidentialité du contenu.
- Handshake interactif et rotation restent inchangés (les deux en ligne).

### 15.6 Messages : chiffrement, ratchet, rotation

- **AEAD** : XChaCha20-Poly1305 (`@noble/ciphers`), nonce aléatoire de 24 o, tag de 16 o. **AAD canonique** : `sid(16) ‖ epoch(4, BE) ‖ counter(4, BE) ‖ rekey(1)`. *Écart assumé avec le guide du cours* : le guide recommandait libsodium ; la construction est identique (XChaCha20-Poly1305 « IETF »), et un test d'interopérabilité dans les deux sens avec libsodium est présent (libsodium est conservé en devDependency). Avantage : pas de module WebAssembly d'environ 1 Mo dans le bundle.
- **Remplissage** : `longueur(4 o, BE) ‖ données ‖ zéros` jusqu'à un multiple de **256 o**, remplissage canonique vérifié au déchiffrement ; texte limité à **16 000 octets** (4000 caractères × 4 o UTF-8).
- **Ratchet symétrique** (`ratchet.js`) : deux chaînes directionnelles `HKDF(root, salt = sid, info = « …/chain-A->B » | « …/chain-B->A »)`. Par message : `messageKey = HKDF(chainKey, info « …/msg »)` et `nextChain = HKDF(chainKey, info « …/next »)` ; la clé de chaîne précédente est écrasée (secret irréversible). Réception : **messages hors ordre** acceptés (au plus **200** clés sautées conservées, usage unique) ; trou de plus de 200 → `MESSAGE_GAP_TOO_LARGE` ; compteur déjà reçu → `REPLAY_DETECTED`. Travail sur une **copie** de l'état, validée seulement après authentification AEAD (un faux chiffré ne peut pas avancer le ratchet).
- **Rotation hybride** (`rotation.js`) en 3 trames `rekey_init` / `rekey_response` / `rekey_finish`, signées (`rk-1`, `rk-2`, `rk-3`) : `newRoot = HKDF(ikm = ss_mlkem ‖ ss_x25519, salt = ancienne racine, info = « …/rekey » ‖ epoch)`. **Politique** réglable dans l'interface : intervalle (**30 s à 1 h**, défaut **300 s**) et compteur (défaut **100 messages**), plus rotation manuelle et rotation **différée** si le contact est absent. Délai d'une rotation : 20 s. Après une rotation, le client **garde 30 s l'ancienne chaîne de réception** pour traiter les messages de l'époque précédente encore en transit.
- **Messages de contrôle** : un message `bye` authentifié et chiffré (préfixe `\0sl-ctl:`), invisible pour l'utilisateur, est envoyé à « Déconnecter » ; il ferme la session chez le contact.
- **Boîte reçue** : récupérer → authentifier/déchiffrer → **sauvegarder l'historique chiffré** → mettre à jour le snapshot du ratchet → **ACK**. Aucun ACK avant sauvegarde (rejeu sûr grâce à `lastMailboxId`). La boîte est lue **toutes les 10 s**, y compris sans session (pour y trouver une ouverture hors ligne), et sur notification `inbox`.

### 15.7 Vérification des contacts

- **Numéro de sécurité** : `SHA-512(« secure-messenger/v1/safety-number » ‖ min(idA,idB) ‖ max(idA,idB))`, **12 groupes de 5 chiffres** (60 chiffres), identiques pour Alice et Bob. L'identité couvre `Ed25519 ‖ X25519 ‖ ML-KEM` : le serveur ne peut en changer aucune sans changer le numéro.
- **Épinglage TOFU** (`contact-pins.js`, `localStorage`) : la première clé Ed25519 vue d'un contact est mémorisée (empreinte SHA-512 tronquée à 128 bits). Résultat : `new`, `match` ou **`changed`** (la clé n'est **pas** écrasée en silence ; l'utilisateur doit l'accepter explicitement). L'utilisateur peut marquer le contact « vérifié ».
- **`key_version` exploité** (`services/key-version.js`, `contact-pins.js`, panneau de sécurité) : le client mémorise la version vue avec la clé épinglée et la compare à celle du serveur. Hausse **et** nouvelle clé d'identité → bandeau explicite **« ce contact a récupéré son compte »** (ses anciennes conversations ne sont plus lisibles par lui, et il faut re-vérifier le numéro de sécurité). Cas anormaux signalés : clé changée **sans** hausse (changement inattendu, plus grave), hausse sans changement de clé (incohérent), version **en baisse** (le serveur présente d'anciennes clés : rollback). **Règle de confiance** : `key_version` vient du serveur, donc d'un tiers non fiable ; il ne sert qu'à **expliquer**. Une nouvelle `sign_pub` n'est jamais acceptée à cause de lui : l'acceptation reste une décision explicite de l'utilisateur (TOFU). Un ancien serveur qui n'envoie pas la version retombe sur le comportement précédent. Tests : `client/test/key-version.test.js`.

### 15.8 Transport, stockage et interface

- **WebSocket** : première trame `auth` avec `channel`, `peer` et `tabId`. **Reconnexion** à délai croissant `1, 2, 4, 8, 15 s`, jeton renouvelé sur 4401 (`onAuthExpired` appelé **immédiatement**). Le tableau de bord ouvre un socket de **présence** ; chaque conversation ouvre un socket de **chat**. Après chaque reconnexion, le client renvoie sa liste `watch`.
- **Stockage navigateur** :

  | Où | Quoi | Protection |
  |---|---|---|
  | IndexedDB | identité (clés privées), snapshots de session/ratchet, enveloppes sortantes, messages en attente | AES-GCM, clé non extractible |
  | `localStorage` | épingles TOFU, contacts connus (≤ 500), favoris | aucun secret |
  | `sessionStorage` (par onglet) | historique de la conversation en cours (≤ 200 éléments), vue de conversation, marqueur de reprise de handshake, sel d'onglet | historique chiffré XChaCha20-Poly1305 (clé dérivée par HKDF de la clé privée d'identité) ; vue et marqueurs = **étiquettes HMAC opaques** (`opaque-tag.js`), **aucun nom en clair** |
  | mémoire | JWT d'accès, identité déverrouillée | — |

  L'historique est effacé à la fin volontaire de la conversation (Déconnecter, retour aux contacts, déconnexion, `bye`, absence prolongée).
- **Annuaire** : recherche par préfixe dans l'annuaire public ; un compte privé se trouve en tapant son **nom exact**, puis il est **mémorisé localement** (`contact-directory.js`, 500 max, même plafond que la trame `watch`) et suivi par `watch`.
- **Absence prolongée du contact** (`PEER_ABSENCE_TIMEOUT_MS`, 60 s par défaut, réglable ≥ 5 s) : **informe** que les messages sont déposés dans la boîte ; ne détruit plus les clés. Les clés ne sont effacées que par « Déconnecter » (envoi de `bye`).
- **CSP** stricte injectée au build (§13). **Mode démonstration** (`VITE_DEMO_MODE=true`) : panneau avec hash court de la clé de message, époque et compteur ; le journal de sécurité n'apparaît qu'en développement ou en démonstration.
- **Interface** : refonte visuelle (`theme.css`, avatars déterministes), tableau de bord avec filtre et favoris, **panneau « État de sécurité »** (empreinte, vérification, tonalité de l'état) et **« Rotation automatique »** (réglages de la politique).

### 15.9 Contrat client ↔ serveur (points de synchronisation)

| Sujet | Serveur | Client |
|---|---|---|
| Défi de connexion | `/auth/challenge` → nonce 32 o ; signature `"auth-v1" ‖ nonce ‖ username` | `signChallenge` identique |
| Signature du bundle | `bundle-v2` + nom + les trois clés publiques (dont `sign_pub`), préfixes de longueur | `bundleMessage` / `encodeParts` identiques ; `verifyBundle` à chaque téléchargement de clés |
| Preuve d'e-mail | `"email-v1" ‖ nonce ‖ username ‖ 0x00 ‖ email` | `signEmailChange` identique |
| Renouvellement | cookie `rt` **unique par navigateur** ; 409 `refresh_in_progress` pendant 10 s | un seul renouvellement partagé, verrou Web Locks, 3 essais sur 409, vérification du compte |
| Identité de la session | `GET /auth/me` → `{userId, username}` | `getCurrentUser` |
| Boîte vide | `GET /messages` renvoie `next_after: "0"` | accepté (corrigé) |
| `POST /messages` | `nonce` 24 o exacts, `ciphertext` 16 o–64 Ko, `header` ≤ 4 Ko, `session_id` UUID | le client refuse **avant** tout appel réseau une trame hors bornes ; `header` = `SLM1` ou `SLM2` (1188 o) |
| Limites de débit | 429 sur HTTP ; `RATE_LIMITED` sur WebSocket (socket conservé) | message clair avec délai ; la liste `watch` est renvoyée après le délai indiqué |
| Trames WebSocket | tailles exactes, `from` posé par le serveur, routage par onglet | `channel`/`peer`/`tabId` dans `auth` ; handshake à 4 trames |
| Visibilité | `is_public`, `GET/PATCH /users/me/visibility`, filtrage de présence, `watch` | bascule dans l'interface, contacts privés mémorisés |
| Codes de fermeture | 4401 → renouveler le jeton | `onAuthExpired` immédiat, reconnexion à délai croissant |

**Causes d'instabilité corrigées** (instabilité « des fois oui, des fois non ») :

1. **Clés privées mises à zéro (cause principale).** `login()` rappelait `setUnlockedIdentity()` avec l'objet déjà en cache ; la fonction commençait par effacer (`fill(0)`) les clés de cet objet, puis le stockait. La signature suivante était calculée avec une clé nulle → `401 authentication failed`. Arrivait à la 2ᵉ tentative après un échec réseau, ou juste après une restauration JSON. Correctif : ne rien effacer si c'est le même objet.
2. **Un seul cookie de rafraîchissement par navigateur.** Avec deux comptes dans deux onglets d'un même navigateur : recharger l'onglet d'Alice le transformait en Bob ; déconnecter Bob déconnectait Alice ; la déconnexion pouvait révoquer la session de l'autre compte. Correctifs : propriétaire attendu du cookie (`setSessionOwner`), refus d'un JWT d'un autre compte, jamais de bascule de compte au rechargement (retour au formulaire, nom prérempli), messages inter-onglets nommant le compte, plus d'appel à `/auth/logout` si le cookie appartient à quelqu'un d'autre.
3. **Limites de débit du serveur** : 5 inscriptions/h et 20 connexions/15 min suffisent à produire des échecs. Message explicite ; en développement, `RATE_LIMIT_OFF=1` côté serveur.
4. **Envoi hors ligne** : l'absence prolongée effaçait le ratchet après 60 s ; chaque lecture d'une boîte **vide** levait « Identifiant de message retourné par le serveur invalide » (le client refusait `next_after: "0"`) ; un seul message d'une ancienne session **bloquait toute la boîte** (`break`) ; clés React dupliquées (doublons possibles). Tout est corrigé.

---

# TRANSVERSAL

## 16. Tests et vérifications

**Résultats mesurés** lors de l'analyse de l'archive (Node 22, Postgres 16) :

| Suite | Commande | Résultat |
|---|---|---|
| Serveur **sans** base | `cd server/src && npm test` | **61 passent, 0 échec, 12 sautés** (73 tests) : les tests qui exigent Postgres ou Redis sont automatiquement sautés |
| Serveur **avec** une base jetable | idem avec `TEST_DATABASE_URL` et `TEST_APP_DATABASE_URL` | **96 passent, 0 échec, 13 sautés** (109 tests : les 12 tests de haute disponibilité et le test `/health` en 503 sont sautés) |
| Serveur **avec** base **et** Redis | idem + `TEST_REDIS_URL` (`npm run test:redis`) | **108 passent, 0 échec, 1 sauté** (109 tests) : haute disponibilité comprise, et toute la suite passerelle rejouée sur le backend Redis |
| Client | `cd client && npm ci && npm test` | **174 tests passent**, 0 échec |
| Client, compilation | `npm run build` | **réussie** : `index-*.js` 487,97 kB (gzip 153,68 kB) |
| Client, lint | `npm run lint` | **0 erreur, 0 avertissement** (11 erreurs et 1 avertissement avant correction, §18) |

**Serveur** : exécuteur natif `node:test` (aucune dépendance). `test/setup.js` s'exécute en premier : désactive les limites, fournit un `OTP_PEPPER` de test, et pointe `DATABASE_URL` sur un port mort tant que `TEST_DATABASE_URL` n'est pas fourni : **les tests ne peuvent jamais toucher vos vraies données**.

```bash
npm test               # tout
npm run test:unit      # fonctions pures
npm run test:coverage  # tout + couverture
```

| Fichier | Tests | Postgres | Ce qu'il prouve |
|---|---|---|---|
| `unit/validation.test.js` | 8 | non | Nom d'utilisateur, base64 strict, entiers, e-mail |
| `unit/frames.test.js` | 8 | non | Tailles fausses rejetées, `from` forgé jeté, UUID v4, `hs_confirm` |
| `unit/mailer.test.js` | 12 | non | Options SMTP (Gmail, 465, IPv4, STARTTLS), expéditeur, anti-injection d'en-tête, repli de développement |
| `unit/relay_budget.test.js` | 7 | non | Seaux de jetons de relais, recharge, classes, isolement par utilisateur |
| `unit/watch_budget.test.js` | 4 | non | Anti-devinette des noms privés, recharge, budget par utilisateur |
| `integration/app.test.js` | 9 | non (1 test `/health` selon la base) | 404, JSON invalide 400, 413, en-têtes helmet, 401 sans jeton, `TRUST_PROXY` |
| `integration/ha.test.js` | 12 | **Redis** | Présence, diffusion, handshake complet entre deux instances, budgets partagés, instance morte, perte de données Redis, arrêt propre |
| `integration/gateway.test.js` | 9 | non | 4401, contrôle d'Origin, relais avec `from` posé par le serveur, présence, **routage multi-onglet des handshakes**, transfert présence → chat, **présence des comptes privés** |
| `integration/relay_rate_limit.test.js` | 4 | non | Inondation coupée (`RATE_LIMITED`), budget par utilisateur et non par socket, seau `hs_*` plus strict, fermeture 1008 |
| `integration/email.test.js` | 15 | **oui** | Inscription avec e-mail, `PUT /auth/email` (preuve de clé, changement, suppression, SMTP en panne), récupération de bout en bout, 5 essais |
| `integration/security.test.js` | 21 | **oui** | Rejeu, expiration et course de nonce ; rotation du cookie ; anti-rejeu de messages ; isolation de boîte ; push `inbox` ; balayage SQL prouvant que le clair n'est jamais stocké ; contraintes ; privilèges du rôle applicatif |

Les tests qui exigent Postgres passent avec `TEST_DATABASE_URL` (base **jetable** : toutes les tables sont vidées) et `TEST_APP_DATABASE_URL` (même base, rôle applicatif) ; `test/README.md` donne les commandes bash et PowerShell. **Ils ont été exécutés pour la première fois lors de cette analyse, contre un vrai PostgreSQL 16, avec le schéma et le script de rôle de l'archive : tous passent** (le rapport précédent indiquait qu'ils n'avaient jamais tourné sur une vraie base).

**Client** : exécuteur natif `node --test test/*.test.js`, 174 tests, dont :

| Fichier | Tests | Sujet |
|---|---|---|
| `api.test.js` | 37 | Appels REST, e-mail, récupération, visibilité, boîte, erreurs |
| `session.test.js` | 17 | Machine d'état : handshake, tentatives, rotation, restauration |
| `socket.test.js` | 11 | Transport WebSocket authentifié |
| `crypto.test.js`, `e2e.test.js`, `attacks.test.js` | 9, 9, 9 | Primitives, bout en bout, attaques (signatures négatives, rejeu, substitution) |
| `encoding.test.js`, `modules.test.js`, `mailbox-contract.test.js` | 7, 8, 8 | Base64 canonique, modules, contrat de boîte |
| `key-version.test.js` | 10 | Les sept états de `assessKeyVersion` (récupération, rollback, changement inattendu…) |
| `offline-delivery.test.js` | 6 | Ouverture hors ligne, altération, usurpation, snapshot, `SLM2`, `next_after:"0"`, propriétaire du cookie, import JSON |
| `presence.test.js`, `session-resume.test.js`, `lifecycle.test.js` | 7, 7, 5 | Présence, reprise, cycle de vie |
| autres (annuaire, favoris, épingles, outbox, auth-storage, vue de conversation, validation, extensions futures, socket résilient, départ de session) | 2–4 chacun | — |

Un banc d'essai (`npm run bench`, `client/bench/bench.js`) mesure les opérations cryptographiques.

**Vérification de bout en bout** (déroulée par les auteurs avec un serveur Express + PostgreSQL + client Vite dans deux navigateurs Chromium, **non rejouée ici**) : inscription, six cycles déconnexion/connexion, rechargement ; deux comptes dans un navigateur ; premier message à un contact hors ligne puis lecture et réponse ; envoi après plus de 60 s d'absence ; export puis import JSON dans un navigateur vierge avec mauvais puis bon mot de passe.

---

## 17. Écarts corrigés dans ce rapport

Ce qui était faux ou périmé dans la version précédente, et ce que fait réellement le projet :

| # | Rubrique | Ancien rapport | Projet réel |
|---|---|---|---|
| 1 | Tables | 4 tables | **5** : `email_otps` en plus |
| 2 | Table `users` | 6 colonnes | + `is_public`, `email`, `email_verified`, `key_version`, `keys_updated_at`, `created_at` |
| 3 | Signature du bundle | « Pas de label de domaine : `x25519_pub ‖ kem_pub` » (cité comme limite) | **Étiquetée et liée au nom** : `bundle-v2`, `username`, `sign_pub`, `x25519_pub`, `kem_pub` avec préfixes de longueur (audit §4.2). La limite n'existe plus. |
| 4 | Noms de conteneurs | `ecc_db`, `ecc_app` | **`ecc_db`, `ecc_server`, `ecc_client`** (Caddy), + `ecc_redis` et `ecc_server_2` pour la haute disponibilité |
| 5 | Architecture | Express + WS + Postgres | + **Caddy / TLS automatique** dans le même Compose, client compilé servi par Caddy |
| 6 | « Pas de TLS dans la pile » | Limite connue | **Faux** : Caddy termine TLS (CA locale en dev, Let's Encrypt en prod, HSTS en prod). « HTTPS/WSS doit venir d'un proxy » n'est plus une limite. |
| 7 | Postgres | « publié sur 127.0.0.1 uniquement » | **Aucun port publié** ; c'est l'API qui est publiée sur `127.0.0.1:4040` |
| 8 | Handshake | 3 trames (`hs_hello`, `hs_response`, `hs_finish`) | **4 trames** : + `hs_confirm` (MAC de la racine) |
| 9 | Types de trames relayées | 8 types | **9** (`hs_confirm`) ; + `watch` (client → serveur) |
| 10 | Battement de cœur | ping toutes les 30 s, disparition en ~60 s | **10 s**, disparition en **≤ 20 s** |
| 11 | Première trame `auth` | `{type:"auth", token}` | + `channel`, `peer`, `tabId` |
| 12 | Présence | publique pour tous | **Filtrée** : comptes publics, ou privés suivis par nom exact (`watch`) ; `is_public` en mémoire, fail closed |
| 13 | Limites de débit WebSocket | non mentionnées | **Relais** (30 + 0,5/s ; 120 + 10/s ; fermeture 1008 après 50 refus) et **`watch`** (20 trames/min, seau de 500 noms) |
| 14 | Limites de débit HTTP | 5 routes | + e-mail (10/15 min ; 5/h par utilisateur), récupération (3/h ; 10/15 min), `/users` (120, 30, 60 par minute et par utilisateur) |
| 15 | Routes `/auth` | register, challenge, verify, refresh, logout, logout-all, me | + `GET/PUT /email`, `POST /email/confirm`, `POST /email/resend`, `POST /recovery/start`, `POST /recovery/complete` |
| 16 | Routes `/users` | `GET /users`, `GET /users/:username/keys` | + `?q=`, `?after=`, `?limit=`, en-tête `X-Next-After`, `GET/PATCH /users/me/visibility` ; la route des clés renvoie aussi `key_version` et `keys_updated_at` |
| 17 | `POST /auth/register` | 201 sans détail | Corps étendu (`is_public`, `email`) ; réponse `{username, is_public, email_verification}` |
| 18 | Réponses `/messages` | `{id}` ; `{duplicate:true}` | `{id, created_at}` ; `{id, created_at, duplicate:true}` ; ack → `{deleted}` ; défaut de lecture **50** |
| 19 | Droits du rôle applicatif | UPDATE refusé sur `users` | UPDATE **limité aux colonnes** `is_public, email, email_verified, sign_pub, x25519_pub, kem_pub, bundle_sig, key_version, keys_updated_at` ; + table `email_otps` |
| 20 | Variables `.env` | 13 | + `OTP_PEPPER` (obligatoire), `SMTP_*`, `MAIL_FROM`, `COOKIE_SECURE`, `HTTPS_PORT`, `CLIENT_PORT`, `PUBLIC_ORIGIN`, `VITE_*` |
| 21 | `ALLOWED_ORIGINS` | `http://localhost:5173` | Valeur de `.env` **ignorée sous Compose** : recalculée depuis `HTTPS_PORT` et `PUBLIC_ORIGIN` |
| 22 | Cookie `rt` | `Secure` en production | `Secure` si `COOKIE_SECURE=1`, forcé par Compose ; sinon par défaut en production |
| 23 | Familles de jetons | 7 jours / 30 jours | Inchangé, mais la limite de famille est la colonne `family_expires_at` |
| 24 | `fix-db.ps1` | « charge le schéma si absent ou refuse un ancien schéma » | **Applique maintenant 002 → rôle → 003** (§14) |
| 25 | Migrations | non mentionnées | `002_visibility_and_recovery.sql`, `003_email_update_grant.sql` |
| 26 | Tests serveur | « 26 tests passent sans base » ; `security.test.js` jamais exécuté | **61** sans base ; **96** avec PostgreSQL ; **108 sur 109** avec PostgreSQL et Redis (1 sauté volontairement) |
| 27 | Tests client | « 133 tests » | **174** tests, tous verts |
| 28 | Lint client | « 6 avertissements `set-state-in-effect` » | 11 erreurs et 1 avertissement constatés, **tous corrigés** : `npm run lint` est propre |
| 29 | Rafraîchissement du jeton | « Le client … ne bascule jamais … `sessionStorage` : nom du compte » | **Plus aucun nom dans `sessionStorage`** : compte déduit de `/auth/refresh` + `/auth/me`, étiquettes HMAC opaques |
| 30 | Ouverture hors ligne | `SLM2` (1188 o) | Confirmé ; ajout du détail du transcript, de `off-1`/`off-sig-1` et du compromis |
| 31 | Rotation | « 3 trames » | Confirmé ; ajout des signatures `rk-1/2/3`, de la dérivation, de la politique (30 s–1 h, 300 s, 100 msg) et de la fenêtre de 30 s |
| 32 | Chiffrement | « XChaCha20-Poly1305 » | + AAD canonique, remplissage 256 o, **choix `@noble/ciphers` au lieu de libsodium** (écart avec le guide, interopérabilité testée) |
| 33 | Récupération par e-mail | absente | Section 7 entière (principe, OTP, preuve `email-v1`, notifications, envoi SMTP) |
| 34 | Messages d'erreur d'aide | — | Ajout de `invalid_code`, `cooldown`, `mail_unavailable` et des codes WebSocket `RATE_LIMITED`, `HANDSHAKE_*` |
| 35 | Prochaines étapes | « nginx et haute disponibilité : demandé, pas fait » | Caddy **fait** ; haute disponibilité (deux instances + Redis) **faite** (§10, §13) |
| 36 | Dépôt | serveur « du 29 octobre » seul, client « du 31 octobre … serveur non modifié » | L'archive contient **le serveur modifié** (e-mail, visibilité, budgets de débit, étiquette du bundle) et le client réaligné : plus de décalage entre les deux |

---

## 18. Incohérences de l'archive : état après nettoyage

Défauts **du projet** repérés lors de l'analyse, avec ce qui a été fait.

| # | Défaut | État |
|---|---|---|
| 1 | **Le `.env` est dans l'archive** avec de vraies valeurs (secrets, identifiants SMTP). | **À faire par vous** : régénérer tous les secrets (mots de passe PostgreSQL et Redis, clés JWT, `OTP_PEPPER`, mot de passe d'application SMTP) et ne plus joindre `.env` à une archive. L'archive livrée ne contient **pas** de `.env`. |
| 2 | `server/src/db/seed_description.txt` décrivait un ancien schéma. | **Supprimé.** |
| 3 | `Readme.md` : fichiers `CHANGES-*.md` absents, route `GET /users/me` inexistante, affirmations périmées sur `auth.js` et sur « aucune modification du dossier `server/` ». | **Réécrit.** |
| 4 | Commentaires périmés (`ecc_app`, « quatre tables », `db/seeder.sql`, nom du `package.json`). | **Corrigés** ; le paquet serveur s'appelle `ecc_server`. |
| 5 | `.env.example` : valeurs de développement (`ALLOWED_ORIGINS`, `NODE_ENV`). | **Commenté** (la première est ignorée sous Compose) ; ajout de `REDIS_PASSWORD`, `UPSTREAMS`, `REDIS_URL`, `INSTANCE_ID`. |
| 6 | Lint client : 11 erreurs `set-state-in-effect`, 1 avertissement `exhaustive-deps`. | **Corrigés.** Techniques : état dérivé pendant le rendu (`services/use-on-change.js`), `setTimeout(0)` pour les premiers balayages, mises à jour dans les callbacks de promesse. Comportements conservés, 174 tests verts. |
| 7 | `key_version` inutilisé par le client. | **Exploité** (§15.7). |
| 8 | `fix-db.ps1` ignorait 002 et le service `client`. | **Corrigé** (§14). |
| 9 | Incohérence de noms d'utilisateur entre `auth.js` et `users.js`/`frames.js` (point soulevé par le sujet). | **Déjà cohérent côté serveur** : toutes les routes passent par `isValidUsername` (`^[a-z0-9_]{3,20}$`). Seul le texte du `Readme.md` était périmé. Le client applique le même sous-ensemble sûr. |
| 10 | Aucun test client dans un navigateur réel. | **Inchangé** : les tests simulent le relais et le stockage. |

---

## 19. Limites connues et suite

### Limites à énoncer dans le rapport

- **Handshake interactif ; ouverture hors ligne sans prékey.** Le handshake exige les deux utilisateurs en ligne. Le premier envoi vers un contact hors ligne utilise ses **clés long terme** (§15.5) : sa forward secrecy dépend des clés privées long terme du destinataire jusqu'à la première rotation interactive. Un vrai PQXDH (prékeys signées + prékeys à usage unique, déjà préparées comme point d'extension) reste à faire.
- **Pas de ratchet DH par message** : le ratchet est symétrique (une rotation hybride périodique remplace la racine) ; il n'y a pas de « post-compromise security » par message comme dans le Double Ratchet de Signal.
- **Métadonnées visibles par le serveur** : qui parle à qui, quand, tailles (atténuées par le remplissage de 256 o ; le `header` de 1188 o signale un premier message), liste des comptes publics, présence. Pas de « sealed sender ». Les comptes privés réduisent l'exposition de l'annuaire et de la présence.
- **Donnée personnelle** : l'adresse e-mail de récupération (facultative) est la seule donnée personnelle ; elle n'est jamais renvoyée en clair après inscription (version masquée seulement) et n'est utilisée que pour envoyer des codes (loi 09-08 citée dans le schéma). Conséquence de conception : **qui contrôle l'adresse vérifiée peut remplacer les clés du compte** ; le changement d'adresse exige donc une preuve de la clé d'identité et prévient l'ancienne adresse, et le client avertit en cas de changement de `sign_pub` (TOFU).
- **Redis, point de défaillance unique de la présence** : si Redis tombe, les instances continuent de servir REST et les sockets existants, mais présence et relais **entre instances** sont dégradés jusqu'au retour de Redis (resynchronisation automatique) ; les limiteurs HTTP **refusent** les requêtes (fail closed). Pas de Redis Sentinel ni Cluster. Une perte d'un message pub/sub (publication sans abonné) n'est pas rejouée : le client rétablit la présence au prochain `watch`/reconnexion, et la boîte aux lettres PostgreSQL garantit que les **messages** ne se perdent pas.
- **PostgreSQL unique** : la haute disponibilité couvre la couche applicative, pas la base (pas de réplica).
- **Jetons d'accès non révocables** avant leur expiration de 15 minutes (y compris après `logout-all` ou une récupération de compte).
- **Un seul cookie `rt` par navigateur** : deux comptes simultanés dans un même navigateur se « volent » le renouvellement ; le client le détecte et l'explique, la vraie solution est un profil/navigateur par compte ou, côté serveur, un cookie par compte (`rt_<username>`).
- **TLS** : fourni par Caddy ; en local, CA locale à installer une fois (`trust-caddy-ca.ps1`), en prod Let's Encrypt.
- **Bibliothèques jeunes** : `@pq-jwt/core` (1.0.6) et `@noble/post-quantum` (0.7.1) ; leur état d'audit est à vérifier et à citer. `@noble/ciphers` remplace libsodium (écart avec le guide, justifié et testé).
- **Effacement mémoire au mieux** : `.fill(0)` n'efface pas les copies internes du moteur JavaScript, et les chaînes sont immuables.


---

# PARTIE C : ANALYSE DE SÉCURITÉ

## 20. Modèle de menace

### Biens à protéger

| Bien | Où il vit | Exigence |
|---|---|---|
| Contenu des messages | chiffré dans le navigateur ; `messages.ciphertext` côté serveur | confidentialité, intégrité, authenticité |
| Clés privées d'identité (Ed25519, X25519, ML-KEM-768) | navigateur seulement (IndexedDB, chiffrées par mot de passe) | jamais envoyées au serveur |
| Clés de session (racine, chaînes, clés de message) | mémoire du navigateur + snapshot chiffré | confidentialité persistante, éphémères |
| Annuaire de clés publiques | `users` | authenticité (bundle signé, TOFU, numéro de sécurité) |
| Métadonnées (qui, quand, taille, présence) | serveur | minimisées, non cachées |
| Comptes et sessions | `refresh_tokens`, JWT ML-DSA-65 | pas d'usurpation, pas de rejeu |

### Adversaires et ce qu'on leur oppose

| Adversaire | Capacités supposées | Protection | Reste exposé |
|---|---|---|---|
| **Réseau passif** (Wi-Fi, FAI) | Observe tout le trafic | TLS 1.3 (Caddy) **puis** chiffrement de bout en bout : même TLS cassé, le contenu reste chiffré | Adresses IP, volume et horaires |
| **Réseau actif** (MITM) | Modifie, rejoue, retarde | TLS ; toutes les trames de handshake sont signées (Ed25519) et liées au transcript ; AAD sur chaque message ; `hs_confirm` ; compteur anti-rejeu | Déni de service (coupure) |
| **Serveur curieux ou compromis** (honnête mais curieux, ou piraté) | Lit la base, les journaux, Redis ; relaie ou supprime des trames | Ne voit que du chiffré ; ne peut pas forger une signature ; l'annuaire est signé par chaque propriétaire (`bundle_sig` étiqueté et lié au nom) | Métadonnées ; **substitution de clés à la première rencontre** (TOFU) tant que le numéro de sécurité n'est pas comparé ; refus de service ; envoi de vieilles clés (détecté par `key_version` en baisse) |
| **Serveur activement malveillant** | Remplace une clé d'annuaire, retient ou rejoue des messages | Changement de `sign_pub` détecté (épinglage), numéro de sécurité lié aux trois clés, rejeu refusé (`REPLAY_DETECTED`), retard impossible à masquer (compteurs) | Premier contact non vérifié ; suppression silencieuse de messages |
| **Vol de la base** (sauvegarde, injection SQL) | Lit `users`, `messages`, `refresh_tokens` | Pas de clé privée ni de clair ; mots de passe absents du serveur (défi signé Ed25519) ; jetons de rafraîchissement **hachés** ; rôle applicatif à moindres privilèges, sans DELETE/DDL | Graphe social, adresses e-mail masquées en sortie mais présentes en base |
| **Vol d'un appareil** | Accès au navigateur déverrouillé | Clés privées chiffrées par mot de passe ; historique chiffré ; remplissage mémoire au mieux | Appareil déverrouillé = tout (limite commune à toutes les messageries) |
| **Compromission d'une clé à long terme (futur)** | Obtient `signPriv`/clés privées plus tard | Forward secrecy après rotation (clés éphémères neuves, §15.6) | Premier envol hors ligne (§15.5) et **historique local** (voir §22 : dérivé de `signPriv`) |
| **Attaquant « stocker maintenant, déchiffrer plus tard »** (ordinateur quantique) | Archive tout | Échange **hybride** X25519 + ML-KEM-768 : il faut casser les deux | Signatures Ed25519 non post-quantiques (authentification, pas confidentialité) ; JWT en ML-DSA-65 |
| **Attaquant sur le compte** (vol de l'e-mail de récupération) | Contrôle la boîte mail | Récupération = **nouvelles** clés (anciennes conversations perdues, rien déchiffré), `key_version` + 1, jetons révoqués, avertissement du contact (« a récupéré son compte »), notification e-mail | Usurpation d'identité **visible** par les contacts attentifs mais pas empêchée |
| **Utilisateur malveillant** | Inonde, devine des comptes privés | Limites de débit HTTP et WebSocket (partagées via Redis), budget `watch`, comptes privés non listés | — |
| **Attaquant sur le cluster** (accès à Redis) | Lit/écrit Redis | Redis sans port publié, mot de passe, état volatil sans secret : il peut perturber la présence et le routage, pas lire ni forger de contenu | Déni de service |

### Hors périmètre (assumé)

Logiciel malveillant sur l'appareil, XSS dans le client (atténué par une CSP stricte sans `unsafe-inline` pour les scripts, mais le risque existe pour tout client web), canal auxiliaire (temps, énergie), contrainte légale sur l'opérateur, analyse de trafic par un adversaire global.

### Frontières de confiance

```mermaid
flowchart LR
  subgraph T["Zone de confiance : appareil de l'utilisateur"]
    K[Clés privées<br/>texte clair]
  end
  subgraph U["Zone NON fiable pour la confidentialité"]
    C[Caddy] --- S[Serveurs] --- R[(Redis)] --- D[(PostgreSQL)]
  end
  T -- "uniquement : clés publiques signées, chiffrés, signatures" --> U
```

Le serveur est **fiable pour la disponibilité et la correction** (validation, limites, anti-rejeu), **pas pour la confidentialité** : c'est ce qui motive tout le reste.

## 21. Diagrammes de séquence

### 21.1 Handshake interactif (les deux en ligne) : 4 trames

```mermaid
sequenceDiagram
  participant A as Alice (navigateur)
  participant S as Serveur / Caddy
  participant B as Bob (navigateur)
  Note over A,B: Chacun connaît la clé d'identité Ed25519 de l'autre (annuaire + épinglage)
  A->>A: eA (X25519 éphémère), sid aléatoire
  A->>S: hs_hello {sid, eA_pub, sigA}
  S->>B: relais (from posé par le serveur , route {Alice,Bob,sid} → socket d'Alice)
  B->>B: vérifie sigA , génère eB (X25519) et (ekB, dkB) ML-KEM éphémères
  B->>S: hs_response {sid, eB_pub, ekB, sigB}
  S->>A: relais vers l'onglet exact qui a initié
  A->>A: vérifie sigB , ss_x = X25519(eA, eB) , (ct, ss_k) = Encaps(ekB)
  A->>A: root = HKDF(ss_k ‖ ss_x, SHA-256(transcript), "…/root")
  A->>S: hs_finish {sid, ct, sigA2}
  S->>B: relais
  B->>B: vérifie sigA2 , ss_k = Decaps(dkB, ct) , ss_x = X25519(eB, eA) , même root
  B->>S: hs_confirm {sid, HMAC(root, "…/hs-confirm" ‖ sid)}
  S->>A: relais
  A->>A: vérifie le MAC : état keyReady, messages débloqués
  Note over A,B: Les secrets intermédiaires sont écrasés dès que root est dérivée
```

### 21.2 Rotation de clés (rekey) : 3 trames

```mermaid
sequenceDiagram
  participant A as Initiateur
  participant S as Serveur
  participant B as Répondeur
  Note over A,B: Déclenchée par temps (défaut 300 s), compteur (100 messages) ou manuellement
  A->>S: rekey_init {epoch+1, nouvelle eA, sig « rk-1 »}
  S->>B: relais
  B->>S: rekey_response {nouvelle eB, ekB neuve, sig « rk-2 »}
  S->>A: relais
  A->>S: rekey_finish {ct, sig « rk-3 »}
  S->>B: relais
  Note over A,B: newRoot = HKDF(ss_k ‖ ss_x, salt = ancienne racine, info = "…/rekey" ‖ epoch)
  Note over A,B: nouvelles chaînes A→B et B→A , l'ancienne chaîne de réception est gardée 30 s
```

### 21.3 Premier message à un contact hors ligne (SLM2)

```mermaid
sequenceDiagram
  participant A as Alice
  participant S as Serveur
  participant B as Bob (hors ligne)
  A->>S: GET /users/bob/keys
  S-->>A: sign_pub, x25519_pub, kem_pub, bundle_sig, key_version
  A->>A: vérifie bundle_sig (clé de Bob, liée au nom) et l'épinglage TOFU
  A->>A: ss_x = X25519(eA, x25519_pub_B) , (ct, ss_k) = Encaps(kem_pub_B)
  A->>A: root = HKDF(…, SHA-256("off-1" ‖ transcript)) , sig = Ed25519("off-sig-1" ‖ transcript)
  A->>S: POST /messages {header = SLM2 ‖ eA_pub ‖ ct ‖ sig (1188 o), ciphertext}
  S->>S: stocke (ne lit rien d'autre que les tailles)
  Note over B: plus tard
  B->>S: GET /messages (ou push « inbox »)
  S-->>B: header + ciphertext
  B->>B: vérifie sig (TOFU), Decaps + X25519 → même root, déchiffre
  B->>B: sauvegarde l'historique chiffré, puis ACK
  B->>S: POST /messages/ack
```

### 21.4 Haute disponibilité : relais entre deux instances

```mermaid
sequenceDiagram
  participant A as Alice
  participant C as Caddy (ecc_client)
  participant S1 as ecc_server
  participant R as Redis
  participant S2 as ecc_server_2
  participant B as Bob
  A->>C: WSS /ws
  C->>S1: least_conn
  B->>C: WSS /ws
  C->>S2: least_conn
  S1->>R: register(Alice → ecc_server, socket)
  S2->>R: register(Bob → ecc_server_2, socket)
  R-->>S1: événement présence (Bob en ligne)
  A->>S1: hs_hello pour Bob
  S1->>R: routeCreate(Alice:Bob:sid → ecc_server/socket)
  S1->>R: lookup(Bob) → ecc_server_2/socket
  S1->>R: publie sur ecc:i:ecc_server_2
  R-->>S2: trame
  S2->>B: hs_hello
  B->>S2: hs_response
  S2->>R: routeClaim(Alice:Bob:sid) (atomique)
  S2->>R: publie sur ecc:i:ecc_server
  R-->>S1: trame
  S1->>A: hs_response (onglet exact d'Alice)
```

### 21.5 Récupération de compte

```mermaid
sequenceDiagram
  participant U as Utilisateur
  participant S as Serveur
  participant M as E-mail vérifié
  participant K as Contact
  U->>S: POST /auth/recovery/start
  S->>M: code à usage unique (HMAC + poivre, 5 essais)
  U->>U: génère de NOUVELLES clés, signe le bundle
  U->>S: POST /auth/recovery/complete {code, nouveau bundle}
  S->>S: clés remplacées, key_version + 1, défis brûlés, jetons révoqués
  S->>M: notification
  K->>S: GET /users/<nom>/keys
  S-->>K: nouvelle sign_pub, key_version + 1
  K->>K: « ce contact a récupéré son compte » , la clé n'est acceptée que sur décision explicite
```

## 22. Arbre de dérivation HKDF

Toutes les étiquettes commencent par `secure-messenger/v1/`. Le hachage est SHA-256.

```mermaid
flowchart TD
  IKM["ss_mlkem ‖ ss_x25519<br/>(64 octets, handshake interactif ou SLM2)"] -->|"HKDF, salt = SHA-256(transcript), info = …/root"| ROOT["racine (32 o)<br/>epoch 0"]
  ROOT -->|"HKDF, salt = sid, info = …/chain-A->B"| CAB["chaîne A→B"]
  ROOT -->|"HKDF, salt = sid, info = …/chain-B->A"| CBA["chaîne B→A"]
  CAB -->|"info = …/msg"| MK1["clé de message n (XChaCha20-Poly1305)"]
  CAB -->|"info = …/next"| CAB2["chaîne A→B suivante<br/>(l'ancienne est écrasée)"]
  CAB2 --> MK2["clé de message n+1 …"]
  CBA -->|"info = …/msg"| MK3["clés de message B→A …"]
  ROOT -->|"rotation : HKDF(ss_mlkem' ‖ ss_x25519', salt = racine, info = …/rekey ‖ epoch)"| ROOT2["nouvelle racine<br/>epoch + 1"]
  ROOT2 --> CAB3["nouvelles chaînes A→B / B→A …"]
  ROOT -->|"HMAC, info = …/hs-confirm ‖ sid"| CONF["preuve hs_confirm"]
  SIGN["clé privée d'identité Ed25519 (signPriv)"] -->|"HKDF, salt = « secureline/history/v1 », info = propriétaire|pair"| HIST["clé de l'historique local (32 o)"]
```

Lecture :

- **Racine → chaînes** : deux chaînes directionnelles (`A→B`, `B→A`), de sorte que les deux sens ne partagent jamais de clé de message. Par message, la clé de message et la chaîne suivante sont deux sorties **différentes** (`msg`, `next`) : connaître une clé de message ne donne pas la chaîne.
- **Racine → nouvelle racine** : à chaque rotation, un **nouveau** secret hybride (clés éphémères neuves) est combiné avec l'ancienne racine comme sel. La nouvelle racine dépend donc des deux : un attaquant qui connaît l'ancienne racine mais pas les nouveaux secrets éphémères ne peut pas la calculer (forward secrecy ; voir les limites §23 pour la post-compromission).
- **Racine → preuve de confirmation** : un MAC, pas une clé de chiffrement ; il prouve aux deux côtés qu'ils ont la **même** racine avant d'utiliser quoi que ce soit.
- **Clé de l'historique** : **écart à signaler avec honnêteté**. Le guide demande une clé d'historique issue de la racine ; dans cette implémentation (`services/chat-history.js`), elle est dérivée de la **clé privée d'identité** (`signPriv`) avec un sel dédié et le couple `propriétaire|pair` comme info. Raison : l'historique doit rester lisible **après** les rotations et les redémarrages, alors que la racine change à chaque rotation et que les chaînes sont détruites. Conséquence : l'historique **ne bénéficie pas de la forward secrecy** de la session ; une compromission de `signPriv` ouvre l'historique stocké sur l'appareil (pas les messages en transit déjà effacés de la boîte). Le séparateur de domaine `secureline/history/v1` garantit que la clé n'est jamais réutilisée pour une autre fonction.
- **Séparation de domaine** : chaque usage a une étiquette distincte (`root`, `chain-*`, `msg`, `next`, `rekey`, `hs-confirm`, `safety-number`, `bundle-v2`, `email-v1`, `history/v1`) : aucune clé n'est utilisée dans deux rôles.

## 23. Comparaison avec Signal

| Aspect | Signal (X3DH/PQXDH + Double Ratchet) | Secureline |
|---|---|---|
| Établissement de session | **Asynchrone** : prékeys signées et à usage unique stockées sur le serveur | **Interactif** (4 trames, les deux en ligne) ; hors ligne : clés **long terme** du destinataire (pas de prékey à usage unique) |
| Post-quantique | PQXDH (X25519 + ML-KEM) à l'établissement ; SPQR (triple ratchet) plus récemment | **Hybride X25519 + ML-KEM-768** à l'établissement **et à chaque rotation** |
| Ratchet | **Double Ratchet** : DH à chaque aller-retour + chaînes symétriques | Chaînes **symétriques** + **rotation hybride périodique** (temps ou compteur) |
| Sécurité après compromission (« guérison ») | À chaque réponse | Seulement à la prochaine rotation réussie (≤ 300 s ou 100 messages par défaut) |
| Forward secrecy | Par message | Par message (chaîne) et par rotation ; **premier envol hors ligne** dépend des clés long terme |
| Messages hors ordre | Oui (clés sautées) | Oui (200 clés sautées max, usage unique) |
| AEAD | AES-256-CBC + HMAC (historique) / AES-GCM selon version | XChaCha20-Poly1305, AAD canonique, remplissage 256 o |
| Authentification | Clé d'identité long terme, numéro de sécurité 60 chiffres, QR | Ed25519 ; numéro de sécurité 60 chiffres ; épinglage TOFU ; `key_version` |
| Métadonnées | **Sealed sender**, minimisation poussée | Le serveur voit expéditeur, destinataire, horaires, tailles |
| Multi-appareils | Appareils liés | Un compte = un jeu de clés ; plusieurs onglets, pas d'appareils liés |
| Groupes | Oui | Non (hors périmètre) |
| Récupération de compte | PIN + stockage sécurisé | E-mail vérifié → **nouvelles** clés (aucun secret récupéré), contacts avertis |
| Architecture serveur | Service managé, clusters | Deux instances Express + Redis volatil + PostgreSQL |
| Audit | Protocole vérifié formellement, très audité | **Non audité** ; implémentation de cours |

**Ce que fait mieux Secureline** : rotation hybride post-quantique à chaque renouvellement (pas seulement à l'établissement) ; message de contrôle et politique de rotation visibles et réglables ; documentation du compromis hors ligne. **Ce que fait mieux Signal** : asynchronie, Double Ratchet, sealed sender, appareils liés, maturité et audit. Les différences sont des choix de périmètre (projet pédagogique) et non des innovations de sécurité.

## 24. Limites (synthèse)

Version courte, à citer telle quelle ; le détail est au §19.

1. **Pas de prékeys à usage unique** : le premier message hors ligne n'a pas la forward secrecy tant qu'une rotation interactive n'a pas eu lieu.
2. **Pas de ratchet DH par message** : la guérison après compromission n'a lieu qu'à la rotation, pas à chaque réponse.
3. **Historique local lié à la clé d'identité** (§22) : pas de forward secrecy pour ce qui est stocké sur l'appareil.
4. **TOFU** : la première rencontre d'un contact n'est protégée que si les numéros de sécurité sont comparés hors bande.
5. **Métadonnées visibles** par le serveur (qui, quand, taille, présence) ; pas de sealed sender.
6. **Signatures Ed25519** non post-quantiques : un adversaire quantique pourrait usurper une identité **à l'avenir**, mais pas déchiffrer rétroactivement.
7. **Récupération par e-mail** : qui contrôle l'adresse peut remplacer les clés du compte (détectable, non empêché).
8. **Jetons d'accès non révocables** pendant 15 minutes.
9. **Haute disponibilité partielle** : Redis et PostgreSQL restent uniques (§19) ; la couche applicative, elle, survit à la perte d'une instance.
10. **Aucun audit externe** ; bibliothèques cryptographiques récentes (`@noble/post-quantum` 0.7.x, `@pq-jwt/core` 1.0.x).
11. **Un seul cookie `rt` par navigateur** ; pas d'appareils liés ni de groupes.
