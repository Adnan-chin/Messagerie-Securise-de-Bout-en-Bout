# Messagerie sécurisée de bout en bout

Application web pédagogique de messagerie E2E utilisant une identité Ed25519, un échange hybride X25519 + ML-KEM-768, HKDF-SHA-256, XChaCha20-Poly1305 et une rotation de clés côté client.

Le dépôt sépare deux responsabilités :

- `client/` — interface React/Vite, identité locale IndexedDB, authentification REST, connexion WebSocket, handshake et chiffrement.
- `server/src/` — API Express, base PostgreSQL, annuaire de clés publiques, authentification JWT et relais WebSocket.

## Prérequis

Node.js 22+, npm et Docker Desktop avec Docker Compose. Depuis la racine du dépôt, copiez `.env.example` vers `.env`, puis renseignez les mots de passe PostgreSQL et Redis (`REDIS_PASSWORD`), les clés JWT et `OTP_PEPPER`. Ne publiez jamais `.env` ni les secrets de signature/JWT.

## Architecture Docker

| Conteneur | Service | Rôle |
|---|---|---|
| `ecc_db` | `db` | PostgreSQL 16 (schéma et rôle applicatif créés au premier démarrage) |
| `ecc_redis` | `redis` | Redis 7, sans persistance : état partagé entre les instances (présence, routes de handshake, compteurs de débit) |
| `ecc_server` | `server` | API Express + WebSocket, instance 1 |
| `ecc_server_2` | `server_2` | la même image, instance 2 (haute disponibilité) |
| `ecc_client` | `client` | Caddy : sert le client React compilé, termine TLS et répartit `/auth`, `/users`, `/messages` et `/ws` entre les instances |

Seul `ecc_client` publie des ports, **exactement deux** : HTTP (`HTTP_PORT`, 80 par défaut) et HTTPS (`HTTPS_PORT`, 443/TCP par défaut). Chaque ligne s'active ou se désactive en la (dé)commentant dans `docker-compose.yml` ; HTTP/3 (UDP) est désactivé pour ne pas ouvrir un troisième port. Ni la base, ni Redis, ni l'API ne sont joignables depuis l'extérieur (lignes `ports:` commentées pour le débogage).

## Démarrer le projet

```bash
cp .env.example .env              # remplir les secrets, puis :
docker compose up -d --build
# -> https://localhost
```

Sous PowerShell, utilisez `Copy-Item .env.example .env` à la place de `cp`. Aucun certificat à générer, aucun `chmod`. Caddy sert le client React compilé, relaie `/auth`, `/users`, `/messages` et `/ws` (WebSocket `wss://`) vers les instances du serveur, et gère seul les certificats ; le port HTTP redirige vers HTTPS.

**Une seule instance** (sans haute disponibilité) : `docker compose up -d --build db redis server client`. Caddy contrôle la santé de chaque instance (`/health`, toutes les 5 s) et n'envoie du trafic qu'à celles qui répondent.

**Haute disponibilité.** Les deux instances sont interchangeables : une connexion WebSocket peut tomber sur l'une ou l'autre, aucune session collante n'est nécessaire. Ce qui doit être vu par toutes est dans Redis : qui est en ligne et sur quelle instance, les routes des handshakes en cours (initiateur, onglet destinataire et répondant peuvent être sur des instances différentes), les compteurs de débit (HTTP et WebSocket). Toutes les instances doivent utiliser les mêmes `PQ_JWT_*` et le même `OTP_PEPPER` (c'est le cas : elles lisent le même `.env`). Si une instance s'arrête proprement, ses WebSocket reçoivent le code 1001 et les clients se reconnectent sur l'autre ; si elle tombe en panne, les autres instances la retirent au bout de 15 s et annoncent ses utilisateurs hors ligne. Sans `REDIS_URL` (développement sans Docker), le serveur fonctionne seul, en mémoire, comme avant.

**Dev (`CADDY_MODE=dev`, défaut)** : Caddy émet un certificat pour `localhost` avec sa CA locale. Pour que Windows lui fasse confiance (une seule fois, administrateur requis, UAC automatique) :

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\trust-caddy-ca.ps1
```

Le script copie uniquement le certificat **public** de la CA depuis le conteneur `ecc_client`, vérifie qu'il s'agit bien d'une CA « Caddy Local Authority », l'installe dans les racines de confiance de Windows, puis teste `https://localhost`. `-Uninstall` la retire, `-RemoveStale` supprime les anciennes CA Caddy. Edge et Chrome utilisent le magasin Windows ; Firefox exige `security.enterprise_roots.enabled=true`. Installer la CA dans Docker ne suffit pas : c'est le système hôte qui doit lui faire confiance.

**Production (`CADDY_MODE=prod`)** : dans `.env`, renseignez `CADDY_MODE=prod`, `DOMAIN=chat.votre-domaine.tld` (DNS vers le serveur), `ACME_EMAIL=vous@domaine.tld` et `NODE_ENV=production`, ouvrez les ports 80 et 443/tcp, puis `docker compose up -d --build`. Caddy obtient et renouvelle les certificats Let's Encrypt automatiquement ; ils sont conservés dans le volume `caddy_data` (à sauvegarder). Pour tester sans limite de débit : `ACME_CA=https://acme-staging-v02.api.letsencrypt.org/directory` (certificats non reconnus par les navigateurs).

**Sécurité des certificats** : aucune clé ni certificat dans git (`*.pem`, `*.key`, `*.crt`… sont ignorés) ; la clé de la CA locale reste dans le volume Docker et n'est jamais copiée ; le conteneur `ecc_client` ne reçoit pas les secrets de la base ; HSTS n'est activé qu'en production ; l'API et ses WebSocket restent limités aux origines HTTPS déclarées (calculées par Compose, surchargeables via `WS_ORIGINS`) ; cookie de rafraîchissement toujours `Secure` ; Redis exige un mot de passe et n'est sur aucun port public.

## Base de données : migrations et `fix-db.ps1`

Une base **neuve** n'a besoin de rien : `db/init/01_schema.sql` puis `02_app_role.sh` s'exécutent au premier démarrage. Pour une base **existante** créée avant les fonctions e-mail / visibilité, l'ordre est impératif :

1. `server/src/db/migrations/002_visibility_and_recovery.sql` (colonnes `email`, `key_version`…, table `email_otps`) ;
2. le rôle applicatif (`db/create_app_role.sql`), dont les droits nomment les colonnes créées à l'étape 1 ;
3. `server/src/db/migrations/003_email_update_grant.sql` (déjà couvert par l'étape 2, idempotent).

Le script `fix-db.ps1` fait exactement cela (détecte l'absence de `users.key_version`, applique 002, puis le rôle, puis 003), reconstruit Redis, les deux instances et le client, et vérifie `/health` de chaque instance :

```powershell
powershell -ExecutionPolicy Bypass -File .\server\src\fix-db.ps1          # conserve les données
powershell -ExecutionPolicy Bypass -File .\server\src\fix-db.ps1 -Reset   # repart d'une base vide
```

Les deux migrations sont idempotentes. **Réinitialiser uniquement la base** à la main (conserve la CA / les certificats) : `docker compose down`, `docker volume rm messagerie-e2e_pgdata`, `docker compose up -d --build`. Évitez `docker compose down -v` : il supprime aussi les volumes Caddy (dev : CA à réinstaller ; prod : certificats redemandés, risque de limites Let's Encrypt).

**Dépannage** : avertissement de certificat → relancer le script ; `ERREUR : CADDY_MODE=prod exige…` → compléter `.env` ; `REDIS_PASSWORD manquant` → l'ajouter à `.env` ; port 443 occupé → `HTTPS_PORT=8443` (l'URL devient `https://localhost:8443`) ; `docker compose logs client` / `logs server` / `logs server_2`.

**Terminal 2 — client (développement, Vite en HTTP) :**

```bash
cd client
npm ci
npm test
npm run dev
```

Ouvrez l’URL indiquée par Vite, généralement `http://localhost:5173`. Le proxy Vite redirige `/auth`, `/users`, `/messages` et `/ws` vers `http://localhost:4040` (publiez ce port en décommentant la ligne `ports:` du service `server`, ou lancez `node index.js` dans `server/src`). Pour une autre cible, définissez `VITE_PROXY_TARGET` dans l’environnement avant de lancer Vite.

## Tester avec deux utilisateurs

1. Ouvrez l’application dans deux profils de navigateur distincts (ou dans deux navigateurs).
2. Dans le premier, créez `alice`; dans le second, créez `bob`. Les identités privées sont locales à chaque navigateur.
3. Connectez-vous avec les deux comptes. Sélectionnez le contact dans la liste et ouvrez le fil.
4. Chez l’initiateur, cliquez sur **Connecter**. L’autre utilisateur reçoit une demande entrante ; il doit l’accepter pour envoyer `hs_response`.
5. Le handshake interactif utilise quatre trames (`hs_hello`, `hs_response`, `hs_finish`, `hs_confirm`). Alice ne passe à `keyReady` qu’après vérification du MAC de confirmation envoyé par Bob ; les messages applicatifs restent bloqués jusque-là. Après la fin du handshake, vérifiez que les messages s’échangent, puis essayez **Renouveler les clés** pour vérifier une rotation. Après un rekey, le client conserve jusqu’à 30 secondes l’ancienne chaîne de réception afin de traiter les messages de l’époque précédente déjà en transit.

Le client envoie le JWT dans l’en-tête `Authorization: Bearer ...` des appels REST. Pour le WebSocket, la toute première trame JSON contient `{ "type": "auth", "token": "…" }` ; les champs non secrets `channel`, `peer` et `tabId` identifient le rôle du socket et l’onglet propriétaire. Si une demande arrive sur le socket de présence du tableau de bord, seul le socket de conversation ouvert par l’onglet qui a reçu la demande peut reprendre le handshake après acceptation. Le jeton n’est pas placé dans l’URL. Le JWT d’accès expire après 15 minutes dans le serveur fourni et reste uniquement en mémoire : `sessionStorage` ne conserve que le nom du compte comme indication d’interface. Le jeton de rafraîchissement est un cookie `HttpOnly` géré par le serveur ; au rechargement, le client demande un nouveau JWT via ce cookie puis rétablit l’authentification WebSocket si la session est encore valide. Les snapshots de la clé racine et du ratchet E2E sont, eux, enregistrés dans IndexedDB chiffrés par AES-GCM avec une `CryptoKey` locale non extractible. Le client peut restaurer cet état dans le même profil de navigateur si les données locales sont toujours disponibles et que leur authentification réussit ; sinon, l’ancien état est rejeté et un nouveau handshake est nécessaire.

## Tests et vérifications

Client, depuis `client/` :

```bash
npm ci
npm test
npm run lint
npm run build
```

Serveur, depuis `server/src/` (`npm ci` d'abord). Sans base ni Redis, les tests d'intégration correspondants sont ignorés :

```bash
npm test                                   # unitaires + passerelle en mémoire
# avec PostgreSQL et Redis jetables (adresses d'exemple) :
TEST_DATABASE_URL=postgresql://postgres@127.0.0.1:5432/app_db_test \
TEST_APP_DATABASE_URL=postgresql://app_ecc:mdp@127.0.0.1:5432/app_db_test \
TEST_REDIS_URL=redis://127.0.0.1:6379 npm test
```

Avec `TEST_REDIS_URL`, toute la suite du relais WebSocket tourne sur le backend Redis, et `test/integration/ha.test.js` ajoute les scénarios multi-instances (présence, relais, handshake à quatre vols entre instances, budgets partagés, instance morte, perte des données Redis, arrêt propre).

Les tests couvrent notamment le Base64 canonique, le `sid` UUID v4 transmis sous forme de Base64 des 16 octets, les quatre vols du handshake et sa confirmation, les SID périmés, les tentatives bornées, les doublons, la coordination multi-onglets et le transfert contrôlé entre socket de présence et socket de conversation, la présence, les signatures négatives, la messagerie, le ratchet, la rotation et la boîte de livraison différée. Exécutez les commandes ci-dessus après `npm ci` pour vérifier l’état du code dans votre environnement.

## Hygiène mémoire des secrets cryptographiques

Les secrets intermédiaires du handshake hybride et de la rotation sont manipulés dans des `Uint8Array`. Après la dérivation de la clé racine HKDF, le client écrase explicitement avec `.fill(0)` les buffers sources ML-KEM/X25519, la copie IKM et le sel temporaire. Les copies IKM utilisées pour dériver la clé de l'historique ainsi que les buffers contenant ses octets en clair avant/après chiffrement sont également écrasés. Le nettoyage est répété dans les blocs `finally` des appels afin de couvrir également les chemins d'erreur.

Il s'agit d'un effacement au mieux : JavaScript, le moteur d'exécution et les bibliothèques cryptographiques peuvent créer des copies internes non accessibles à l'application. `.fill(0)` ne garantit donc pas l'effacement de toutes les copies physiques, et les chaînes JavaScript immuables ne peuvent pas être écrasées de cette manière.

## Limites connues

Le premier message vers un contact hors ligne peut utiliser le flux `startOffline` et les clés publiques signées du destinataire. Ce premier échange ne dispose pas de pré-clé à usage unique : sa confidentialité persistante dépend donc des clés privées long terme du destinataire. Une fois les deux clients en ligne, le handshake interactif et la rotation peuvent établir de nouveaux secrets éphémères ; la rotation reste différée tant que le pair est hors ligne.

Le détail (modèle de menace, diagrammes de séquence, arbre HKDF, comparaison avec Signal, limites) est dans `report_app.md`. Autres limites : Redis est un point de défaillance unique (sans lui, une instance renvoie 503 sur `/health` et Caddy la retire) ; Redis Cluster n'est pas pris en charge (Sentinel/réplica seulement) ; les messages pub/sub perdus ne sont pas rejoués (la présence se resynchronise à la prochaine connexion ou trame `watch`).
