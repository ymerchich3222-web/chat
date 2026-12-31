# Python Secure Async Chat

Application de chat client-serveur asynchrone en Python (`asyncio`) combinant un transport TCP chiffré et authentifié, un chiffrement de bout en bout (E2EE) pour les messages privés (`/mp`), des signatures d'identité `Ed25519` et un contrôle `TOFU` anti-MitM.

## Architecture & Sécurité

- **Transport asynchrone et framing JSON :** Serveur multi-clients basé sur `asyncio` avec préfixe de longueur sur 4 octets (`uint32` big-endian) et messages encapsulés en JSON.
- **Handshake authentifié (couche 1 — Client ↔ Serveur) :**
  - Échange de clés éphémères **ECDH X25519** à chaque nouvelle connexion (aucune clé statique codée en dur pour les sessions).
  - Authentification par signature **Ed25519** de la clé publique X25519 avec séparation de domaine (`handshake-v1`), vérifiée **avant** toute dérivation `HKDF`.
  - Dérivation d'une clé de session de 256 bits via **HKDF-SHA256** (`info = b"chat-session-v1"`).
  - Chiffrement authentifié **AES-256-GCM** avec nonce aléatoire de 12 octets (`os.urandom`) à chaque trame.
- **Chiffrement de bout en bout (couche 2 — `/mp` Client ↔ Client) :**
  - Deuxième paire **X25519** éphémère dédiée aux messages privés, dont la clé publique (liée au pseudo) est signée avec **Ed25519** (`e2ee-v1`) lors de l'inscription (`register`).
  - Dérivation d'une clé partagée par paire de correspondants via **HKDF-SHA256** (`info = b"chat-e2ee-v1"`) et chiffrement **AES-256-GCM** encodé en Base64.
  - Le serveur agit comme un relais aveugle pour les paquets `e2ee_mp` : il relaie `ciphertext` sans le déchiffrer et force les champs `from` et identité côté serveur.
- **Modèle TOFU (*Trust On First Use*) :** Épinglage local de l'empreinte **SHA-256** des clés publiques Ed25519 (serveur `server:<host>:<port>` et pairs `peer:<username>`) dans `keys/known_peers_<pseudo>.json` afin de lever une alerte si une clé change ultérieurement.
- **Cycle de vie des clés & reconnexions :**
  - Purge des états côté serveur à la déconnexion (`clients`, `ciphers`, `public_key`, `ADMINS`) et diffusion d'un événement `peer_left`.
  - Invalidation et rafraîchissement dynamique du cache `peer_ciphers` côté client lorsqu'un pair se reconnecte avec une nouvelle clé X25519.
  - Refus propre des pseudos déjà actifs via un paquet structuré `error` (`USERNAME_TAKEN`).
- **Protection anti-DoS :** Vérification stricte de la longueur avant lecture complète du corps TCP (`MAX_SIZE = 8192` octets utiles en JSON/Base64 + `28` octets d'overhead cryptographique = `8220` octets max ; rejet immédiat si la taille est `<= 28` ou `> 8220`).

## Structure du projet

```text
python-secure-chat/
├── shared/
│   ├── config.py          # Hôte, port, limites anti-DoS, contextes HKDF/signature, KEYS_DIR
│   ├── crypto.py          # Handshake 128 o, X25519, AES-GCM, E2EE, Ed25519 et TOFU
│   └── protocol.py        # Framing TCP 4 octets, send_json / recevoir_json
├── server/
│   ├── client_handler.py  # Cycle de vie client, validation register, relais aveugle e2ee_mp
│   └── main_server.py     # Point d'entrée asyncio.start_server
├── client/
│   ├── chat_interface.py  # Envoi/réception JSON, E2EE /mp, file pending_messages, vérif. TOFU
│   └── main_client.py     # Chargement identité client et orchestration des tâches asyncio
├── tests/
│   └── security_audit.py  # Script d'audit anti-DoS et altérations 1 octet (à ajouter/lancer)
├── requirements.txt       # Dépendance cryptography
└── .gitignore             # Exclut keys/, *.key, known_peers*.json, .env, __pycache__/
```

## Spécification du protocole

### Bundle de handshake initial (128 octets par direction)

| Segment | Taille | Rôle |
|---|---|---|
| `x25519_pub` | 32 octets | Clé publique X25519 éphémère de session |
| `ed25519_pub` | 32 octets | Clé publique Ed25519 d'identité persistante |
| `signature` | 64 octets | Signature Ed25519 de `b"handshake-v1\|" + x25519_pub` |

### Trame TCP chiffrée (après handshake)

| Champ | Taille | Rôle |
|---|---|---|
| `length` | 4 octets | Taille du bloc chiffré (`uint32` big-endian, comprise entre `29` et `8220`) |
| `nonce` | 12 octets | Nonce aléatoire unique généré via `os.urandom(12)` |
| `ciphertext` | Variable | Charge utile JSON encodée en UTF-8 puis chiffrée par AES-256-GCM |
| `tag` | 16 octets | Tag d'authentification GCM vérifié à la réception |

### Types de paquets JSON

| `type` | Direction | Rôle |
|---|---|---|
| `register` | Client → Serveur | Inscription avec `username`, `public_key` (X25519), `identity_key` (Ed25519) et `signature` |
| `chat` | Bidirectionnel | Messages du salon public et commandes serveur (`/list`, `/help`, `/auth`, `/quit`) |
| `server_msg` | Serveur → Client | Réponses et notifications système du serveur |
| `key_request` | Client → Serveur | Demande du bundle de clés E2EE signé d'un destinataire |
| `key_response` | Serveur → Client | Renvoi de la clé X25519, clé Ed25519 et signature du destinataire (ou `null` si hors ligne) |
| `e2ee_mp` | Bidirectionnel | Relais d'un message privé chiffré en E2EE (`ciphertext` opaque pour le serveur) |
| `peer_left` | Serveur → Clients | Notification de déconnexion pour purger le cache `peer_ciphers` |
| `error` | Serveur → Client | Erreur structurée avec `code` (ex. `USERNAME_TAKEN`) et `message` |

## Prérequis

- Python 3.10+
- Bibliothèque `cryptography`

## Installation

```bash
git clone [https://github.com/TON_PSEUDO/python-secure-chat.git](https://github.com/TON_PSEUDO/python-secure-chat.git)
cd python-secure-chat
python -m pip install -r requirements.txt
```

Pour activer la commande administrateur `/auth`, définis la variable d'environnement `MON_DE_PASS_SECRET` avant de lancer le serveur :

```powershell
# Windows (PowerShell)
$env:MON_DE_PASS_SECRET="votre_mot_de_passe_admin"
```

```bash
# Linux / macOS
export MON_DE_PASS_SECRET="votre_mot_de_passe_admin"
```

## Utilisation

Lance toujours les modules depuis la **racine du projet** (`python -m`) pour résoudre correctement les imports `shared/`, `server/` et `client/` :

```bash
# Terminal 1 : démarrer le serveur (écoute par défaut sur 127.0.0.1:9999)
python -m server.main_server

# Terminal 2+ : démarrer un ou plusieurs clients
python -m client.main_client
```

Au premier lancement, le dossier `keys/` est créé automatiquement avec `server_ed25519.key`, `<pseudo>_ed25519.key` et `known_peers_<pseudo>.json`. Pense à vérifier que `keys/` et `.env` figurent dans `.gitignore` avant de publier sur GitHub.

### Commandes disponibles

| Commande | Action |
|---|---|
| `/list` | Afficher la liste des utilisateurs connectés |
| `/mp <pseudo> <message>` | Envoyer un message privé chiffré de bout en bout (E2EE) |
| `/help` | Afficher l'aide des commandes |
| `/auth <mot_de_passe>` | S'authentifier comme administrateur (`MON_DE_PASS_SECRET`) |
| `/quit` | Quitter proprement la session |

## Tests de sécurité & Audit

- **Anti-DoS framing :** Envoi d'en-têtes annonçant `0`, `28` (`<= OVERHEAD`), `999999` (`> MAX_PACKET_SIZE`), ou d'une trame tronquée — seul le client fautif est déconnecté, le serveur reste disponible pour les autres utilisateurs.
- **Intégrité et authenticité :** Altération d'un octet dans le bundle de handshake de 128 octets (rejet sur `InvalidSignature` avant `HKDF`) ou dans une trame chiffrée (rejet sur `InvalidTag`), et remplacement de `keys/server_ed25519.key` pour déclencher l'alerte `TOFU`.
- **Inspection Wireshark :** Capture sur `tcp.port == 9999` (interface **Adapter for loopback traffic capture** / Npcap sous Windows). En envoyant deux fois le même message, aucun texte ni pseudo ne doit apparaître en clair et les deux trames produisent des octets différents grâce au renouvellement du nonce de 12 octets.

## Modèle de menace & limites connues

**Protégé par le protocole :**
- Écoute passive sur le réseau (confidentialité des échanges et résistance à la réutilisation de nonce).
- Altération en transit des paquets ou des clés publiques échangées (`AES-GCM` et `Ed25519`).
- Lecture du contenu des messages privés `/mp` par un serveur curieux (relais aveugle E2EE).
- Usurpation d'identité ou attaque MitM **après** le premier contact vérifié (`TOFU`).
- Attaques DoS basiques par taille de trame TCP invalide.

**Limites connues (contexte pédagogique) :**
- **Première connexion TOFU :** Sans comparaison manuelle hors bande des empreintes SHA-256, une interception active lors de la toute première rencontre peut être mémorisée.
- **Salon public et métadonnées :** Les messages publics (`chat`) et commandes sont lisibles par le serveur, qui voit également les pseudos, les horaires, les tailles de paquets et l'identité des interlocuteurs d'un `/mp`.
- **Stockage des clés locales :** Les clés privées `Ed25519` dans `keys/` sont enregistrées sans chiffrement par mot de passe pour simplifier les tests locaux ; elles ne doivent pas être partagées ni publiées.
- **Confidentialité persistante par message :** Les clés X25519 sont renouvelées à chaque connexion, mais il n'y a pas encore de *Double Ratchet* (renouvellement à chaque message comme dans Signal).