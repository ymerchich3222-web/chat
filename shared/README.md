# Python Secure Async Chat

Application de chat client-serveur asynchrone en Python (`asyncio`) intégrant un échange de clés éphémères et un chiffrement authentifié des communications.

## Architecture & Sécurité

- **Transport asynchrone :** Serveur multi-clients basé sur `asyncio` avec framing TCP personnalisé (préfixe de longueur sur 4 octets en big-endian).
- **Échange de clés éphémères :** Handshake **ECDH X25519** exécuté à chaque nouvelle connexion pour négocier une clé de session unique (aucune clé statique codée en dur).
- **Dérivation de clé :** **HKDF-SHA256** utilisé pour dériver une clé symétrique de 256 bits à partir du secret partagé.
- **Chiffrement authentifié :** **AES-256-GCM** avec un nonce aléatoire de 12 octets généré via `os.urandom` pour chaque message, garantissant confidentialité et intégrité.
- **Protection anti-DoS :** Vérification stricte de la taille des paquets avant lecture complète (limite de 4096 octets utiles + 28 octets d'en-tête cryptographique).

## Prérequis

- Python 3.10+
- Bibliothèque `cryptography`

## Installation

```bash
git clone [https://github.com/TON_PSEUDO/python-secure-chat.git](https://github.com/TON_PSEUDO/python-secure-chat.git)
cd python-secure-chat
pip install -r requirements.txt