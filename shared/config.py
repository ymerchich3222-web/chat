host="127.0.0.1"
port=9999
MAX_SIZE=8192 #en kilobytes donc enveron 8192 CARACTERE(json il prend 30% de taille de message)
NONCE_SIZE = 12
TAG_SIZE = 16
OVERHEAD = NONCE_SIZE + TAG_SIZE        # 28 bytes
MAX_PACKET_SIZE = MAX_SIZE + OVERHEAD   # 4124 bytes
E2EE_HKDF_INFO = b"chat-e2ee-v1"
