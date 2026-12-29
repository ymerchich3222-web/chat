import asyncio
import struct
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)#hadxi hwa creptographique scheems bax ghandirohm an5dmo b AES m3a nounce b stream ciphers bax n5dmo nfss lcle mais tb9a bzaf et aussi bax twli asra3 
#the X25519 makes us to construct our keys and destribute them with curve elliptique or diffi-hellman
async def handshake(reader, writer ):
    private_key = X25519PrivateKey.generate()#kansawb l public cle dyali bax ndiro diffe-helman w nsifto les cle dyalna mn b3d bax ndiro hybrid increption f balst man wliw kola mrra nsawbo kle statique kan5liw dakxi dynamique
    my_public_bytes = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)# it drives my public key frome my private one then it transforme it to a raw bytes
    writer.write(my_public_bytes) #it sends my public key into the network to reeceive theme
    await writer.drain()
    peer_public_bytes = await reader.readexactly(32)#we recieve the public key of our client 
    peer_public_key = X25519PublicKey.from_public_bytes(peer_public_bytes)#we collect the bytes that we received then we transforme theme to the public key that we are going to use  
    shared_secret = private_key.exchange(peer_public_key) #kansifto les cles dyalna f network kansifto l public infos w had le block kamel  w kandiro the deffi-hellman the version X25519
    session_key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b"chat-session-v1",
).derive(shared_secret)
    return AESGCM(session_key)