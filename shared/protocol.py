import asyncio
import struct
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from server.client_handler import ciphers
MAX_SIZE=4096 #en kilobytes donc enveron 4096 CARACTERE
NONCE_SIZE = 12

def creer_paquet(text: str,aesgcm:AESGCM):
    tex=text.encode("utf-8")
    l=len(tex)
    if l==0 or l>MAX_SIZE:
        raise ValueError
    nounce=os.urandom(NONCE_SIZE) #kola mra kat3tina wahd le noeud jdid bax n7toh m3a lkey dyalna w maw93x moxkil m3a had t5rbi9
    ciphertext=aesgcm.encrypt(nounce, tex, None)#hna kolxi m encripter fiha nounce wla les noueud dyali w tex lli gha n encripter mn b3d w hadxi 4ay 3awn mzyan
    payload=nounce+ciphertext
    ll=len(payload)
    header=struct.pack(">I",ll)
    return header+payload
async def envoyer_paquet(writer:asyncio.StreamWriter,text:str):
    aesgcm = ciphers.get(writer)#on cherche les cles dans le dict des cipher
    if aesgcm is None:
        return  # Sécurité : le client n'a pas encore fini son handshake ou est déconnecté
    tex = creer_paquet(text, aesgcm)
    try:
        writer.write(tex)
        await writer.drain()
    except ConnectionError:
        pass
async def recevoir_packets(reader:asyncio.StreamReader,aesgcm:AESGCM):
    a=await reader.readexactly(4)
    l=struct.unpack(">I",a)[0]#on recevoir la taille de message avant pour avoir est ce que le message et bien former ou non
    if l>MAX_SIZE+28 or l<=28:# to have a limite on our text intirly the encripted 
            print("la langeur de ce message est depasse les limites  ")#pour eviter les Dos
            raise ValueError
    message=await reader.readexactly(l)
    nonce=message[:NONCE_SIZE] #hna kan7ydo a partie dyal l nounce lli 3ndna w kanxofo l message w mn ba3d gha n diro decription w nxofo ax wa93
    ciphertext=message[NONCE_SIZE:]# hna knxdo ghi cipher text 7itax cipher text kayn mn nounce_size 7t ll a5r dakxi 3lax
    try:
        plaintext=aesgcm.decrypt(nonce, ciphertext, None)#hna kan decipter le message dyali dakxi 3lax 
    except InvalidTag:
        print("Authentication failed: tampered packet or wrong key\n")
        raise ValueError
    else:
        return plaintext.decode("utf-8")#ila daz kolxi hwa hadak kanxof le message illi gha wsliner   