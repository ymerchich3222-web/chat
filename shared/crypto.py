import asyncio
import struct
import os
import base64
from cryptography.exceptions import InvalidTag,InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)#hadxi hwa creptographique scheems bax ghandirohm an5dmo b AES m3a nounce b stream ciphers bax n5dmo nfss lcle mais tb9a bzaf et aussi bax twli asra3 
#the X25519 makes us to construct our keys and destribute them with curve elliptique or diffi-hellman
from shared.config import E2EE_HKDF_INFO,NONCE_SIZE ,OVERHEAD,HANDSHAKE_SIG_CONTEXT
from cryptography.hazmat.primitives.asymmetric.ed25519 import(
    Ed25519PrivateKey,
    Ed25519PublicKey, 
)
import hashlib
import json

def generate_e2ee_keypair():
    privat=X25519PrivateKey.generate()
    public_bytes = privat.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_key_b64 = base64.b64encode(public_bytes).decode("ascii")
    return privat,public_key_b64
def derive_e2ee_cipher(my_private_key, peer_pub_b64: str) -> AESGCM:
    # 1. Convertir le texte Base64 reçu du JSON en 32 octets bruts
    peer_pub_bytes = base64.b64decode(peer_pub_b64, validate=True)

    # 2. Reconstruire l'objet clé publique X25519 de l'interlocuteur
    peer_pub_key = X25519PublicKey.from_public_bytes(peer_pub_bytes)

    # 3. Calculer le secret partagé (Diffie-Hellman Alice <-> Bob)
    shared_secret = my_private_key.exchange(peer_pub_key)

    # 4. Dériver une clé AES-256 propre dédiée à l'E2EE
    e2ee_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=E2EE_HKDF_INFO,
    ).derive(shared_secret)
        # 5. Retourner le moteur de chiffrement prêt à l'emploi
    return AESGCM(e2ee_key)
def encrypte_bytes(byte:bytes,aesgcm:AESGCM):
        nounce=os.urandom(NONCE_SIZE) #kola mra kat3tina wahd le noeud jdid bax n7toh m3a lkey dyalna w maw93x moxkil m3a had t5rbi9
        ciphertext=aesgcm.encrypt(nounce, byte, None)#hna kolxi m encripter fiha nounce wla les noueud dyali w tex lli gha n encripter mn b3d w hadxi 4ay 3awn mzyan
        return nounce+ciphertext
def decrypt_bytes(payload:bytes, aesgcm:AESGCM):
    l=len(payload)
    if l<OVERHEAD:# kan9raw text hwa lwl 7itax momkin ytissft fichier fih 2Go ou fih 9l min dakxi illi bghina w nti7o f ,axkill 5rin mnha t3tal dyal decrytio lwa7d sabab bsite
        print("la langeur de ce message est depasse les limites  ")#pour eviter les Dos
        raise ValueError
    nonce=payload[:NONCE_SIZE] #hna kan7ydo a partie dyal l nounce lli 3ndna w kanxofo l message w mn ba3d gha n diro decription w nxofo ax wa93
    ciphertext=payload[NONCE_SIZE:]# hna knxdo ghi cipher text 7itax cipher text kayn mn nounce_size 7t ll a5r dakxi 3lax
    try:
        return aesgcm.decrypt(nonce, ciphertext, None)#hna kan decipter le message dyali dakxi 3lax 
    except InvalidTag:
            print("Authentication failed: tampered packet or wrong key\n")
            raise ValueError
def encrypt_e2ee(text:str,peer_aesgcm):
    tex=encrypte_bytes(text.encode("utf-8"),peer_aesgcm)#bax l message dyali wli m9foule w may9drx 7ta server y9rah bax n assuriw privacy w n5rjou mn bab was3 w had star drnah 7itax aes-gcm kat5dm 3la les bytes o safi maxi 3la kolxi 
    return base64.b64encode(tex).decode("ascii") # on encode le text le text b64 et apres on le decode en des str
def decrypte_e2ee(ciphertxt_b64:str,peer_aesgcm):
    text = base64.b64decode(ciphertxt_b64, validate=True)#on decode le message
    return decrypt_bytes(text, peer_aesgcm).decode("utf-8")#peer_aesgcm hwa lmifta7 illi katxarkoh binathom bax dakxi ykon unique ghir binathom w kan7wloh l cahine des caractere
def load_or_creat_identity(path:str):
    if os.path.exixts(path):
        with open(path,"rb") as f:
            return Ed25519PrivateKey.from_private_bytes(f.read())
    os.makedirs(os.path.dirname(path) or "." ,exist_ok=True)
    priv=Ed25519PrivateKey.generate()
    raw=priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),  
    )
    with open(path,"wb") as f:
        f.write(raw)
        return priv
def sign_key_bundle(ed_priv:Ed25519PrivateKey,context:bytes,payload:bytes):
    return ed_priv.sign(context+b"|" + payload)
def verify_key_bundle(ed_pub_bytes:bytes,signature:bytes,context:bytes,payload:bytes):
    if len(ed_pub_bytes)!=32 or len(signature)!=64:
        raise ValueError("Taille Ed25519 invalide")
    ed_pub=Ed25519PublicKey.from_public_bytes(ed_pub_bytes)
    try:
        ed_pub.verify(signature,context + b"|" + payload)
    except InvalidSignature as err:
        raise ValueError("Signature Ed25519 inavlide (mitm possible)") from err
def check_tofu(peer_id:str,ed_pub_bytes:bytes,store_path:str):
    fp=hashlib.sha256(ed_pub_bytes).hexdigest
    known={}
    if os.path.exists(store_path):
        with open(store_path,"r",encoding="utf-8") as f:
            known=json.load(f)
    if peer_id not in known:
        known[peer_id]=fp
        os.makedirs(os.path.direname(store_path) or ".",exist_ok=True)
        with open(store_path,"w",encoding="utf-8")as f:
            json.dump(known,f,indent=2)
        print(f"[TOFU] Nouvelle empreint pour {peer_id}: {fp[:16]}......")
        return
    if known[peer_id]!=fp:
        raise ValueError(f"[alerte MitM] le cle de {peer_id} a change !")

async def handshake(reader, writer,identity_priv:Ed25519PrivateKey,expected_peer_id:str=None, tofu_path :str=None ):
    private_key = X25519PrivateKey.generate()#kansawb l public cle dyali bax ndiro diffe-helman w nsifto les cle dyalna mn b3d bax ndiro hybrid increption f balst man wliw kola mrra nsawbo kle statique kan5liw dakxi dynamique
    my_public_bytes = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)# it drives my public key frome my private one then it transforme it to a raw bytes
    my_ed=identity_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    sig=sign_key_bundle(identity_priv,HANDSHAKE_SIG_CONTEXT,my_public_bytes)
    writer.write(my_public_bytes+my_ed+sig) #it sends my public key into the network to reeceive theme and sifn it also to know if that is really me or just a sniffer
    await writer.drain()
    peer_public_bytes = await reader.readexactly(128)#we recieve the public key and the sign of the client 
    peer_x25519=peer_public_bytes[:32] #we extaruct the public key of the client 
    peer_ed=peer_public_bytes[32:64]# we extract the identity
    peer_sig=peer_public_bytes[64:128]#kan5rjou signature bax nt799o
    verify_key_bundle(peer_ed,peer_sig,HANDSHAKE_SIG_CONTEXT,peer_x25519)#kant799o mn signazure bax dakxi ykon hwa hadak
    if expected_peer_id and tofu_path:
        check_tofu(expected_peer_id,peer_ed, tofu_path) 
    peer_public_key = X25519PublicKey.from_public_bytes(peer_public_bytes)#we collect the bytes that we received then we transforme theme to the public key that we are going to use  
    shared_secret = private_key.exchange(peer_public_key) #kansifto les cles dyalna f network kansifto l public infos w had le block kamel  w kandiro the deffi-hellman the version X25519
    session_key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=b"chat-session-v1",
).derive(shared_secret)
    return AESGCM(session_key)