import asyncio
from cryptography.hazmat.primitives import serialization
from shared.protocol import envoyer_paquet,recevoir_packets,send_json, recevoir_json
from shared.crypto import derive_e2ee_cipher,encrypte_bytes,encrypt_e2ee,sign_key_bundle,decrypt_bytes,decrypte_e2ee,verify_key_bundle,check_tofu
import base64
from shared.config import E22EE_SIG_CONTEXT
async def envoyer_message(writer,aesgcm,nickname,client_id,e2ee_pub_b64,peer_ciphers,pending_messges):
    id_pub_bytes=client_id.public_key().public_bytes(#kansawbou id dayl client dyalna bax nsiftoh w signiwh
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    id_pub_b64=base64.b64encode(id_pub_bytes).decode(ascii)
    e2ee_pub_bytes=base64.b64decode(id_pub_bytes,validate=True)
    sig_bytes=sign_key_bundle(
        client_id,
        E22EE_SIG_CONTEXT,
        nickname.decode("utf-8") +b"|" +e2ee_pub_bytes,
        )
    sig_64=base64.b64encode(sig_bytes).decode(ascii)
    await send_json(writer,{
                    "type":"register",
                    "username":nickname,#ici on envoi tout se forma json pour mettre tout les donne a une format ordonner
                    "public_key":e2ee_pub_b64,
                    "identity_key": id_pub_b64,
                    "signature":sig_64,},
                    aesgcm )
    while True:
        message=await asyncio.to_thread(input,"MESSAGE:  ")#en general kan7awlo ay function blocant bhal print sleep mohim ay fonction katw9f process dyal l5rin lwa7da monsajima m3ahom
        cleaned=message.strip()#list dyal les string lli kaykwno lya had mess
        if not cleaned:#hna drna b7al hka bach 7ta ila kano les espaces mayt7sbox ka text 
            continue
        if cleaned== "/mp" or cleaned.startswith("/mp"):
            parts=cleaned.split("",2)
            if len(parts)<3:
                print("Usage : /mp <pseudo> <message>")
                continue
            _, cible, text =parts
            text=text.strip()
            if not  cible or not text:#kanxofo wax lmotoal9y wla lmessage kaynin wla la
                print("Usage : /mp <pseudo> <message>")
                continue
            if cible==nickname:
                print("Erruer:impossible d'envoyer le message a toi meme")
                continue
            entry=peer_ciphers.get(cible)
            if entry is not None:
                ciphertext_b64=encrypt_e2ee(text,entry["cipher"])
                await send_json(writer, {
                    "type":"e2ee_mp",
                    "to":cible,
                    "ciphertext":ciphertext_b64,}, aesgcm)
            else:
                pending_messges.setdefault(cible,[]).append(text)
                await send_json(writer,{
                    "type":"key_request",
                    "target":cible,
                },aesgcm)
        else:
            await send_json(writer,{
                "type":"chat",
                "message":cleaned,
                },aesgcm)
        if cleaned=="/quit":#safi l2omor t7t saytara
            print("tu es encore de deconnecter")
            break
def _verify_and_update_peer(#had l fonction bax n veriyiw w nt799o mn les cle w l'identite dyal l user wla server illi kansifto lih
        username:str,
        pub_b64,
        id_b64,
        sig_b64,
        e2ee_priv,
        peer_ciphers:dict,
        tofu_path:str,


):
    if not all(isinstance(v,str) and v for v in (username,pub_b64,id_b64,sig_b64)):
        raise ValueError("champs de cle e2ee manque ou invalidde")
    x25519_bytes=base64.b64decode(pub_b64,validate=True)
    sig_bytes=base64.b64decode(sig_b64,validate=True)
    id_bytes=base64.b64decode(id_b64,validate=True)
    if len(x25519_bytes)!=32:
        raise ValueError("cle x25519 est invalide")
    payload=username.encode("utf-8")+ b"|"+ x25519_bytes
    verify_key_bundle(id_bytes,sig_bytes,E22EE_SIG_CONTEXT,payload)#hna knxofo la verification des cle wax utulisable w signature l 5assa bina
    check_tofu(f"peer:{username}", id_bytes,tofu_path)# kanxof lbsmma dyal lcle wax hya hadik wla w93 xi taghyor fi massra l20mor
    entry=peer_ciphers.get(username)
    if entry is None or entry["x25519"]!=pub_b64:#kant799o wax ba9i mkonicter wla deconnecta ila deconnecta ka connectiwh 3awd tani
        peer_aesgcm=derive_e2ee_cipher(e2ee_priv,pub_b64)#on creer les cles de ssesion pour envoyer les message
        peer_ciphers[username]={"cipher":peer_aesgcm,"x25519":pub_b64}#hna knaswbo lcle dyal user w les bytes dyalo
        return peer_aesgcm#kanrdo cle de ssesion 
    return entry["cipher"]# ila kan aslan mojoude kan rddo dakxi dyalo bla ay 3dab 
# la fonctionne kamla mbnya bax t799 mn les cles w presence dyal l user wax kan mconneter wla la bax y3awd ykriyer l ma3lomat dyalo bisohola tamma   
async def recevoir(reader,writer,aesgcm,e2ee_priv,peer_ciphers,pending_messages,tofu_path):
    try:
        while True:
            data=await recevoir_json(reader,aesgcm)
            if not isinstance(data,dict):#verification de forme de message est ce que ce message d'une forme json ou pas en cas il ya une detection bug seriuex in peux le fixer
                raise ValueError("paquet JSON inavalide")
            msg_type=data.get("type")#ici pour savoir de qu'il est le message est ce que de user ou de server ou broadcast etc
            if msg_type=="chat":
                sender=data.get("from","?")
                message=data.get("message","")
                print(f"\n[{sender}]: {message}")
            elif msg_type=="server":
                message=data.get("message","")
                print(f"\n[SERVER]: {message}")
            elif msg_type=="error":
                code=data.get("code","ERROR")
                message=data.get("message","")
                print(f"\n [ERRORE {code}]: {message}")#han bax nriportiw a5ta2 l user bax ytw9f wla y3awd ytconncta
                if code == "USERNAME_TAKEN":
                    break
            elif msg_type=="peer_left":
                peer=data.get("username")
                if isinstance(peer,str):
                    peer_ciphers.pop(peer,None)#hna ila 5rj w l cle dyalo t7dfat mn les donnes dyal server
                    if pending_messages.pop(peer,None):
                        print(f"\n [INFO]{peer} s'est deconnect (message en attente annuele)")
                    else:
                        print(f"\n [INFO]{peer} s'est deconnecte")
            elif msg_type=="key_response":
                target=data.get("username")#hna knt799o mn len nom dyal user
                if not isinstance(target,str):
                    continue
                pub_64=data.get("public_key")#hna kant799o mn le public key dyal le destainataire wax ba9i kayn f data dyal server o la la 
                if pub_64 is None:
                    pending_messages.pop(target,None)
                    print(f"\n [INFO] Utilisateur {target} hors ligne")
                    continue
                try:
                    peer_aesgcm=_verify_and_update_peer(target,
                                                        pub_64,
                                                        data.get("identify_key"),
                                                        data.get("signature"),
                                                        e2ee_priv,
                                                        peer_ciphers,
                                                        tofu_path,
                                                        )
                except ValueError as err:
                    peer_ciphers.pop(target,None)
                    pending_messages.pop(target,None)#ici on verifiyer la situation de user et qu'on veux l'envoi si on une error on block l'envoi et on deconnect les information des dict et aussi notr infos on les supremme
                    print(f"\n [!] cle de {target} rejette man in the mimmddle attack possible:{err}")
                for text in pending_messages.pop(target,[]):
                    ciphertext_b64=encrypt_e2ee(text,peer_aesgcm)#ici en re incripte le message et les cles en e2ee pour que just le client et l'auter client peux savoir les message entre eux mem si le serveur et aussi mais il n'est pas capable de les lire
                    await send_json(writer,{"type":"e2ee_mp","to":target,"ciphertext":ciphertext_b64},aesgcm)
            elif msg_type=="e2ee_mp":#en cas de reception de ce message pour envoyer les donner ou notre message a une auter client
                sender=data.get("from")
                ciphertext_b64=data.get("ciphertext")
                if not isinstance(sender,str) or not isinstance(ciphertext_b64,str):
                    print(f"\n [!] paquet e2ee_mp invalide.")
                    continue
                try:
                    peer_aesgcm=_verify_and_update_peer(sender,
                                                        data.get("sender_pub_key"),
                                                        data.get("sender_identity_key"),
                                                        data.get("signature"),
                                                        e2ee_priv,
                                                        peer_ciphers,
                                                        tofu_path,
                                                        )
                    plaintext=decrypte_e2ee(ciphertext_b64,peer_aesgcm)
                    print(f"\[MP de {sender}] {plaintext}")
                except ValueError as err:
                    print(f"\n[!] MP de '{sender}'rejet (signature,tofu ou tag invalid : {err})")
                    continue
            else:
                print(f"\n[!] Type de paquet inconnu :{msg_type}")
    except (asyncio.IncompleteReadError,ConnectionError,ValueError,UnicodeDecodeError):
        print (f"le serveur cupe la connection donc il faut se deconnecter")