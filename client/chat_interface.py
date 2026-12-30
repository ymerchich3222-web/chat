import asyncio
from cryptography.hazmat.primitives import serialization
from shared.protocol import envoyer_paquet,recevoir_packets,send_json, recevoir_json
from shared.crypto import derive_e2ee_cipher,encrypte_bytes,encrypt_e2ee,sign_key_bundle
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
async def recevoir(reader,aesgcm):
    try:
        while True:
            data=await recevoir_packets(reader,aesgcm)
            if not data:
                raise Exception("socket in complet")
            print(f"message:   {data.decode()}\n")
    except (asyncio.IncompleteReadError,ConnectionError,ValueError,UnicodeDecodeError):
        print (f"le serveur cupe la connection donc il faut se deconnecter")