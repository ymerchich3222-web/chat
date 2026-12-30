import asyncio
from shared.protocol import envoyer_paquet,recevoir_packets,send_json, recevoir_json
from shared.crypto import derive_e2ee_cipher,encrypte_bytes,encrypt_e2ee
async def envoyer_message(writer,aesgcm):
    nickname=""
    while not nickname.strip():#7ta hna dakxi nit b7al le cas dyal message bax nhnaw mn ay behavior
        nickname=await asyncio.to_thread(input,"choisir une nickname pour te identifier......")
    await envoyer_paquet(writer,aesgcm)
    while True:
        message=await asyncio.to_thread(input,"MESSAGE:  ")#en general kan7awlo ay function blocant bhal print sleep mohim ay fonction katw9f process dyal l5rin lwa7da monsajima m3ahom
        if not message.strip():#hna drna b7al hka bach 7ta ila kano les espaces mayt7sbox ka text 
            continue
        await envoyer_paquet(writer,aesgcm)
        if message.strip()=="/quit":#safi l2omor t7t saytara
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