import asyncio
from shared.config import host,port,KEYS_DIR
from shared.crypto import handshake,generate_e2ee_keypair,load_or_creat_identity
from client.chat_interface import envoyer_message,recevoir
import os
async def main():
    print("pour savoir les protocoles qu'il faut utliser ecrire /help sans rien pour savoir les commandes que tu peut utuliser")
    while True:
        nickname=(await asyncio.to_thread(input,"choisir une nickname pour t'authentifier"))#entrer le bon pseudo pour bien savoir le type de ed25519 qu'on va  utuliser
        if nickname and not any (c in nickname for c in (" ","/","\\")) and ".."not in nickname:
            break
    client_id=load_or_creat_identity(os.path.join(KEYS_DIR,f"{nickname}_ed25519.key"))#crrer l'identite qu'on va utuliser pour bien l'etuliser
    tofu_path=os.path.join(KEYS_DIR,f"known_peers_{nickname}.json")

    try:
        reader,writer= await asyncio.open_connection(host, port)
    except ConnectionRefusedError:
        print("impossible de se connecter au serveur (verifie qu'il est bien lance)")
        return
    try:
        aesgcm=await handshake(reader,writer,client_id,expected_peer_id=f"server:{host}:{port}",tofu_path=tofu_path)
        e2ee_priv, e2ee_pub_b64 = generate_e2ee_keypair()
        peer_ciphers = {}
        pending_messages = {}
        task1=asyncio.create_task(envoyer_message(writer,aesgcm,nickname,client_id,e2ee_pub_b64,peer_ciphers,pending_messages))#envoi c'est writer
        task2=asyncio.create_task(recevoir(reader,writer,aesgcm,e2ee_priv,peer_ciphers,pending_messages,tofu_path))#reception c'est reader
        done, pending = await asyncio.wait(
            [task1, task2],
            return_when=asyncio.FIRST_COMPLETED, #mli kayw9f wa7d fihom knsddo l5rin bitarui9a nadifa 3akss gather kantsnnaw 7ta tkml kola task 3ad kandozo
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
    except (asyncio.IncompleteReadError,ConnectionError,ValueError,OSError)as err:
        print(f"[!] handshake/ securite echoue :{err}")
    finally:
        writer.close()
        await writer.wait_closed()#to close proprely the connection 
if __name__=="__main__":
    asyncio.run(main())