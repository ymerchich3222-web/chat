import asyncio
from shared.config import host,port
from shared.crypto import handshake
from client.chat_interface import envoyer_message,recevoir
async def main():
    print("pour savoir les protocoles qu'il faut utliser ecrire /help sans rien pour savoir les commandes que tu peut utuliser")
    try:
        reader,writer= await asyncio.open_connection(host, port)
    except ConnectionRefusedError:
        print("impossible de se connecter au serveur (verifie qu'il est bien lance)")
        return
    try:
        aesgcm=await handshake(reader,writer) 
        task1=asyncio.create_task(envoyer_message(writer,aesgcm))#envoi c'est writer
        task2=asyncio.create_task(recevoir(reader,aesgcm))#reception c'est reader
        done, pending = await asyncio.wait(
            [task1, task2],
            return_when=asyncio.FIRST_COMPLETED, #mli kayw9f wa7d fihom knsddo l5rin bitarui9a nadifa 3akss gather kantsnnaw 7ta tkml kola task 3ad kandozo
        )
        for task in pending:
            task.cancel()
    finally:
        writer.close()
        await writer.wait_closed()#to close proprely the connection 
if __name__=="__main__":
    asyncio.run(main())