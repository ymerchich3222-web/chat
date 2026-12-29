import asyncio
import os
from shared.protocol import envoyer_paquet,recevoir_packets
from shared.crypto import handshake
clients={}
ciphers={}#bax nstocker kolla user m33a cle dyalo bax mayw93 lya moxkil 7itax illla 5dmto direct ghadi nl9a maxakil ghir f transfer des donner
ADMINS=set()#pour les admins qu'on un login ou les proprieter de l'app pour le configurer et aussi le recuperer simplement en cas d'errore et aussi en cas de panne
MUTED=set()
MON_DE_PASS_SECRET = os.getenv("CHAT_ADMIN_PASSWORD", "changeme")
async def envoyer_de_serveur(writer:asyncio.StreamWriter,text:str):
    mess=f"[server]:{text} \n"
    await envoyer_paquet(writer,mess)
async def handle_command(nickname:str,writer:asyncio.StreamWriter,message):
    if message=="/list":
        lis=clients.keys()
        # 1. clients.keys() donne les pseudos : ['Alice', 'Bob', 'Charlie']
        # 2. ", ".join(...) les colle en plaçant une virgule + un espace entre chaque nom
        cl="la lsit des client dans le serveur est"+" ,".join(lis)
        await envoyer_de_serveur(writer,cl)
    elif message.startswith("/mp"):
        if len(message.split(" ",2))<3:
            text="errore t'oblie de specifier le message ou bien le destenataire il ya quelque chose................... "
            await envoyer_de_serveur(writer,text)
        _,cible,mess=message.split(" ",2)#split ne donne une list est pas un chaine de cararctere
        await message_priver(cible,mess,nickname)
    elif message=="/quit":
        await envoyer_de_serveur(writer,"DECONNECTION...........")
        return False
    elif message.upper()=="/HELP":
        cmd=("taper /mp le nom de des: pour envoyer une message prive\n"
        "taper /list pour voire les personnes qui sont connecter\n"
        "taper /quit pour quitter")
        await envoyer_de_serveur(writer,cmd)
    elif message.startswith("/auth"):
        if message.split(" ",1)[1]!=MON_DE_PASS_SECRET:
            text="do not do it again man"
            await envoyer_de_serveur(writer,text)
            return False
        else:
            ADMINS.add(nickname)
            text="we add you ..................."
            await envoyer_de_serveur(writer,text)
    else:
        text="cmd inconnue taper votre /help pour voir les autre commend qu'il faut faire"
        await envoyer_de_serveur(writer,text)
async def message_priver(nick_name:str,message:str,expediteur_nick:str):
    try:
        if clients.get(nick_name):
            if nick_name==expediteur_nick:
                print("tu veut just envoyer a toi hhhh............ erore..")
                return #faite attention il faut faire instruction pour bien quitter la fonction sans error
            writer=clients.get(nick_name)
            mes=(f"[le message est envoyer par {expediteur_nick}]"+message)#faitte attention ici parce que il faut encoder tout mais on fait sa dans la fonction envoyer paquets
            await envoyer_paquet(writer,mes)
        else:
            raise Exception
    except (ConnectionError,Exception):
        print ("errore")
async def broadcast(expediteur_nick:str,message:str):
        packet_txt=f"[{expediteur_nick}]:..."+message
        for nick,writer in list(clients.items()):#on cherche les tuples nicknames clients 
            if nick!=expediteur_nick:
                await envoyer_paquet(writer,packet_txt)    #ici cette fonction fait tout de creer le paquet sjusqu'a  les envoyer a tout dans la boucle             
async def handle_connection(reader:asyncio.StreamReader ,writer:asyncio.StreamWriter):
    aesgcm = await handshake(reader, writer)
    ciphers[writer] = aesgcm
    nickname=None
    try:
        nickname=await recevoir_packets(reader,aesgcm)#fiha kamla les instruction illi 5assina 
        if nickname in clients:
            print("ce client et deja exister,,,,,")#pour eviter de l'ajouter 2 fois et on aura un error dans le dictionnaire
            return
        clients[nickname]=writer
        while True:
            message=await recevoir_packets(reader,aesgcm)# la meme chose b7al 6 les lignes 9bl     
            if message.startswith("/"):
                contenuer=await handle_command(nickname,writer,message)
                if contenuer==False:#on fait cette truc car handle connections est faite sa travil et sa role l'orsque l'etat est true donc on fait cette truc pour bien arreter notre serveur et deconnecter ce client
                    break
            else:
                await broadcast(nickname,message)#on la fait ici n'est pas le contraire n'est pas ici 

    except (asyncio.IncompleteReadError,ConnectionError):
        print("il ya une errore dans la transmission ici-................")
    except (ValueError, UnicodeDecodeError) as err:
        print(f"[!] Security/protocol alert ({nickname or 'Unknown'}): {err}")
    finally:
        if nickname and clients.get(nickname) == writer:#il sert a chercher est ce que le nickname est deja pres ou bien non si il est pret il refus le neuvaux message
            clients.pop(nickname, None)
            ADMINS.discard(nickname)
            ciphers.pop(writer, None)
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass  