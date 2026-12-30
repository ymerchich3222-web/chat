import asyncio
import os
from shared.crypto import handshake,load_or_creat_identity
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64
from shared.protocol import send_json,recevoir_json,envoyer_paquet
clients={}
ciphers={}#bax nstocker kolla user m33a cle dyalo bax mayw93 lya moxkil 7itax illla 5dmto direct ghadi nl9a maxakil ghir f transfer des donner
ADMINS=set()#pour les admins qu'on un login ou les proprieter de l'app pour le configurer et aussi le recuperer simplement en cas d'errore et aussi en cas de panne
MUTED=set()
MON_DE_PASS_SECRET = os.getenv("CHAT_ADMIN_PASSWORD", "changeme")
public_key={}
from shared.config import KEYS_DIR
server_identity=load_or_creat_identity(os.path.join(KEYS_DIR,"server_ed25519.key"))
async def envoyer_json_client(writer,payload):
    aesgcm=clients.get(writer)
    await send_json(writer,payload,aesgcm)#ici on fait de chercher le client qu'on va envyer sont message et aussi sans cle pour dichfrer le message d'auter client sans le serveur savoir what is going on
async def envoyer_de_serveur(writer:asyncio.StreamWriter,text:str):
    await envoyer_json_client(writer,{
        "type":"server_msg",
        "message":text,
    })#hna wlina kolxy wlina kansiftoh en format json bax kolxi ymxi mndm kima kna glna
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
    nickname=None
    try:
        aesgcm = await handshake(reader, writer,server_identity)
        ciphers[writer] = aesgcm
        paquet=await recevoir_json(reader,aesgcm)
        if not isinstance(paquet,dict) or paquet.get("type")!="register":
            await envoyer_json_client(writer,{"type":"server_msg","message":"Erreur:paquet d'insription 'regester' attendue"})
            return
    # Validation du pseudo avant de toucher à nickname
        raw_nick = paquet.get("username")
        if not isinstance(raw_nick, str):# kanxof wax raw_nick wax str bax ykon kolxi hwa hadak 
            await envoyer_json_client(writer, {"type": "server_msg", "message": "Erreur: pseudo invalide"})
            return
        candidate = raw_nick.strip()#list ktfr9 3la 7ssab l fraghat bax nt799o wax name hwa hadak
        if not candidate or " " in candidate:
            await envoyer_json_client(writer, {"type": "server_msg", "message": "Erreur: pseudo vide ou contenant un espace"})
            return
        if candidate in clients:
            print("ce client et deja exister,,,,,")#pour eviter de l'ajouter 2 fois et on aura un error dans le dictionnaire
            return
        # Validation de la clé publique X25519 (Base64 -> 32 octets exactement)
        pub_b64 = paquet.get("public_key")
        if not isinstance(pub_b64, str):
            await envoyer_json_client(writer, {"type": "server_msg", "message": "Erreur: cle publique manquante ou invalide"})
            return

        pub_bytes = base64.b64decode(pub_b64, validate=True)
        if len(pub_bytes) != 32:
            await envoyer_json_client(writer, {"type": "server_msg", "message": "Erreur: la cle publique doit faire 32 octets"})
            return
        nickname=candidate
        clients[nickname]=writer
        public_key[nickname] = pub_b64
        while True:
            paquet=await recevoir_json(reader,aesgcm)# la meme chose b7al 6 les lignes 9bl
            if not isinstance(paquet, dict):#kant799o wax le paquet et le sous type de dict illa makanx knsifto errore au client
                await envoyer_json_client(writer, {"type": "server_msg", "message": "Erreur: paquet JSON attendu"})
                continue 
            msg_type = paquet.get("type")
            if msg_type == "chat":#f dict kanxofo wax champ dyal typ hwa dict donc kan5rjo l message w nxofo wax 5dam wla 4ayr sali7
                message = paquet.get("message")
                if not isinstance(message, str) or not message.strip():#kn5taw lmessageat lli ghir 5awyin w 4ayr sal7ine
                    continue
                message = message.strip()   
                if message.startswith("/"):
                    contenuer=await handle_command(nickname,writer,message)
                    if contenuer==False:#on fait cette truc car handle connections est faite sa travil et sa role l'orsque l'etat est true donc on fait cette truc pour bien arreter notre serveur et deconnecter ce client
                        break
                else:
                    await broadcast(nickname,message)#on la fait ici n'est pas le contraire n'est pas ici
            elif msg_type == "key_request":#kanxofo wax le type dayal message hwa request dyal les cles 
                target = paquet.get("target")#kanxoof target
                if not isinstance(target, str):#hna kan ntjawzo ila makanx target 3ibara str
                    continue
                await envoyer_json_client(writer, {#kansifto les cle f had l bloc using json files
                    "type": "key_response",
                    "username": target,
                    "public_key": public_key.get(target),
                })
            elif msg_type == "e2ee_mp":#hna knshofo wax l mess dyalna private l che client a5or wla bin les clients
                target = paquet.get("to")#hna f json knt799o lmn ghamsiftoh w safi
                ciphertext = paquet.get("ciphertext")#kan9lbo 3la cipher text
                if not isinstance(target, str) or not isinstance(ciphertext, str) or not ciphertext:#hna kanxofo cipher wax valide mn type dyalo wax vide etc 
                    await envoyer_json_client(writer, {"type": "server_msg", "message": "Erreur: paquet e2ee_mp invalide"})
                    continue
                if target == nickname:#kant799o mn target 3awd tani wax hwa hadak wla la
                    await envoyer_json_client(writer, {"type": "server_msg", "message": "Erreur: impossible de s'envoyer un MP a soi-meme"})
                    continue#kan5tawh w nxofo ax ghadi ysift mn b3d bax nw9fo dik lmahzalla
                dest_writer = clients.get(target)
                if dest_writer is None:
                    await envoyer_json_client(writer, {"type": "server_msg", "message": f"Utilisateur '{target}' introuvable"})#kanxofo wax destination kayn wla la bax wkon dakxy logique
                    continue

                relayed = { #illa kayn kansawbo had dict bax nsiftoh f json file 
                    "type": "e2ee_mp",
                    "from": nickname,
                    "sender_pub_key": public_key[nickname],
                    "ciphertext": ciphertext,
                }
                await envoyer_json_client(dest_writer, relayed)#kansifto l file dyalna l client mn ba3d ata79o9 mn kolxi

            else:
                await envoyer_json_client(writer, {"type": "server_msg", "message": f"Type inconnu: {msg_type}"})

    except (asyncio.IncompleteReadError,ConnectionError):
        print("il ya une errore dans la transmission ici-................")
    except (ValueError, UnicodeDecodeError) as err:
        print(f"[!] Security/protocol alert ({nickname or 'Unknown'}): {err}")
    finally:
        if nickname and clients.get(nickname) == writer:#il sert a chercher est ce que le nickname est deja pres ou bien non si il est pret il refus le neuvaux message
            clients.pop(nickname, None)
            ADMINS.discard(nickname)
            public_key.pop(nickname, None)
        ciphers.pop(writer, None)
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass  