import asyncio

from shared.config import host, port
from server.client_handler import handle_connection


async def server_run():
    server = await asyncio.start_server(handle_connection, host, port)
    async with server:
        print(f"Serveur lance sur {host}:{port}")
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(server_run())
    except KeyboardInterrupt:
        print("Serveur arrete.")