import asyncio
from server.client_handler import handle_connection
from shared.config import host,port
async def server_run():
    server=await asyncio.start_server(handle_connection,host,port)
    async with server:
        await server.serve_forever()
if __name__=="__main__":
    asyncio.run(server_run())
