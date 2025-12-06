# run_server121.py
"""
Stage121 サーバ起動スクリプト
"""

import asyncio
from api.qsp_server_async import QSPServerAsync


async def main() -> None:
    server = QSPServerAsync(host="127.0.0.1", port=50244)
    await server.start()


if __name__ == "__main__":
    asyncio.run(main())
