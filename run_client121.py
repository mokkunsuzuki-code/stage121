# run_client121.py
"""
Stage121 クライアント起動スクリプト
- Handshake
- TEXT (stream_id=1)
- FILE (stream_id=2)
"""

import asyncio
from api.qsp_client_async import QSPClientAsync


async def main() -> None:
    client = QSPClientAsync(host="127.0.0.1", port=50244)

    print("[CLIENT] Connecting...")
    await client.connect()
    print("[CLIENT] Handshake completed.")

    # 1. テキスト送信 (stream 1)
    await client.send_text("こんにちは！これは Stage121 の multi-stream TXT です。")
    print("[CLIENT] Text sent.")

    # 2. ファイル送信 (stream 2)
    await client.send_file("sample_message.txt")
    print("[CLIENT] File sent.")

    await client.close()
    print("[CLIENT] Closed.")


if __name__ == "__main__":
    asyncio.run(main())
