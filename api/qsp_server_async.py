# api/qsp_server_async.py
"""
Async QSP Server for Stage121 (Multi-Stream)
- stream_id=0 : Handshake (HSK / ACK)
- stream_id=1 : Text messages (TXT)
- stream_id=2 : File transfer (FIL)
"""

from __future__ import annotations

import asyncio
import json
import base64
from pathlib import Path
from types import SimpleNamespace

from transport.message_frame import (
    HEADER_LEN,
    MSG_TYPE_HSK,
    MSG_TYPE_ACK,
    MSG_TYPE_TXT,
    MSG_TYPE_FIL,
    QSPFrame,
    encode_frame,
    parse_header,
)

from qsp_core.qsp_108_protocol import (
    QSP108Ciphertext,
    qsp108_encrypt,
    qsp108_decrypt,
)

DEMO_QKD_KEY = b"0" * 32
MAC_KEY = DEMO_QKD_KEY

RECEIVED_DIR = Path("received_stage121")
RECEIVED_DIR.mkdir(exist_ok=True)


# ---------- ヘルパー ----------

def make_aad(session_id: bytes, stream_id: int, seq: int, msg_type: int) -> bytes:
    return f"SID={session_id.hex()};STR={stream_id};SEQ={seq};T={msg_type}".encode(
        "utf-8"
    )


def bytes_to_cipher(data: bytes) -> QSP108Ciphertext:
    """
    JSON(bytes) -> QSP108Ciphertext 互換オブジェクト
    QSP108Ciphertext.from_json() を使わず、自前で復元する。
    （decrypt は属性アクセスさえ出来れば動く想定）
    """
    obj = json.loads(data.decode("utf-8"))
    nonce = base64.b64decode(obj["nonce"])
    tag = base64.b64decode(obj["tag"])
    ciphertext = base64.b64decode(obj["ciphertext"])
    aad = base64.b64decode(obj["associated_data"])

    # SimpleNamespace で「nonce/tag/ciphertext/associated_data」を持つ
    return SimpleNamespace(
        nonce=nonce,
        tag=tag,
        ciphertext=ciphertext,
        associated_data=aad,
    )


# ---------- サーバ本体 ----------

class QSPServerAsync:
    """
    Stage121 QSP Async Server (multi-stream).
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 50244) -> None:
        self.host = host
        self.port = port
        self._server: asyncio.base_events.Server | None = None

    # ---- connection handler ----

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        addr = writer.get_extra_info("peername")
        print(f"[SERVER] Client connected from {addr}")

        try:
            # ---- Handshake (stream_id = 0) ----
            header_bytes = await reader.readexactly(HEADER_LEN)
            header = parse_header(header_bytes, MAC_KEY)
            payload = await reader.readexactly(header.payload_len)

            if header.stream_id != 0 or header.msg_type != MSG_TYPE_HSK:
                print("[SERVER] Expected Handshake, but got something else.")
                writer.close()
                await writer.wait_closed()
                return

            note = payload.decode("utf-8", errors="ignore")
            session_id = header.session_id
            print(
                f"[SERVER] Handshake received: "
                f"SID={session_id.hex()}, note={note}"
            )

            # ACK を返す
            ack_payload = b"OK"
            ack_frame = encode_frame(
                session_id=session_id,
                stream_id=0,
                seq=header.seq + 1,
                msg_type=MSG_TYPE_ACK,
                payload=ack_payload,
                mac_key=MAC_KEY,
            )
            writer.write(ack_frame)
            await writer.drain()

            # ---- main loop: receive frames on any stream ----
            while True:
                header_bytes = await reader.readexactly(HEADER_LEN)
                header = parse_header(header_bytes, MAC_KEY)
                payload = await reader.readexactly(header.payload_len)

                await self._process_frame(header.session_id, header, payload)

        except asyncio.IncompleteReadError:
            print("[SERVER] Client disconnected (EOF).")
        except Exception as e:
            print(f"[SERVER] Error: {e}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            print("[SERVER] Connection closed.")

    async def _process_frame(
        self,
        session_id: bytes,
        header,
        payload: bytes,
    ) -> None:
        """
        受信フレームを stream_id / msg_type に応じて処理する。
        """
        stream_id = header.stream_id
        seq = header.seq
        msg_type = header.msg_type

        if msg_type == MSG_TYPE_TXT and stream_id == 1:
            cipher_obj = bytes_to_cipher(payload)
            aad = make_aad(session_id, stream_id, seq, msg_type)
            plaintext = qsp108_decrypt(DEMO_QKD_KEY, cipher_obj, aad)
            text = plaintext.decode("utf-8", errors="ignore")
            print(
                f"[SERVER][TXT][SID={session_id.hex()}][STR={stream_id}][SEQ={seq}] "
                f"{text}"
            )

        elif msg_type == MSG_TYPE_FIL and stream_id == 2:
            cipher_obj = bytes_to_cipher(payload)
            aad = make_aad(session_id, stream_id, seq, msg_type)
            file_bytes = qsp108_decrypt(DEMO_QKD_KEY, cipher_obj, aad)
            out_path = RECEIVED_DIR / f"file_sid_{session_id.hex()}_seq{seq}.bin"
            out_path.write_bytes(file_bytes)
            print(
                f"[SERVER][FILE][SID={session_id.hex()}][STR={stream_id}][SEQ={seq}] "
                f"Saved to {out_path}"
            )

        else:
            print(
                f"[SERVER] Unknown frame: "
                f"sid={session_id.hex()}, str={stream_id}, "
                f"seq={seq}, type={msg_type}, len={len(payload)}"
            )

    # ---- public API ----

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self.port
        )
        addr = self._server.sockets[0].getsockname()  # type: ignore[index]
        print(f"[SERVER] Stage121 server started on {addr}")

        async with self._server:
            await self._server.serve_forever()
