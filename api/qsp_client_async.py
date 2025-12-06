# api/qsp_client_async.py
"""
Async QSP Client for Stage121 (Multi-Stream)
- stream_id = 0: Handshake
- stream_id = 1: Text messages (TXT)
- stream_id = 2: File transfer (FIL)
"""

from __future__ import annotations

import asyncio
import os
import json
import base64
from typing import Dict, Any

from transport.message_frame import (
    HEADER_LEN,
    MSG_TYPE_HSK,
    MSG_TYPE_ACK,
    MSG_TYPE_TXT,
    MSG_TYPE_FIL,
    QSPFrame,
    QSPHeader,
    encode_frame,
    parse_header,
)

from qsp_core.qsp_108_protocol import (
    QSP108Ciphertext,
    qsp108_encrypt,
    qsp108_decrypt,
)

# デモ用 QKD 鍵（32 bytes）
DEMO_QKD_KEY = b"0" * 32
MAC_KEY = DEMO_QKD_KEY  # デモなので同じ鍵を MAC 用にも使う


# ---------- ヘルパー ----------

def make_aad(session_id: bytes, stream_id: int, seq: int, msg_type: int) -> bytes:
    """
    AAD (Additional Authenticated Data) for AES-GCM.
    ヘッダーの一部を AAD にする。
    """
    return f"SID={session_id.hex()};STR={stream_id};SEQ={seq};T={msg_type}".encode(
        "utf-8"
    )


def cipher_to_bytes(cipher_obj: QSP108Ciphertext) -> bytes:
    """
    QSP108Ciphertext -> JSON(bytes)
    クラスに to_json() が無いので、ここで手動で JSON 変換する。
    """
    data = {
        "nonce": base64.b64encode(cipher_obj.nonce).decode("ascii"),
        "tag": base64.b64encode(cipher_obj.tag).decode("ascii"),
        "ciphertext": base64.b64encode(cipher_obj.ciphertext).decode("ascii"),
        # associated_data を持っていれば一緒に送る（無ければ None）
        "associated_data": base64.b64encode(
            getattr(cipher_obj, "associated_data", b"")
        ).decode("ascii"),
    }
    return json.dumps(data).encode("utf-8")


# ---------- クライアント本体 ----------

class QSPClientAsync:
    """
    Stage121 QSP Async Client (multi-stream).
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 50244) -> None:
        self.host = host
        self.port = port
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None

        # 16 bytes session_id
        self.session_id: bytes = os.urandom(16)

        # 各 stream_id ごとの seq カウンタ
        self._stream_seq: Dict[int, int] = {}

    # ---- 内部ユーティリティ ----

    def _next_seq(self, stream_id: int) -> int:
        current = self._stream_seq.get(stream_id, 0) + 1
        self._stream_seq[stream_id] = current
        return current

    async def _recv_one_frame(self) -> QSPFrame:
        """
        サーバーから 1 フレーム受信して QSPFrame にして返す。
        Handshake ACK 用など。
        """
        assert self.reader is not None

        # まずヘッダー
        header_bytes = await self.reader.readexactly(HEADER_LEN)
        header = parse_header(header_bytes, MAC_KEY)

        # 次にペイロード
        payload_bytes = await self.reader.readexactly(header.payload_len)

        return QSPFrame(header=header, payload=payload_bytes)

    # ---- 公開 API ----

    async def connect(self) -> None:
        """
        サーバーへ接続し、Handshake(stream_id=0) を完了させる。
        """
        self.reader, self.writer = await asyncio.open_connection(
            self.host, self.port
        )

        # Handshake: stream_id=0
        stream_id = 0
        seq = self._next_seq(stream_id)
        note = "Stage121 Handshake from Client"
        payload = note.encode("utf-8")

        frame_bytes = encode_frame(
            session_id=self.session_id,
            stream_id=stream_id,
            seq=seq,
            msg_type=MSG_TYPE_HSK,
            payload=payload,
            mac_key=MAC_KEY,
        )

        self.writer.write(frame_bytes)
        await self.writer.drain()

        # ACK を受信
        ack_frame = await self._recv_one_frame()
        if ack_frame.header.msg_type != MSG_TYPE_ACK:
            raise RuntimeError("Unexpected frame type (expected ACK).")

        print("[CLIENT] Handshake completed.")

    async def send_text(self, text: str) -> None:
        """
        Text 用ストリーム (stream_id=1) で暗号化メッセージを送信。
        """
        assert self.writer is not None

        stream_id = 1
        seq = self._next_seq(stream_id)
        plaintext = text.encode("utf-8")
        aad = make_aad(self.session_id, stream_id, seq, MSG_TYPE_TXT)

        cipher_obj: QSP108Ciphertext = qsp108_encrypt(DEMO_QKD_KEY, plaintext, aad)
        cipher_bytes: bytes = cipher_to_bytes(cipher_obj)

        frame_bytes = encode_frame(
            session_id=self.session_id,
            stream_id=stream_id,
            seq=seq,
            msg_type=MSG_TYPE_TXT,
            payload=cipher_bytes,
            mac_key=MAC_KEY,
        )

        self.writer.write(frame_bytes)
        await self.writer.drain()
        print("[CLIENT] Text sent.")

    async def send_file(self, file_path: str) -> None:
        """
        File 用ストリーム (stream_id=2) で暗号化ファイルを 1 フレーム送信。
        （Stage121 では 1 フレーム送信に留める）
        """
        assert self.writer is not None

        stream_id = 2
        seq = self._next_seq(stream_id)

        with open(file_path, "rb") as f:
            data = f.read()

        aad = make_aad(self.session_id, stream_id, seq, MSG_TYPE_FIL)
        cipher_obj: QSP108Ciphertext = qsp108_encrypt(DEMO_QKD_KEY, data, aad)
        cipher_bytes: bytes = cipher_to_bytes(cipher_obj)

        frame_bytes = encode_frame(
            session_id=self.session_id,
            stream_id=stream_id,
            seq=seq,
            msg_type=MSG_TYPE_FIL,
            payload=cipher_bytes,
            mac_key=MAC_KEY,
        )

        self.writer.write(frame_bytes)
        await self.writer.drain()
        print("[CLIENT] File sent.")

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass
            print("[CLIENT] Connection closed.")
