# transport/message_frame.py
"""
QSP Frame v3 (Stage121)
- version = 3
- session_id: 16 bytes (UUID)
- stream_id: 2 bytes
- seq: 4 bytes (per-stream sequence)
- msg_type: 1 byte
- payload_len: 4 bytes
- header_mac: 32 bytes (HMAC-SHA256)

Total header size: 60 bytes
"""

from __future__ import annotations

import hmac
import hashlib
import struct
from dataclasses import dataclass

# ---- Protocol constants ----

FRAME_VERSION = 3

MSG_TYPE_HSK = 10  # Handshake
MSG_TYPE_ACK = 11  # Handshake ACK
MSG_TYPE_TXT = 1   # Text message
MSG_TYPE_FIL = 2   # File (single frame or header)
MSG_TYPE_CHN = 3   # File chunk (optional / future use)

# Header without MAC: B16s H I B I  (= 28 bytes)
_HEADER_STRUCT = struct.Struct("!B16sHIBI")
HEADER_LEN = _HEADER_STRUCT.size + 32  # + MAC(32) = 60 bytes


@dataclass
class QSPHeader:
    version: int
    session_id: bytes
    stream_id: int
    seq: int
    msg_type: int
    payload_len: int
    header_mac: bytes


@dataclass
class QSPFrame:
    header: QSPHeader
    payload: bytes


def _calc_mac(header_without_mac: bytes, mac_key: bytes) -> bytes:
    """Compute HMAC-SHA256 for header."""
    h = hmac.new(mac_key, header_without_mac, hashlib.sha256)
    return h.digest()


def build_header(
    session_id: bytes,
    stream_id: int,
    seq: int,
    msg_type: int,
    payload_len: int,
    mac_key: bytes,
) -> bytes:
    """
    Build full header (with MAC).
    """
    header_without_mac = _HEADER_STRUCT.pack(
        FRAME_VERSION,
        session_id,
        stream_id,
        seq,
        msg_type,
        payload_len,
    )
    mac = _calc_mac(header_without_mac, mac_key)
    return header_without_mac + mac


def parse_header(header_bytes: bytes, mac_key: bytes) -> QSPHeader:
    """
    Parse header and verify MAC.
    Raise ValueError if MAC mismatch or version mismatch.
    """
    if len(header_bytes) != HEADER_LEN:
        raise ValueError(f"Invalid header length: {len(header_bytes)}")

    header_without_mac = header_bytes[: _HEADER_STRUCT.size]
    recv_mac = header_bytes[_HEADER_STRUCT.size :]

    ver, session_id, stream_id, seq, msg_type, payload_len = _HEADER_STRUCT.unpack(
        header_without_mac
    )

    if ver != FRAME_VERSION:
        raise ValueError(f"Unsupported frame version: {ver}")

    expected_mac = _calc_mac(header_without_mac, mac_key)
    if not hmac.compare_digest(recv_mac, expected_mac):
        raise ValueError("Header MAC verification failed")

    return QSPHeader(
        version=ver,
        session_id=session_id,
        stream_id=stream_id,
        seq=seq,
        msg_type=msg_type,
        payload_len=payload_len,
        header_mac=recv_mac,
    )


def encode_frame(
    session_id: bytes,
    stream_id: int,
    seq: int,
    msg_type: int,
    payload: bytes,
    mac_key: bytes,
) -> bytes:
    """
    Build full frame bytes = header(60) + payload
    """
    header = build_header(
        session_id=session_id,
        stream_id=stream_id,
        seq=seq,
        msg_type=msg_type,
        payload_len=len(payload),
        mac_key=mac_key,
    )
    return header + payload


def decode_frame(
    header_bytes: bytes, payload_bytes: bytes, mac_key: bytes
) -> QSPFrame:
    """
    Decode header+payload bytes into QSPFrame, with MAC verification.
    """
    header = parse_header(header_bytes, mac_key)
    if len(payload_bytes) != header.payload_len:
        raise ValueError(
            f"Payload length mismatch: header={header.payload_len}, "
            f"actual={len(payload_bytes)}"
        )
    return QSPFrame(header=header, payload=payload_bytes)
