# qsp_108_protocol.py
# QSP-108 Cryptographic Core
# HKDF-SHA256 + AES-256-GCM
# Stage108〜121 共通

from __future__ import annotations

import os
import base64
from dataclasses import dataclass
from typing import Dict, Any

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# QKDキーの最低長（32バイト = 256bit）
MIN_QKD_KEY_LEN = 32


def hkdf_derive_aes_key(qkd_key: bytes, context_info: bytes = b"QSP-108") -> bytes:
    """
    QKDキー（生の共通鍵）から、
    HKDF-SHA256 で AES-256 用のキーを導出する。
    """
    if len(qkd_key) < MIN_QKD_KEY_LEN:
        raise ValueError(f"QKD key too short, need >= {MIN_QKD_KEY_LEN} bytes")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,          # 256bit AESキー
        salt=None,
        info=context_info,
    )
    return hkdf.derive(qkd_key)


@dataclass
class QSP108Ciphertext:
    """
    AES-GCM で暗号化した結果をまとめた入れ物。
    - nonce: 12バイトのランダム値
    - tag  : 認証タグ（16バイト）
    - ciphertext: 暗号文（平文＋パディング）
    - associated_data: AAD（ヘッダなど）
    """
    nonce: bytes
    tag: bytes
    ciphertext: bytes
    associated_data: bytes

    def to_json(self) -> Dict[str, Any]:
        """
        JSON で送れるように base64 文字列に変換。
        message_frame.py から使われる。
        """
        return {
            "nonce": base64.b64encode(self.nonce).decode("ascii"),
            "tag": base64.b64encode(self.tag).decode("ascii"),
            "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
            "aad": base64.b64encode(self.associated_data).decode("ascii"),
        }

    @classmethod
    def from_json(cls, data: Dict[str, Any]) -> "QSP108Ciphertext":
        """
        JSON（文字列）から元のバイト列に戻す。
        server側の復号で使われる。
        """
        return cls(
            nonce=base64.b64decode(data["nonce"]),
            tag=base64.b64decode(data["tag"]),
            ciphertext=base64.b64decode(data["ciphertext"]),
            associated_data=base64.b64decode(data["aad"]),
        )


def qsp108_encrypt(qkd_key: bytes, plaintext: bytes, aad: bytes = b"") -> QSP108Ciphertext:
    """
    QKDキー + AES-256-GCM で暗号化する関数。
    AAD（ヘッダ情報など）も認証対象に含める。
    """
    # 1. QKDキーから AESキーを導出
    base_key = hkdf_derive_aes_key(qkd_key, context_info=b"QSP-108-AES")

    # 2. AES-GCM で暗号化
    aesgcm = AESGCM(base_key)
    nonce = os.urandom(12)  # GCM 推奨 12byte
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, aad)

    # 末尾16バイトがタグ
    ciphertext = ct_with_tag[:-16]
    tag = ct_with_tag[-16:]

    return QSP108Ciphertext(
        nonce=nonce,
        tag=tag,
        ciphertext=ciphertext,
        associated_data=aad,
    )


def qsp108_decrypt(qkd_key: bytes, cipher_obj: QSP108Ciphertext, aad: bytes | None = None) -> bytes:
    """
    AES-256-GCM で復号する関数。
    - 第3引数 aad はオプション。
      指定がなければ cipher_obj.associated_data を使う。
    Stage121 では：
        qsp108_decrypt(DEMO_QKD_KEY, cipher_obj, aad_bytes)
    のように 3引数で呼ばれる。
    """
    if aad is None:
        aad = cipher_obj.associated_data

    base_key = hkdf_derive_aes_key(qkd_key, context_info=b"QSP-108-AES")
    aesgcm = AESGCM(base_key)

    ct_with_tag = cipher_obj.ciphertext + cipher_obj.tag
    plaintext = aesgcm.decrypt(cipher_obj.nonce, ct_with_tag, aad)
    return plaintext
