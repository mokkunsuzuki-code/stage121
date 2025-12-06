SPEC_121 — Multi-Stream Architecture（MINI-QUIC 化）

Quantum Secure Protocol – Stage121
Author: Motohiro Suzuki (2025)

1. Overview

Stage121 の目的は、QSP（Quantum Secure Protocol）に
独立した複数ストリーム（multi-stream）を追加すること。

従来の Stage120 までは：

1つの TCP 接続 = 1つのストリーム（seq が1本）

という構造だった。

しかし 実用プロトコル（QUIC・HTTP/3・WebRTC など）はストリーム多重化が必須。

Stage121 では、QSP を QUIC と同じ思想で拡張し、

text メッセージ

file 転送

chunk

通知イベント
などを 同時並行で安全に送れるプロトコル に進化させる。

2. Goals (Stage121)
項目	目的
stream_id	ストリーム識別子を header に追加
independent seq	ストリームごとに連番（seq）が独立
parallel streams	MSG stream と FILE stream を同時並行処理
reliability	ストリーム単位の ACK を導入（後続 Stage122 で強化予定）
compatibility	Stage120 との後方互換性を維持
3. Multi-Stream Model
3.1 stream_id の役割

ストリームとは、
1つの論理的なデータフローの単位。

例：

用途	stream_id
テキスト（短いMSG）	1
ファイル転送（大容量）	2
通知イベント	3
システム制御メッセージ	4

これにより、

大容量ファイル転送中でもテキストが即座に送れる

再送（Retransmission）がストリーム単位で扱える

レイテンシの低減

QUIC と同様のアーキテクチャ

が実現。

3.2 stream_id 特性

0 は予約（HANDSHAKE 用）

1〜65535 の範囲で使用可能

必ず全フレームが "stream_id" を持つ

セッション内で重複してもよい（独立）
例：MSG(1) と FILE(2) が同時に seq を進める

4. Frame v3 Specification

（Stage121 は Frame version = 3）

Stage120（version 2）に以下項目を追加：

stream_id（2 byte）

seq が stream ごとに独立

4.1 Frame Header Layout (version=3)
フィールド	サイズ	説明
version	1 byte	固定: 3
session_id	16 bytes	UUID
stream_id	2 bytes	論理ストリーム番号
seq	4 bytes	この stream_id 内の連番
msg_type	1 byte	"TXT", "FIL", "CHN", "NTF" など
payload_len	4 bytes	本文バイト数
header_mac	32 bytes	HMAC-SHA256(header_without_mac)

全体サイズ：60 bytes

5. Sequence Number Model
✔ stream_id ごとに seq を独立して管理

例：

stream 1 (TEXT): seq = 1, 2, 3, 4, ...
stream 2 (FILE): seq = 1, 2, 3, 4, ...


これにより：

FILE の巨大チャンクが遅くても

TEXT の低遅延メッセージを同時処理できる

QUIC と同じ仕組みである。

6. Message Types (Stage121)
msg_type	説明
HSK	Handshake（stream_id=0）
ACK	受信確認
TXT	テキスト（MSG）
FIL	ファイルヘッダ or 本体
CHN	チャンク（FILE 内分割）
NTF	通知メッセージ（将来用）
7. Handshake (stream 0)

Handshake は stream_id=0 で送る。

stream_id = 0
msg_type = HSK
seq = 1


Handshake は まだ単一でよい（複数必要ないため）。

8. Multi-Stream Data Flow
メッセージ送信例
Client → Server:

TXT(stream=1, seq=1): "Hello!"
FIL(stream=2, seq=1): file header
CHN(stream=2, seq=2): chunk1
TXT(stream=1, seq=2): "Quick message!"
CHN(stream=2, seq=3): chunk2


サーバーは stream_id を見て適切な処理に振り分ける。

9. Integrity Protection（MAC）

MAC は Stage120 から継続。

header_mac = HMAC-SHA256(
    header_without_mac,
    secret_key
)


header_without_mac に stream_id と seq を含む
→ より強い改ざん検知が可能になる。

10. Encryption (QSP-108)

暗号化処理は Stage120 と同じ：

AES-256-GCM
HKDF-SHA256
AAD = "SID={session_id};STREAM={stream_id};SEQ={seq}"


ストリーム情報も AAD に入るため、セキュリティが強化される。

11. Async Architecture

クライアント・サーバーとも：

各 stream_id ごとに内部キューを持つ

seq 管理も stream ごと

サーバー側は stream_id に基づき dispatch

1つの TCP 接続で複数のストリームを同時処理可能

QUIC の mini 実装として正しい方向性。

12. Directory Layout
stage121/
 ├── api/
 │    ├── qsp_client_async.py    ← stream_id 対応
 │    └── qsp_server_async.py    ← stream_id 対応
 ├── qsp_core/
 │    └── qsp_108_protocol.py
 ├── transport/
 │    └── message_frame.py       ← Frame v3 実装
 ├── run_client121.py
 ├── run_server121.py
 ├── sample_message.txt
 ├── SPEC_121.md
 └── README.md

13. Expected Behavior

TEXT と FILE が同時に送れる

stream_id ごとに seq が 1 から始まる

サーバーは stream_id で処理振り分け

暗号化・MAC 検証は全て成功

Handshake は stream_id=0 で安定動作

14. Future Stages
Stage122

ストリーム単位の再送（Retransmission）

ACK の改良（ACK range / cumulative ACK）

Stage123

Congestion Control（最小版）

Flow Control（受信バッファ管理）

Stage124

完全な multi-stream scheduler

プロトコル状態遷移の正式化（state machine）

15. License

MIT License © 2025 Motohiro Suzuki