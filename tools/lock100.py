#!/usr/bin/env python3
"""100 层交叉链密钥锁 + 北京时间×东京时间动态层。

一、100 层交叉链
  密钥 K[1..100]（每条 32 字节，本地 txt 保存）
  L_0 = 固定盐
  L_i = HMAC-SHA256( key = K_i,
                     msg = L_{i-1} || K_{cross(i)} || i_4byte )
  cross(i) = ((i * 37) % 100) + 1
  KEK0 = L_100

二、时间动态层（加密那一刻）
  bj   = 当前北京时间（UTC+8）的 Unix 秒
  tk   = bj + 3600（东京 UTC+9，无夏令时）
  k1   = HMAC-SHA256(KEK0, "BJ" || bj_8byte)
  KEK  = HMAC-SHA256(k1, "TK" || tk_8byte)
  每次加密的密钥都不同。

文件格式：
  MAGIC(8) || bj(8,big) || tk(8,big) || nonce(12) || AES-256-GCM(KEK, 明文, AAD=前 24 字节)

时间戳必须存在文件头里，否则事后没人能解 —— 它决定 KEK，改动它既改密钥又改 AAD。

失败即抛异常：少任何一条 K_i、顺序错、密文被改、时间头被改、文件截断。
"""
import hashlib
import hmac
import os
import struct
import sys
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"LR100T\x00\x00"
SALT = b"LeRunAssistant-100-layer-salt-v1"
N = 100


def cross(i: int) -> int:
    return ((i * 37) % N) + 1


def layer_key(keys, i: int, prev: bytes) -> bytes:
    msg = prev + keys[cross(i) - 1] + struct.pack(">I", i)
    return hmac.new(keys[i - 1], msg, hashlib.sha256).digest()


def final_key(keys) -> bytes:
    if len(keys) != N or any(k is None or len(k) != 32 for k in keys):
        raise ValueError("need exactly 100 keys of 32 bytes")
    L = SALT
    for i in range(1, N + 1):
        L = layer_key(keys, i, L)
    return L


def time_key(kek0: bytes, bj: int, tk: int) -> bytes:
    k1 = hmac.new(kek0, b"BJ" + struct.pack(">Q", bj), hashlib.sha256).digest()
    return hmac.new(k1, b"TK" + struct.pack(">Q", tk), hashlib.sha256).digest()


def gen_keys(path: str):
    keys = [os.urandom(32) for _ in range(N)]
    with open(path, "w", encoding="utf-8") as f:
        f.write("# LeRunAssistant 100-layer lock keys — 千万保管好，丢一条就解不开\n")
        f.write("# 顺序不能乱；每行 NNN=<64位hex>\n")
        for i, k in enumerate(keys, 1):
            f.write(f"{i:03d}={k.hex()}\n")
    return keys


def load_keys(path: str):
    keys = [None] * N
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            n, h = line.split("=", 1)
            keys[int(n) - 1] = bytes.fromhex(h.strip())
    if any(k is None for k in keys):
        raise ValueError("keys file incomplete")
    return keys


def encrypt(keys, src: str, dst: str):
    data = open(src, "rb").read()
    bj = int(time.time())
    tk = bj + 3600
    header = MAGIC + struct.pack(">QQ", bj, tk)
    nonce = os.urandom(12)
    kek = time_key(final_key(keys), bj, tk)
    ct = AESGCM(kek).encrypt(nonce, data, header)
    with open(dst, "wb") as f:
        f.write(header + nonce + ct)
    print(f"encrypted {src} -> {dst} ({len(data)} -> {len(header)+12+len(ct)} bytes, bj={bj}, tk={tk})")


def decrypt(keys, src: str, dst: str):
    blob = open(src, "rb").read()
    if len(blob) < 8 + 16 + 12 + 16 or not blob.startswith(MAGIC):
        raise ValueError("bad magic or truncated")
    bj, tk = struct.unpack(">QQ", blob[8:24])
    if tk != bj + 3600:
        raise ValueError("time header inconsistent")
    header = blob[:24]
    nonce = blob[24:36]
    ct = blob[36:]
    kek = time_key(final_key(keys), bj, tk)
    data = AESGCM(kek).decrypt(nonce, ct, header)
    open(dst, "wb").write(data)
    print(f"decrypted {src} -> {dst} ({len(data)} bytes, bj={bj}, tk={tk})")


def selftest(keys, tmp):
    open(tmp, "wb").write(b"hello-time-layer" * 1000)
    encrypt(keys, tmp, tmp + ".enc")
    decrypt(keys, tmp + ".enc", tmp + ".out")
    assert open(tmp, "rb").read() == open(tmp + ".out", "rb").read()
    print("roundtrip OK")
    blob = bytearray(open(tmp + ".enc", "rb").read())

    def reject(label, b):
        try:
            bj, tk = struct.unpack(">QQ", b[8:24])
            AESGCM(time_key(final_key(keys), bj, tk)).decrypt(bytes(b[24:36]), bytes(b[36:]), bytes(b[:24]))
            raise SystemExit("BUG: accepted " + label)
        except SystemExit:
            raise
        except Exception as e:
            print(label, "rejected:", type(e).__name__)

    bad = list(keys); bad[57] = bytes(32)
    try:
        AESGCM(time_key(final_key(bad), *struct.unpack(">QQ", blob[8:24]))).decrypt(bytes(blob[24:36]), bytes(blob[36:]), bytes(blob[:24]))
        raise SystemExit("BUG: wrong key accepted")
    except SystemExit:
        raise
    except Exception as e:
        print("missing/wrong key rejected:", type(e).__name__)

    b = bytearray(blob); b[-5] ^= 1; reject("ciphertext tamper", b)
    b = bytearray(blob); b[8] ^= 1; reject("time header tamper", b)
    b = bytearray(blob); b[0] ^= 1; reject("magic tamper", b)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "gen":
        gen_keys(sys.argv[2])
    elif cmd == "enc":
        encrypt(load_keys(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif cmd == "dec":
        decrypt(load_keys(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif cmd == "test":
        selftest(load_keys(sys.argv[2]), sys.argv[3])
