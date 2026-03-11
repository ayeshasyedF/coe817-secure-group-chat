import json
import time
import base64
import secrets
import socket
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


# =========================
# RSA helpers
# =========================

def generate_rsa_keypair():
    key = RSA.generate(2048)
    return key, key.publickey()


def export_public_key_b64(pubkey):
    return base64.b64encode(pubkey.export_key()).decode()


def import_public_key_b64(pub_b64):
    return RSA.import_key(base64.b64decode(pub_b64.encode()))


def rsa_encrypt(pubkey, data: bytes) -> bytes:
    cipher = PKCS1_OAEP.new(pubkey)
    return cipher.encrypt(data)


def rsa_decrypt(privkey, ciphertext: bytes) -> bytes:
    cipher = PKCS1_OAEP.new(privkey)
    return cipher.decrypt(ciphertext)


# =========================
# AES helpers
# =========================

def aes_encrypt(key: bytes, plaintext: bytes) -> dict:
    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
    return {
        "iv": base64.b64encode(cipher.iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }


def aes_decrypt(key: bytes, enc_dict: dict) -> bytes:
    iv = base64.b64decode(enc_dict["iv"])
    ciphertext = base64.b64decode(enc_dict["ciphertext"])
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


# =========================
# Signature helpers
# =========================

def sign_message(privkey, data: bytes) -> str:
    h = SHA256.new(data)
    signature = pkcs1_15.new(privkey).sign(h)
    return base64.b64encode(signature).decode()


def verify_signature(pubkey, data: bytes, signature_b64: str) -> bool:
    try:
        signature = base64.b64decode(signature_b64.encode())
        h = SHA256.new(data)
        pkcs1_15.new(pubkey).verify(h, signature)
        return True
    except Exception:
        return False


# =========================
# JSON/socket helpers
# =========================

def send_json(sock: socket.socket, obj: dict):
    data = json.dumps(obj).encode()
    length = len(data).to_bytes(4, "big")
    sock.sendall(length + data)


def recv_json(sock: socket.socket):
    length_bytes = recv_exact(sock, 4)
    if not length_bytes:
        return None
    length = int.from_bytes(length_bytes, "big")
    data = recv_exact(sock, length)
    if not data:
        return None
    return json.loads(data.decode())


def recv_exact(sock: socket.socket, n: int):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


# =========================
# Replay protection helpers
# =========================

class ReplayProtector:
    def __init__(self, window_seconds=60):
        self.window_seconds = window_seconds
        self.seen = {}

    def is_replay_or_stale(self, msg_id: str, timestamp: float) -> bool:
        now = time.time()

        # stale check
        if abs(now - timestamp) > self.window_seconds:
            return True

        # duplicate check
        if msg_id in self.seen:
            return True

        self.seen[msg_id] = timestamp

        # cleanup old entries
        old_keys = [k for k, ts in self.seen.items() if abs(now - ts) > self.window_seconds]
        for k in old_keys:
            del self.seen[k]

        return False


def make_msg_id():
    return secrets.token_hex(16)