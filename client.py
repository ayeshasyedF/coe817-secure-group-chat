import sys
import json
import time
import base64
import socket
import threading

from common import (
    generate_rsa_keypair,
    export_public_key_b64,
    import_public_key_b64,
    rsa_decrypt,
    aes_encrypt,
    aes_decrypt,
    sign_message,
    verify_signature,
    send_json,
    recv_json,
    ReplayProtector,
    make_msg_id
)

HOST = "127.0.0.1"
PORT = 5000


class ClientApp:
    def __init__(self, client_id):
        self.client_id = client_id
        self.private_key, self.public_key = generate_rsa_keypair()
        self.kdc_public_key = None
        self.group_key = None
        self.directory = {}  # client_id -> RSA public key
        self.replay = ReplayProtector(window_seconds=60)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    def start(self):
        self.sock.connect((HOST, PORT))

        send_json(self.sock, {
            "type": "HELLO",
            "client_id": self.client_id,
            "public_key": export_public_key_b64(self.public_key)
        })

        threading.Thread(target=self.listen_loop, daemon=True).start()

        while self.group_key is None or len(self.directory) < 3:
            time.sleep(0.2)

        print(f"\n[{self.client_id}] Ready to chat.")
        print("Type a message, or type '/replay' to simulate replay test, or 'exit' to quit.\n")

        last_packet = None

        while True:
            msg = input(f"[{self.client_id}] > ").strip()
            if msg.lower() == "exit":
                self.sock.close()
                break

            if msg == "/replay":
                if last_packet is not None:
                    print(f"[{self.client_id}] Re-sending old packet for replay demo.")
                    send_json(self.sock, {
                        "type": "REPLAY_TEST",
                        "chat_packet": last_packet
                    })
                else:
                    print("No previous packet to replay yet.")
                continue

            packet = self.build_chat_packet(msg)
            last_packet = packet

            print(f"\n[{self.client_id}] Protocol message being sent to KDC:")
            print(json.dumps(packet, indent=2))
            print()

            send_json(self.sock, packet)

    def listen_loop(self):
        try:
            while True:
                packet = recv_json(self.sock)
                if packet is None:
                    break

                ptype = packet.get("type")

                if ptype == "INFO":
                    print(f"[INFO] {packet['message']}")

                elif ptype == "KEY_DIST":
                    self.handle_key_distribution(packet)

                elif ptype == "DIRECTORY":
                    self.handle_directory(packet)

                elif ptype == "CHAT":
                    self.handle_chat(packet)

        except Exception as e:
            print(f"Listener error: {e}")

    def handle_key_distribution(self, packet):
        encrypted_ks = base64.b64decode(packet["encrypted_ks"].encode())
        self.kdc_public_key = import_public_key_b64(packet["kdc_public_key"])

        signed_data = f"{packet['for_client']}|{packet['encrypted_ks']}".encode()
        ok = verify_signature(self.kdc_public_key, signed_data, packet["signature"])

        if not ok:
            print(f"[{self.client_id}] KDC signature verification FAILED.")
            return

        self.group_key = rsa_decrypt(self.private_key, encrypted_ks)
        print(f"[{self.client_id}] Received group key Ks successfully.")

    def handle_directory(self, packet):
        for cid, pub_b64 in packet["directory"].items():
            self.directory[cid] = import_public_key_b64(pub_b64)
        print(f"[{self.client_id}] Received public key directory: {list(self.directory.keys())}")

    def build_chat_packet(self, message):
        msg_id = make_msg_id()
        timestamp = time.time()

        payload = {
            "sender": self.client_id,
            "timestamp": timestamp,
            "msg_id": msg_id,
            "message": message
        }

        payload_bytes = json.dumps(payload).encode()
        enc = aes_encrypt(self.group_key, payload_bytes)
        sig = sign_message(self.private_key, payload_bytes)

        return {
            "type": "CHAT",
            "sender": self.client_id,
            "timestamp": timestamp,
            "msg_id": msg_id,
            "encrypted_payload": enc,
            "signature": sig
        }

    def handle_chat(self, packet):
        sender = packet["sender"]
        msg_id = packet["msg_id"]
        timestamp = packet["timestamp"]

        if self.replay.is_replay_or_stale(msg_id, timestamp):
            print(f"[{self.client_id}] Replayed/stale message rejected.")
            return

        payload_bytes = aes_decrypt(self.group_key, packet["encrypted_payload"])
        payload = json.loads(payload_bytes.decode())

        sender_pub = self.directory.get(sender)
        if sender_pub is None:
            print(f"[{self.client_id}] Missing public key for sender {sender}")
            return

        sig_ok = verify_signature(sender_pub, payload_bytes, packet["signature"])

        print(f"\n[{self.client_id}] Received from {sender}")
        print(f"Decrypted payload: {payload}")
        print(f"Signature verification: {'SUCCESS' if sig_ok else 'FAILED'}")

        if sig_ok:
            print(f"[{self.client_id}] Final message: {payload['message']}\n")
        else:
            print(f"[{self.client_id}] Message rejected.\n")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in {"A", "B", "C"}:
        print("Usage: python client.py A|B|C")
        sys.exit(1)

    ClientApp(sys.argv[1]).start()