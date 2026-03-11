import threading
import base64
from common import (
    generate_rsa_keypair,
    export_public_key_b64,
    import_public_key_b64,
    rsa_encrypt,
    sign_message,
    send_json,
    recv_json,
    ReplayProtector
)

HOST = "127.0.0.1"
PORT = 5000
EXPECTED_CLIENTS = {"A", "B", "C"}


class KDCServer:
    def __init__(self):
        self.server_private, self.server_public = generate_rsa_keypair()
        self.clients = {}       # client_id -> socket
        self.pubkeys = {}       # client_id -> public key object
        self.lock = threading.Lock()
        self.group_key = None
        self.replay = ReplayProtector(window_seconds=60)

    def start(self):
        import socket
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind((HOST, PORT))
        server.listen(5)

        print(f"KDC listening on {HOST}:{PORT}")
        print("KDC public key:")
        print(export_public_key_b64(self.server_public))
        print()

        while True:
            client_sock, addr = server.accept()
            threading.Thread(target=self.handle_client, args=(client_sock,), daemon=True).start()

    def handle_client(self, sock):
        client_id = None
        try:
            hello = recv_json(sock)
            if not hello or hello.get("type") != "HELLO":
                sock.close()
                return

            client_id = hello["client_id"]
            client_pub = import_public_key_b64(hello["public_key"])

            with self.lock:
                self.clients[client_id] = sock
                self.pubkeys[client_id] = client_pub

            print(f"{client_id} connected and registered.")

            send_json(sock, {
                "type": "INFO",
                "message": f"{client_id} registered. Waiting for all clients..."
            })

            self.try_distribute_group_key()

            while True:
                packet = recv_json(sock)
                if packet is None:
                    break

                if packet.get("type") == "CHAT":
                    self.handle_chat(packet)

                elif packet.get("type") == "REPLAY_TEST":
                    # intentionally forward same packet for demo if needed
                    self.handle_chat(packet["chat_packet"], replay_test=True)

        except Exception as e:
            print(f"Error with client {client_id}: {e}")
        finally:
            if client_id:
                with self.lock:
                    self.clients.pop(client_id, None)
                    self.pubkeys.pop(client_id, None)
            sock.close()
            print(f"{client_id} disconnected.")

    def try_distribute_group_key(self):
        with self.lock:
            if set(self.clients.keys()) == EXPECTED_CLIENTS and self.group_key is None:
                from Crypto.Random import get_random_bytes
                self.group_key = get_random_bytes(16)
                print("\nAll clients connected. Distributing shared group key Ks...\n")

                for cid, sock in self.clients.items():
                    pub = self.pubkeys[cid]
                    encrypted_ks = rsa_encrypt(pub, self.group_key)
                    encrypted_ks_b64 = base64.b64encode(encrypted_ks).decode()

                    signed_data = f"{cid}|{encrypted_ks_b64}".encode()
                    signature_b64 = sign_message(self.server_private, signed_data)

                    send_json(sock, {
                        "type": "KEY_DIST",
                        "for_client": cid,
                        "encrypted_ks": encrypted_ks_b64,
                        "signature": signature_b64,
                        "kdc_public_key": export_public_key_b64(self.server_public)
                    })

                # send public key directory
                directory = {
                    cid: export_public_key_b64(pub)
                    for cid, pub in self.pubkeys.items()
                }

                for sock in self.clients.values():
                    send_json(sock, {
                        "type": "DIRECTORY",
                        "directory": directory
                    })

                print("Key distribution done.\n")

    def handle_chat(self, packet, replay_test=False):
        sender = packet["sender"]
        msg_id = packet["msg_id"]
        timestamp = packet["timestamp"]

        if not replay_test and self.replay.is_replay_or_stale(msg_id, timestamp):
            print(f"KDC rejected replay/stale packet from {sender}")
            return

        print(f"KDC received message from {sender}. Forwarding to others...")

        with self.lock:
            for cid, sock in self.clients.items():
                if cid != sender:
                    send_json(sock, packet)


if __name__ == "__main__":
    KDCServer().start()