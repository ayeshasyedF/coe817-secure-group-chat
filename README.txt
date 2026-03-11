# COE817 – Lab 4: Secure Group Chat with KDC

This project implements a secure group chat system using a **Key Distribution Center (KDC)**.
Three clients (A, B, C) communicate through a server that distributes a shared encryption key and forwards messages securely.

The system demonstrates the following security mechanisms:

* Authenticated key distribution
* AES encrypted group messaging
* RSA digital signatures
* Replay attack protection
* Secure message forwarding through a KDC

---

# System Architecture

```
            KDC SERVER
         (Key Distributor)

           /    |    \
          A     B     C
        Clients exchanging messages
```

**Workflow**

1. Clients connect to the KDC and register with their public keys.
2. The KDC generates a shared AES group key **Ks**.
3. Ks is encrypted separately for each client using RSA.
4. Clients decrypt Ks using their private key.
5. Clients encrypt messages using AES(Ks).
6. Messages are digitally signed using RSA.
7. The KDC forwards messages to the other two clients.

---

# Security Features

## AES Encryption

All chat messages are encrypted using a shared AES group key **Ks**.

```
Ciphertext = AES(Ks, message)
```

This ensures **confidentiality**.

---

## Digital Signatures

Each client signs its messages using RSA.

```
Signature = Sign_private(message)
```

Receivers verify using the sender's public key.

This ensures:

* Authenticity
* Message integrity

---

## Replay Attack Protection

Each message includes:

* timestamp
* unique message ID

Clients maintain a record of previously seen message IDs.

Messages are rejected if:

* the ID was already seen
* the timestamp is outside the allowed window

This prevents attackers from replaying captured packets.

---

# Project Structure

```
coe817_lab4/
│
├── kdc_server.py
├── client.py
├── common.py
├── requirements.txt
└── README.md
```

### common.py

Shared cryptographic utilities:

* RSA key generation
* AES encryption/decryption
* Digital signatures
* JSON network messaging
* Replay protection

### kdc_server.py

Key Distribution Center server responsible for:

* accepting clients
* distributing group key Ks
* forwarding encrypted chat messages

### client.py

Client application used by A, B, and C.

Handles:

* key generation
* message encryption
* digital signatures
* replay protection
* message verification

---

# Installation

Install the required dependency:

```
pip install -r requirements.txt
```

Or manually install:

```
pip install pycryptodome
```

---

# Running the Program

Run the server first.

```
python kdc_server.py
```

Then run three clients in separate terminals.

```
python client.py A
python client.py B
python client.py C
```

After all three clients connect, the KDC distributes the group key and the chat becomes active.

---

# Example Usage

Client A sends a message:

```
[A] > hello
```

The message is:

1. Signed with A's private key
2. Encrypted using AES(Ks)
3. Sent to the KDC

The KDC forwards the message to B and C.

Receivers:

1. Decrypt
