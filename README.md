# Mesh-Routed Deferred Settlement

![Python](https://img.shields.io/badge/Python_3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Pydantic](https://img.shields.io/badge/Pydantic-E92063?style=for-the-badge&logo=pydantic&logoColor=white)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-D71F00?style=for-the-badge&logo=sqlalchemy&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![RSA-OAEP](https://img.shields.io/badge/RSA--OAEP-F59E0B?style=for-the-badge)
![AES-256-GCM](https://img.shields.io/badge/AES--256--GCM-7C3AED?style=for-the-badge)
![Ed25519](https://img.shields.io/badge/Ed25519-2563EB?style=for-the-badge)

A FastAPI backend that demonstrates **offline UPI payments routed through a Bluetooth-style mesh network**. You're in a basement with zero connectivity and you want to send your friend ₹500. Your phone encrypts and signs the payment and broadcasts it to nearby phones. The packet hops from device to device until *some* phone walks outside, gets 4G, and uploads it to this backend, which decrypts it, drops duplicates and settles it.

This repo is the **server side** of that system, plus a software simulator of the mesh, so you can demo the whole flow on one laptop without Bluetooth hardware.

---

## Table of Contents

1. [What this demo proves](#what-this-demo-proves)
2. [How to run it](#how-to-run-it)
3. [The demo flow (step by step)](#the-demo-flow-step-by-step)
4. [Architecture](#architecture)
5. [The three hard problems and how they're solved](#the-three-hard-problems-and-how-theyre-solved)
6. [File-by-file walkthrough](#file-by-file-walkthrough)
7. [API reference](#api-reference)
8. [Tests](#tests)
9. [What's NOT real (and what would change for production)](#whats-not-real-and-what-would-change-for-production)
10. [Honest limitations of the concept](#honest-limitations-of-the-concept)
11. [Troubleshooting](#troubleshooting)

---

## What this demo proves

1. **A payment can travel from sender to backend through untrusted intermediaries** without them being able to read it or change it unnoticed. (Hybrid RSA + AES-GCM encryption.)
2. **The same payment arriving at once through several bridge nodes settles exactly once.** (Atomic claim on the ciphertext hash.)
3. **A tampered, expired or forged packet is rejected** before it touches the ledger.

---

## How to run it

### Prerequisites

- **Python 3.11 or newer.** Check with `python --version`.
- No database server or Redis needed.

### Run on Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m upimesh.main
```

### Run on Mac/Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m upimesh.main
```

### Open the dashboard

**http://localhost:8080** (interactive API docs at `/docs`)

### Stop the server

`Ctrl+C` in the terminal.

### Run the tests

```bash
python -m pytest
```

---

## The demo flow (step by step)

### Step 1 — Compose a payment

Choose sender, receiver, amount and PIN (`1234` for every demo account). Click **"📤 Inject into Mesh"**.

Behind the button:
- The server plays the part of the sender's phone.
- It builds a `PaymentInstruction` with a unique nonce and the current time.
- It signs it with the sender phone's Ed25519 key.
- It encrypts it with the server's RSA public key (hybrid encryption, below).
- It wraps the ciphertext in a `MeshPacket` with a TTL of 5 and hands it to `phone-alice`.

### Step 2 — Run gossip rounds

Click **"🔄 Run Gossip Round"**. Each round, every device holding a packet shares it with every other device, and the copy's TTL drops by one. In this simulator everyone is in range, so one round reaches all five phones.

### Step 3 — Bridge node walks outside

Click **"📡 Bridges Upload to Backend"**. `phone-bridge` is the only device with internet. It uploads every packet it holds, and the backend:

1. Hashes the ciphertext (SHA-256).
2. Claims the hash in the idempotency cache.
3. Decrypts with the RSA private key.
4. Checks that the payment is less than 24 hours old and not future-dated.
5. Checks the signature and PIN, then debits and credits in one database transaction.

Watch **Account Balances** and the **Transaction Ledger** change.

### Step 4 — Demonstrate idempotency

Click upload again. The result is `DUPLICATE_DROPPED` and no money moves.

The default mesh has only one bridge. To see the *simultaneous* case, run:

```bash
python -m pytest -k three_bridges
```

It delivers one packet from 3 threads at once and checks that exactly one settles.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│                    SENDER PHONE (offline)                    │
│  PaymentInstruction { senderVpa, receiverVpa, amount,        │
│                       pinHash, nonce, signedAt, signature }  │
│             │ sign, then encrypt                             │
│             ▼                                                │
│  MeshPacket { packetId, ttl, createdAt, ciphertext }         │
└─────────────────────────────┬────────────────────────────────┘
                              │ Bluetooth-style gossip
                              ▼
        stranger 1 ──▶ stranger 2 ──▶ bridge ◀── gets 4G
                                        │ upload
                                        ▼
┌──────────────────────────────────────────────────────────────┐
│                        FASTAPI BACKEND                       │
│  [1] SHA-256 of ciphertext                                   │
│  [2] IdempotencyService.claim(hash)    duplicates stop here  │
│  [3] crypto.decrypt()                  RSA-OAEP + AES-GCM    │
│  [4] Freshness check                                         │
│  [5] settle()                          signature, PIN,       │
│                                        debit, credit, ledger │
└──────────────────────────────────────────────────────────────┘
```

---

## The three hard problems and how they're solved

### Problem 1: Untrusted intermediates

A stranger's phone is carrying your payment. How do you stop them reading or changing it?

**Solution: hybrid encryption (RSA-OAEP + AES-256-GCM).** RSA can only encrypt small inputs, so:

1. Generate a fresh AES-256 key for this packet.
2. Encrypt the JSON with AES-256-GCM.
3. Encrypt the AES key with RSA-OAEP.
4. Concatenate `[256-byte encrypted key][12-byte IV][ciphertext + 16-byte tag]`.

GCM is authenticated encryption, so a modified packet fails to decrypt. See `crypto.py`.

Encryption alone doesn't prove who sent a payment, because anyone can fetch the public key. That is why each payment is also **signed** by the sender's phone.

### Problem 2: The duplicate storm

Three bridges upload the same packet at the same instant. Processing all three would debit the sender three times.

**Solution: atomic claim on the ciphertext hash.**

```python
# services.py
with self._lock:
    if packet_hash in self._seen:
        return False
    self._seen[packet_hash] = time.time()
    return True
```

The lock makes check-and-set one step, so exactly one caller gets `True`.

The key is the ciphertext, not `packetId`, because a relay can rewrite `packetId`. Hashing also happens before the more expensive decryption. As a fallback, `transactions.packet_hash` is unique in the database.

In production this dictionary would be Redis: `SET key NX EX 86400`.

### Problem 3: Replay attacks

Someone captures a packet and sends it again later.

- `signedAt` is inside the encrypted, signed payload. Packets older than 24 hours are rejected.
- A random `nonce` makes two genuine ₹100 payments different, while a replay is byte-identical and gets caught.

---

## File-by-file walkthrough

```text
├── requirements.txt
├── README.md
├── docs/tech-stack.svg
├── upimesh/
│   ├── main.py                 API routes, access rules, startup
│   ├── config.py               Port, host, TTLs, bridge tokens
│   ├── models.py               Account, Transaction, MeshPacket, PaymentInstruction
│   ├── crypto.py               Server key, encryption, signatures, hashing
│   ├── mesh.py                 Virtual devices and gossip
│   ├── services.py             Idempotency, ingestion, settlement, demo phone
│   └── templates/dashboard.html
└── tests/
    ├── test_idempotency_concurrency.py
    └── test_auth.py
```

---

## API reference

| Method | Path | What it does |
|---|---|---|
| GET | `/` | Dashboard |
| GET | `/api/server-key` | Server's RSA public key (base64) |
| GET | `/api/accounts` | All accounts and balances |
| GET | `/api/transactions` | Last 20 transactions |
| GET | `/api/mesh/state` | State of every virtual device |
| POST | `/api/demo/send` | Simulate the sender phone: encrypt and inject |
| POST | `/api/mesh/gossip` | Run one gossip round |
| POST | `/api/mesh/flush` | Bridges upload, in parallel |
| POST | `/api/mesh/reset` | Clear mesh and idempotency cache |
| POST | `/api/bridge/ingest` | Upload from a real bridge (token required) |

Only `/api/server-key` and `/api/bridge/ingest` answer requests from other machines.

### Request format for `/api/bridge/ingest`

Set tokens before starting the server, for example `BRIDGE_TOKENS="phone-bridge-42:long-random-secret"`. The dashboard works without one. To accept other machines, also set `HOST=0.0.0.0` and use HTTPS. A reverse proxy on the same machine must forward only the two remote paths.

```http
POST /api/bridge/ingest
Content-Type: application/json
X-Bridge-Node-Id: phone-bridge-42
X-Bridge-Token: long-random-secret
X-Hop-Count: 3

{
  "packetId": "550e8400-e29b-41d4-a716-446655440000",
  "ttl": 2,
  "createdAt": 1730000000000,
  "ciphertext": "base64-encoded-RSA-and-AES-blob"
}
```

Response:

```json
{
  "outcome": "SETTLED",
  "packetHash": "a3f8c9...",
  "reason": null,
  "transactionId": 1
}
```

`outcome` is `SETTLED`, `REJECTED` (insufficient balance), `DUPLICATE_DROPPED` or `INVALID`.

---

## Tests

Eight tests cover:

- Three simultaneous deliveries settle exactly once
- Tampered ciphertext is rejected
- Encryption round trip
- Insufficient balance and wrong PIN move no money
- A forged signature is refused
- Bridge uploads need the right token
- The simulator is local only
---

## What's NOT real (and what would change for production)

| In the demo | In production |
|---|---|
| In-memory SQLite | PostgreSQL or MySQL with replicas |
| Dictionary for idempotency | Redis with `SET NX EX` |
| RSA key regenerated on every start | Private key in an HSM or KMS |
| Demo phone keys made by the server | Keys generated and kept on each phone, with enrolment and revocation |
| Simulated mesh | BLE or Wi-Fi Direct |
| Own ledger | Integration with NPCI and a bank |
| Shared bridge tokens | Mutual TLS or bridge certificates |
| Plain SHA-256 of a 4-digit PIN | Real PIN verification by the bank |
| No rate limiting | Per-bridge and per-sender limits |
| Console logs | Structured logs and alerts |
---

## Honest limitations of the concept

1. **The receiver can't check offline that the sender has the money.** "₹500 sent" is only a promise until it settles. UPI Lite addresses this with a pre-funded wallet.
2. **A sender can double-spend offline** by sending the same balance to two people. The later upload is rejected.
3. **Real Bluetooth relaying is hard.** Phone operating systems restrict background Bluetooth. This demo simulates it.
4. **Privacy and liability.** Strangers carry your encrypted packet, and its existence is itself information.

An accurate name for the idea is **mesh-routed deferred settlement**, not real-time offline UPI.

---

## Troubleshooting

- **`python` not found:** install Python 3.11+ and tick "Add to PATH" on Windows.
- **PowerShell won't run `Activate.ps1`:** run `Set-ExecutionPolicy -Scope Process RemoteSigned`, then try again.
- **`No module named upimesh`:** run the command from the project folder, not from inside `.venv`.
- **Port 8080 in use:** change `PORT` in `upimesh/config.py`.
- **`401` from `/api/bridge/ingest`:** check `BRIDGE_TOKENS` and both headers.
---
