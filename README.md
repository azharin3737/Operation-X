# Operation X: Cipher Quest

An interactive Python CLI game that demonstrates how **RSA**, **DES**, and **MD5** work together to secure a message from end to end—covering asymmetric key exchange, symmetric encryption, and cryptographic integrity verification.

> **Course:** Cryptography Algorithm — Universiti Teknologi MARA (Faculty of Computer and Mathematical Sciences)  
> **Lecturer:** Dr. Najiahtul Syafiqah Binti Ismail

All core cryptographic algorithms (**RSA**, **DES**, and **MD5**) are implemented **from scratch in pure Python** using only the standard library for math, packing, and randomness. External libraries (`hashlib`, `pycryptodome`) are used strictly inside `tests/` to verify correctness.

---

## Storyline

Year 2049. You are **Agent X** of the Cipher Division. Enemy hackers monitor every communication channel. Your mission is to deliver a secret message safely to HQ using three cryptographic layers:
- **RSA** to protect the secret symmetric key in transit
- **DES** to encrypt the message payload
- **MD5** to generate a 128-bit fingerprint and detect tampering

---

## The 5 Mission Stages

| Stage | Challenge | What Happens |
| :--- | :--- | :--- |
| **Stage 1** | **RSA Key Generation** | Validate randomly generated prime candidates (`p`, `q`) with trial division & Miller-Rabin, compute `n = p * q` and `phi(n) = (p - 1)(q - 1)`, select a coprime public exponent `e`, and derive `d` using the Extended Euclidean Algorithm. |
| **Stage 2** | **DES Key Generation & Encryption** | Generate (or enter) a 64-bit DES key, derive all 16 48-bit round subkeys (`PC-1`, left circular shifts, `PC-2`), pad the plaintext with PKCS#7, encrypt 64-bit blocks across 16 Feistel rounds (`ECB` or `CBC`), and solve a live **DES S-Box lookup mini-challenge**. |
| **Stage 3** | **Secure Key Exchange (RSA)** | Encrypt the 64-bit DES key with the receiver's RSA public key `(n, e)` (whole-integer or byte-by-byte when `n` is smaller), then enter private key `d` to recover and verify the DES key. |
| **Stage 4** | **Message Hashing (MD5)** | Pad the plaintext to 512-bit blocks, inspect the state of registers `(A, B, C, D)` after each of the 4 MD5 rounds (`F`, `G`, `H`, `I`), complete the **Avalanche Effect challenge** (flip 1 character and count differing digest bits), and assemble the final packet (`DES ciphertext + RSA-encrypted DES key + MD5 digest`). |
| **Stage 5** | **Decryption & Integrity Verification** | Receive the packet back—which may be **secretly tampered with** in transit. Decrypt the DES key via RSA, decrypt the ciphertext via DES (subkeys in reverse order `K16..K1`), recompute the MD5 digest, and decide whether the message is **AUTHENTIC** or **TAMPERED**. |

---

## Features & Difficulty Levels

- **Time Attack Mode:** Optional per-stage countdown (`+10 pts` bonus if completed within the limit; `-5 pts` penalty if exceeded).
- **Learning / Step View:** Displays intermediate cryptographic workings—Extended Euclidean Algorithm steps, binary subkeys, all 16 DES Feistel rounds, RSA math examples, and full MD5 padded hex.
- **Interactive Hints:** Optional stage-specific hints available in every stage (free on Easy; small point deduction on Medium and Hard).
- **Leaderboard:** Saves top scores and fastest completion times to `leaderboard.json`.

| Setting | Easy | Medium | Hard |
| :--- | :---: | :---: | :---: |
| **RSA Prime Size** | 8-bit | 12-bit | 16-bit |
| **DES Mode** | ECB | ECB | CBC (random 8-byte IV) |
| **Message Size** | 1–7 bytes (1 block) | 8–64 bytes (multi-block) | 8–64 bytes (multi-block) |
| **Tamper Targets** | `ciphertext` | `ciphertext`, `digest` | `ciphertext`, `digest`, `iv` |
| **Show Digest Bit Diff** | Yes | No | No |
| **Time Attack Limit** | 180s / stage | 120s / stage | 90s / stage |
| **Hint Cost** | 0 pts | 2 pts | 4 pts |

---

## Project Structure

```text
Operation-X/
├── main.py                  # Entry point, storyline, menu, and mission loop
├── requirements.txt         # Optional test dependency (pycryptodome)
├── crypto/
│   ├── rsa_engine.py        # From-scratch RSA (Miller-Rabin, EGCD, keypair, key encrypt/decrypt)
│   ├── des_engine.py        # From-scratch DES (key schedule, IP/FP, Feistel, S-boxes, PKCS#7, ECB/CBC)
│   └── md5_engine.py        # From-scratch MD5 (RFC 1321 padding, 4 rounds/64 steps, bit-diff counter)
├── game/
│   ├── features.py          # Difficulty config, hints, GameState, timers, scoring, leaderboard
│   └── stages.py            # Interactive gameplay logic for Stages 1 through 5
└── tests/
    ├── verify_crypto.py     # Unit tests verifying RSA, DES, and MD5 against RFC/textbook/library vectors
    ├── smoke_test.py        # End-to-end integration test across all 3 engines
    └── test_md5.py          # Focused MD5 test vectors and avalanche check
```

---

## Getting Started

### Prerequisites
- **Python 3.10 or higher** (uses `int.bit_count()` and `X | Y` type annotations)

### Run the Game
No third-party packages are required to play the game:

```bash
python main.py
```

### Run the Verification Tests
Run the unit and integration test suites from the project root:

```bash
# Unit tests for MD5, DES, and RSA
python -m tests.verify_crypto

# End-to-end integration smoke test
python tests/smoke_test.py

# Standalone MD5 RFC 1321 vector check
python -m tests.test_md5
```

*(Optional)* To also enable the `pycryptodome` DES cross-check inside `tests/verify_crypto.py`:

```bash
pip install -r requirements.txt
python -m tests.verify_crypto
```

---

## Educational Security Note

**DES** (56-bit effective key size) and **MD5** (broken collision resistance) are implemented here strictly for educational demonstration. In modern production systems, use **AES-GCM** or **ChaCha20-Poly1305** for symmetric encryption, **SHA-256 / SHA-3** for hashing, and **RSA-2048+ (with OAEP)** or **ECDH** for key exchange.
