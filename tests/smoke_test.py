import os
import sys

# Ensure the project root is on sys.path whether run directly or via `python -m tests.smoke_test`
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto import rsa_engine, des_engine, md5_engine

print("=== 1. Testing RSA Key Generation ===")
p = rsa_engine.random_prime(8)
q = rsa_engine.random_prime(8)
while p == q:
    q = rsa_engine.random_prime(8)

phi = (p - 1) * (q - 1)
e = rsa_engine.valid_exponents(phi)[0]
keys = rsa_engine.generate_keypair(p, q, e)
n, e_pub, d_priv = keys["n"], keys["e"], keys["d"]
print(f"RSA OK -> p={p}, q={q}, n={n}, e={e_pub}, d={d_priv}")

print("\n=== 2. Testing RSA Key Exchange (8-byte DES Key) ===")
des_key = des_engine.random_key()
rsa_mode, encrypted_key = rsa_engine.encrypt_key(des_key, e_pub, n)
recovered_key = rsa_engine.decrypt_key(encrypted_key, d_priv, n, rsa_mode, length=len(des_key))
assert recovered_key == des_key, f"RSA key mismatch! {recovered_key!r} != {des_key!r}"
print(f"RSA Key Exchange OK ({rsa_mode}) -> DES Key Hex: {des_key.hex()}")

print("\n=== 3. Testing DES Encrypt & Decrypt (ECB) ===")
message = "OPERATION X TEST"
message_bytes = message.encode("utf-8")
ct_ecb, _ = des_engine.encrypt(message_bytes, des_key, mode="ECB")
pt_ecb = des_engine.decrypt(ct_ecb, recovered_key, mode="ECB").decode("utf-8")
assert pt_ecb == message, f"DES ECB mismatch! {pt_ecb!r} != {message!r}"
print(f"DES ECB OK -> Ciphertext: {ct_ecb.hex()}")

print("\n=== 4. Testing DES Encrypt & Decrypt (CBC) ===")
iv = os.urandom(8)
ct_cbc, _ = des_engine.encrypt(message_bytes, des_key, mode="CBC", iv=iv)
pt_cbc = des_engine.decrypt(ct_cbc, recovered_key, mode="CBC", iv=iv).decode("utf-8")
assert pt_cbc == message, f"DES CBC mismatch! {pt_cbc!r} != {message!r}"
print(f"DES CBC OK -> Ciphertext: {ct_cbc.hex()}")

print("\n=== 5. Testing MD5 Integrity Match ===")
orig_res = md5_engine.md5_hash(message)
recv_res = md5_engine.md5_hash(pt_ecb)
orig_hash = orig_res["digest"]
recv_hash = recv_res["digest"]
assert orig_hash == recv_hash, f"MD5 mismatch! {orig_hash} != {recv_hash}"
assert md5_engine.count_bit_diff(orig_hash, recv_hash) == 0, "Expected 0 bit diff for identical digests"
assert len(orig_res["round_summaries"]) == 4, f"Expected 4 round summaries, got {len(orig_res['round_summaries'])}"
print(f"MD5 OK -> Digest: {orig_hash}")

print("\nALL 3 ENGINES INTEGRATED CLEANLY. READY FOR PHASE 3.")
