import hashlib
from crypto.md5_engine import md5_hash, count_bit_diff

TEST_VECTORS = [
    "",                                # Empty string
    "a",                               # 1 byte
    "abc",                             # Standard RFC vector
    "message digest",                  # Standard RFC vector
    "A" * 55,                          # 1 byte before padding boundary (1 block)
    "A" * 56,                          # Exact boundary (must force 2 blocks)
    "A" * 64,                          # Exact block size (must force 2 blocks)
    "Operation-X: Secret Payload 007", # Realistic game message
]

for msg in TEST_VECTORS:
    ours = md5_hash(msg)["digest"]
    expected = hashlib.md5(msg.encode("utf-8")).hexdigest()
    assert ours == expected, f"MISMATCH on {msg!r}: got {ours}, expected {expected}"

# Verify avalanche bit counter
h1 = md5_hash("ATTACK AT DAWN")["digest"]
h2 = md5_hash("ATTACK AT DAWM")["digest"]
diff_bits = count_bit_diff(h1, h2)
assert 0 < diff_bits < 128, f"Unexpected bit diff: {diff_bits}"

print(f"ALL {len(TEST_VECTORS)} MD5 TESTS PASSED! Avalanche diff: {diff_bits}/128 bits.")