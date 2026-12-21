"""MD5 Cryptographic Hash Engine (RFC 1321).

Implements MD5 from scratch following the Merkle-Damgard iterative structure
and Davies-Meyer-style compression function covered in the lecture slides:
  - Step 1: Append padding bits ('1' bit followed by '0' bits until 448 mod 512)
  - Step 2: Append 64-bit little-endian original message length (in bits)
  - Step 3: Initialize the 4-word (128-bit) MD buffer (A, B, C, D)
  - Step 4: Process each 512-bit (16-word) block through 4 rounds (64 steps)
  - Step 5: Output the 128-bit digest by concatenating A, B, C, D in little-endian
"""

import math
import struct

# Mask to enforce unsigned 32-bit arithmetic (addition modulo 2^32)
MASK_32 = 0xFFFFFFFF

# Step 3: Initial MD Buffer values (32-bit registers A, B, C, D).
# Written here as standard 32-bit hex integers; in MD5 little-endian memory
# order they correspond to:
#   A: 01 23 45 67 -> 0x67452301
#   B: 89 ab cd ef -> 0xEFCDAB89
#   C: fe dc ba 98 -> 0x98BADCFE
#   D: 76 54 32 10 -> 0x10325476
INIT_A = 0x67452301
INIT_B = 0xEFCDAB89
INIT_C = 0x98BADCFE
INIT_D = 0x10325476

# Left-rotate shift amounts (s) for each of the 64 steps (4 rounds x 16 steps).
SHIFT_AMOUNTS = (
    # Round 1 (steps 1-16)
    [7, 12, 17, 22] * 4
    # Round 2 (steps 17-32)
    + [5, 9, 14, 20] * 4
    # Round 3 (steps 33-48)
    + [4, 11, 16, 23] * 4
    # Round 4 (steps 49-64)
    + [6, 10, 15, 21] * 4
)

# 64-element constant table T[0..63] (also denoted K_i), derived from the
# integer part of 2^32 * |sin(i + 1)| where (i + 1) is in radians.
T_CONSTANTS = [
    int(math.floor((1 << 32) * abs(math.sin(i + 1)))) & MASK_32
    for i in range(64)
]


def _left_rotate(value: int, shift: int) -> int:
    """Perform a 32-bit circular left shift (<<< s)."""
    value &= MASK_32
    return ((value << shift) | (value >> (32 - shift))) & MASK_32


def _func_f(x: int, y: int, z: int) -> int:
    """Round 1 nonlinear function: F(x, y, z) = (x AND y) OR ((NOT x) AND z).

    Acts as a bitwise conditional: 'IF x THEN y ELSE z' for controlled mixing.
    """
    return (x & y) | ((~x & MASK_32) & z)


def _func_g(x: int, y: int, z: int) -> int:
    """Round 2 nonlinear function: G(x, y, z) = (x AND z) OR (y AND (NOT z)).

    Acts as 'IF z THEN x ELSE y' to mix bits differently from Round 1.
    """
    return (x & z) | (y & (~z & MASK_32))


def _func_h(x: int, y: int, z: int) -> int:
    """Round 3 nonlinear function: H(x, y, z) = x XOR y XOR z.

    Outputs 1 when an odd number of input bits are 1, providing high diffusion.
    """
    return x ^ y ^ z


def _func_i(x: int, y: int, z: int) -> int:
    """Round 4 nonlinear function: I(x, y, z) = y XOR (x OR (NOT z)).

    Strengthens the avalanche effect and breaks predictable patterns.
    (Uses RFC 1321 bitwise OR '|' to match standard MD5 digests.)
    """
    return y ^ (x | (~z & MASK_32))


def _pad_message(data: bytes) -> bytes:
    """Pad input bytes to an exact multiple of 512 bits (64 bytes).

    Step 1: Append a single '1' bit (0x80 byte), then '0' bits (0x00 bytes)
            until message length in bits is congruent to 448 (mod 512),
            i.e. 56 (mod 64) bytes. Padding is always performed.
    Step 2: Append the original message length in bits as a 64-bit unsigned
            little-endian integer (using the low-order 64 bits if >= 2^64).
    """
    original_bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF

    # Step 1: Append 0x80 (binary 10000000) followed by zero bytes
    padded = bytearray(data)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0x00)

    # Step 2: Append 64-bit little-endian original bit length
    padded.extend(struct.pack("<Q", original_bit_len))
    return bytes(padded)


def summarize_rounds(rounds: list[dict]) -> list[dict]:
    """Extract the register state after each of the 4 rounds (steps 16, 32, 48, 64) per block.

    Useful for compact display (4 entries per 512-bit block instead of all 64 steps).
    """
    return [
        {
            "block": entry["block"],
            "round": entry["round"],
            "step": entry["step"],
            "function": entry["function"],
            "A": entry["A"],
            "B": entry["B"],
            "C": entry["C"],
            "D": entry["D"],
        }
        for entry in rounds
        if entry["step"] in (16, 32, 48, 64)
    ]


def md5_hash(message: str) -> dict:
    """Compute the MD5 hash of a message from scratch.

    Returns {
        'digest': str,
        'padded_hex': str,
        'rounds': list[dict],
        'round_summaries': list[dict],
    }
    where:
      - 'digest': 32-character lowercase hexadecimal MD5 digest (128 bits)
      - 'padded_hex': hex representation of the padded 512-bit-aligned message
      - 'rounds': trace of all 64 compression steps per 512-bit block
      - 'round_summaries': register state after each of the 4 rounds
        (steps 16, 32, 48, 64) per 512-bit block
    """
    # Convert string input to UTF-8 bytes (also accept raw bytes defensively)
    data = message.encode("utf-8") if isinstance(message, str) else bytes(message)

    # Steps 1 & 2: Pad message and append 64-bit little-endian bit length
    padded = _pad_message(data)

    # Step 3: Initialize chaining registers (IV)
    a0, b0, c0, d0 = INIT_A, INIT_B, INIT_C, INIT_D
    rounds_trace: list[dict] = []

    # Step 4: Process the padded message in 512-bit (64-byte) blocks
    num_blocks = len(padded) // 64
    for block_idx in range(num_blocks):
        block = padded[block_idx * 64 : (block_idx + 1) * 64]

        # Split the 512-bit block into 16 32-bit little-endian words M[0..15]
        words = struct.unpack("<16I", block)

        # Initialize working variables from the current chaining value
        a, b, c, d = a0, b0, c0, d0

        # Run 64 steps grouped into 4 rounds of 16 steps each
        for i in range(64):
            if i < 16:
                round_num = 1
                func_name = "F"
                f_val = _func_f(b, c, d)
                g = i
            elif i < 32:
                round_num = 2
                func_name = "G"
                f_val = _func_g(b, c, d)
                g = (5 * i + 1) % 16
            elif i < 48:
                round_num = 3
                func_name = "H"
                f_val = _func_h(b, c, d)
                g = (3 * i + 5) % 16
            else:
                round_num = 4
                func_name = "I"
                f_val = _func_i(b, c, d)
                g = (7 * i) % 16

            shift = SHIFT_AMOUNTS[i]

            # Core MD5 step: new_b = b + ((a + F(b, c, d) + M[g] + T[i]) <<< s)
            # All additions are modulo 2^32.
            temp = (a + f_val + words[g] + T_CONSTANTS[i]) & MASK_32
            new_b = (b + _left_rotate(temp, shift)) & MASK_32

            # Permute registers for the next step: (A, B, C, D) <- (D, new_b, B, C)
            a, b, c, d = d, new_b, b, c

            rounds_trace.append(
                {
                    "block": block_idx + 1,
                    "round": round_num,
                    "step": i + 1,
                    "function": func_name,
                    "word_index": g,
                    "shift": shift,
                    "A": f"{a:08x}",
                    "B": f"{b:08x}",
                    "C": f"{c:08x}",
                    "D": f"{d:08x}",
                }
            )

        # Davies-Meyer feed-forward: add block output to previous chaining value (mod 2^32)
        a0 = (a0 + a) & MASK_32
        b0 = (b0 + b) & MASK_32
        c0 = (c0 + c) & MASK_32
        d0 = (d0 + d) & MASK_32

    # Step 5: Concatenate A || B || C || D in little-endian byte order (128 bits = 32 hex chars)
    digest = struct.pack("<4I", a0, b0, c0, d0).hex()

    return {
        "digest": digest,
        "padded_hex": padded.hex(),
        "rounds": rounds_trace,
        "round_summaries": summarize_rounds(rounds_trace),
    }


def count_bit_diff(hex1: str, hex2: str) -> int:
    """Counts differing bits between two 32-char hex MD5 digests."""
    h1 = hex1.strip()
    h2 = hex2.strip()

    if len(h1) != 32 or len(h2) != 32:
        raise ValueError("Both inputs must be 32-character hexadecimal MD5 digests.")

    # XOR highlights every bit position that differs (1 where bits differ, 0 where equal)
    diff = int(h1, 16) ^ int(h2, 16)
    return diff.bit_count()
