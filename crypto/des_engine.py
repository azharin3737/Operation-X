# des_engine.py
# DES written from scratch (no crypto library).

# We keep the data as strings of '0' and '1' (for example "01101000").
# It is slower than using numbers, but it is easy to read and easy to show
# every step to the player (key schedule, 16 rounds, S-boxes).

# Big picture of DES:
#   1. make 16 subkeys from the 64-bit key (key schedule)
#   2. initial permutation (IP) on the 64-bit block
#   3. 16 Feistel rounds
#   4. swap left and right, then final permutation (FP)

import secrets

#------------------------------------------------------------------ tables ------------------------------------------------------------------------------------------
#These tables come from the DES standard (slide)

# IP: initial permutation, it shuffles the 64 bits of the block first
IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
      62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
      61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]

# FP: final permutation, it is the opposite of IP / we called it as inverse permutation (IP⁻¹)
FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
      38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
      36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
      34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]

# E: expansion table, it stretches the 32-bit right half to 48 bits
# (some bits are used twice)
E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
     8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
     16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
     24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]

# P: permutation done at the end of the round function (32 bits in, 32 bits out)
P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
     2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]

# PC-1: takes the 64-bit key and keeps 56 bits (it drops the 8 parity bits)
PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]

# PC-2: picks 48 of the 56 bits to make one subkey
PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]

# how many bits we rotate left in each of the 16 rounds of the key schedule (16 rounds)
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# the 8 S-boxes. each one has 4 rows and 16 columns.
# it takes 6 bits in and gives 4 bits out (this is the part that makes DES non-linear)
SBOXES = [
    [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
     [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
     [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
     [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
    [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
     [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
     [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
     [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
    [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
     [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
     [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
    [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
     [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
     [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
     [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
    [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
     [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
     [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
     [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
    [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
     [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
     [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
     [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
    [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
     [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
     [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
     [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
    [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
     [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
     [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
     [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
]


#------------------------------------------------------------------ bit helpers -------------------------------------------------------------------------------------
def bytes_to_bits(data: bytes) -> str:
    #b'A' -> '01000001'. Every byte becomes 8 characters of 0/1
    return "".join(f"{b:08b}" for b in data)


def bits_to_bytes(bits: str) -> bytes:
    #Opposite of bytes_to_bits
    return int(bits, 2).to_bytes(len(bits) // 8, "big") 


def bits_to_hex(bits: str) -> str:
    #turn 0/1 into hexadecimal (base-16 0-9 and A-F) 
    return f"{int(bits, 2):0{len(bits) // 4}X}"


def permute(bits: str, table) -> str:
    #Rearrange the bits using a table. (A,B,C -> C,B,A from table)
    #The table numbers start from 1, so we do i - 1 for Python's index
    return "".join(bits[i - 1] for i in table)


def xor_bits(a: str, b: str) -> str:
    #XOR two bit strings. Same bits give 0, different bits give 1
    #this one just straightforward XOR function
    return "".join("0" if x == y else "1" for x, y in zip(a, b))


def left_shift(bits: str, n: int) -> str:
    #Circular left shift: the bits that fall off the left go to the right side.
    #example: bits = 11001 and n = 2, result = 00111
    return bits[n:] + bits[:n]


#------------------------------------------------------------------ key handling --------------------------------------------------------------------------------------
def random_key() -> bytes:
    #make a random 64-bit (8 byte) DES key
    return secrets.token_bytes(8)


def key_schedule(key: bytes):

    # Make the 16 subkeys (one for each round).
    #   1) PC-1: 64-bit key -> 56 bits
    #   2) split into two halves C and D (28 bits each)
    #   3) every round: shift C and D to the left (1 or 2 bits, see SHIFTS)
    #   4) PC-2: join C and D, pick 48 bits -> this is the subkey of the round
    # Returns a list of 16 dicts so the game can show them.

    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 bytes")
    k56 = permute(bytes_to_bits(key), PC1)    #step 1
    c, d = k56[:28], k56[28:]                 #step 2
    rows = []
    for rnd, shift in enumerate(SHIFTS, 1):
        c, d = left_shift(c, shift), left_shift(d, shift)    #step 3
        rows.append({"round": rnd, "shift": shift, "C": c, "D": d,
                     "subkey": permute(c + d, PC2)})         #step 4
    return rows


def subkeys(key: bytes):
    #take the subkey from key_schedule 
    return [r["subkey"] for r in key_schedule(key)]


#------------------------------------------------------------------ round function (Feistel Round) ---------------------------------------------------------------------
def sbox_lookup(box: int, six: str): #S-BOX

    #look up one S-box. `box` is 0 to 7 (8 box) and `six` is 6 bits like '101101'
    #returns (row, column, value)
    
    row = int(six[0] + six[5], 2)   #row    = first bit + last bit
    col = int(six[1:5], 2)          #column = the 4 bits in the middle (1:5 mean start at 1 and stop BEFORE 5 :) 
    return row, col, SBOXES[box][row][col] #check the row and col at the box, thats the answer for box 


def feistel(r32: str, k48: str, detail: bool = False): 

    # The round function f(R, K). It works like this:
    # If detail=True we also return all the middle values for the step view.

    expanded = permute(r32, E)               # step 1 expand R from 32 to 48 bits (table E)
    mixed = xor_bits(expanded, k48)          # step 2 XOR with the 48-bit subkey
    out, sboxes = "", []
    for i in range(8):                       # step 3 cut into 8 pieces of 6 bits, each piece goes to its own S-box (6 bits -> 4 bits)
        six = mixed[i * 6:(i + 1) * 6]
        row, col, val = sbox_lookup(i, six)
        out += f"{val:04b}"                  # keep the answer as 4 bits
        sboxes.append({"box": i + 1, "input": six, "row": row, "col": col, "value": val})
    result = permute(out, P)                 # step 4 join the 8 outputs (32 bits) and permute with table P
    if detail:
        return result, {"expanded": expanded, "xor": mixed, "sboxes": sboxes,
                        "sbox_out": out, "permuted": result}
    return result


#----------------------------------------------------------------- one block -----------------------------------------------------------------------------------------
def process_block(block: bytes, sks, trace=None) -> bytes:
    
    # Run one 8-byte block through DES using the list of 16 subkeys `sks`
    # For encryption we give the subkeys in normal order
    # For decryption we give them in reverse order (that is the only difference!)
    # If `trace` is a list, we save L and R after every round for the step view
    
    bits = permute(bytes_to_bits(block), IP)     # initial permutation
    left, right = bits[:32], bits[32:]           # split into L0 and R0
    if trace is not None:
        trace.append((0, left, right))
    # 16 Feistel rounds:  new L = old R,   new R = old L XOR f(old R, subkey)
    for i, k in enumerate(sks, 1):
        left, right = right, xor_bits(left, feistel(right, k))
        if trace is not None:
            trace.append((i, left, right))
    # after round 16 we swap the halves (R16 then L16) and do the final permutation
    return bits_to_bytes(permute(right + left, FP))


def encrypt_block(block: bytes, key: bytes, trace=None) -> bytes:
    #encrypt one 8-byte block
    return process_block(block, subkeys(key), trace)


def decrypt_block(block: bytes, key: bytes, trace=None) -> bytes:
    #decrypt one 8-byte block (same as encrypt but subkeys reversed)
    return process_block(block, subkeys(key)[::-1], trace)


# ------------------------------------------------------------------ padding / modes -----------------------------------------------------------------------------
def pad_pkcs7(data: bytes, size: int = 8) -> bytes:

    # DES only works on full 8-byte blocks, so we fill up the last block.
    # PKCS#7: add N bytes and each of them has the value N.
    # Example: 5 bytes of data needs 3 more, so we add 03 03 03.
    # If the data is already full we add a whole extra block of 08.

    n = size - len(data) % size
    return data + bytes([n]) * n


def unpad_pkcs7(data: bytes, size: int = 8) -> bytes:
    #Remove the padding. If the padding looks wrong we raise an error (maybe tampered)
    if not data or len(data) % size:
        raise ValueError("bad length")
    n = data[-1]                     #the last byte tells us how many bytes to remove
    if n < 1 or n > size or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-n]


def split_blocks(data: bytes):
    #Cut the data into pieces of 8 bytes
    return [data[i:i + 8] for i in range(0, len(data), 8)]


def _check_mode(mode: str, iv: bytes) -> str:
    #Make sure the mode and IV are valid before we start encrypting/decrypting
    mode = mode.upper()                      # so "cbc" and "CBC" both work
    if mode not in ("ECB", "CBC"):
        raise ValueError("mode must be ECB or CBC")
    # CBC needs an IV of exactly 8 bytes, ECB does not use one
    if mode == "CBC" and (iv is None or len(iv) != 8):
        raise ValueError("CBC mode needs an 8-byte IV")
    return mode


def encrypt(data: bytes, key: bytes, mode: str = "ECB", iv: bytes = None, want_trace: bool = False):

    # Encrypt a whole message.
    #   ECB: every block is encrypted on its own (simple, but same block = same output)
    #   CBC: each plaintext block is XORed with the previous ciphertext block first
    #        (the first block uses the IV), so same blocks give different output
    # Returns (ciphertext, traces). traces has the round details for each block.

    mode = _check_mode(mode, iv)      # stop early if the mode or IV is wrong
    sks = subkeys(key)
    padded = pad_pkcs7(data)
    out, traces, prev = b"", [], iv      # prev = previous ciphertext block (starts as IV)
    for block in split_blocks(padded):
        if mode == "CBC":
            # XOR the block with the previous cipher block
            block = bytes(a ^ b for a, b in zip(block, prev))
        tr = [] if want_trace else None
        enc = process_block(block, sks, tr)
        if want_trace:
            traces.append(tr)
        out += enc
        prev = enc
        
    return out, traces


def decrypt(data: bytes, key: bytes, mode: str = "ECB", iv: bytes = None, unpad: bool = True) -> bytes:
  
    # Decrypt a whole message.
    # If unpad is True we remove the padding at the end (and raise ValueError if it is wrong).
    # The game sets unpad=False when the message was tampered, to still show the garbage text.
  
    mode = _check_mode(mode, iv)      # stop early if the mode or IV is wrong
    sks = subkeys(key)[::-1]          # reversed subkeys for decryption
    out, prev = b"", iv
    for block in split_blocks(data):
        dec = process_block(block, sks)
        if mode == "CBC":
            # undo the XOR from encryption using the previous cipher block
            dec = bytes(a ^ b for a, b in zip(dec, prev))
        out += dec
        prev = block                  # in CBC we need the cipher block, not the plain one
    return unpad_pkcs7(out) if unpad else out