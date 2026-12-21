# stages.py
# Contains the 5 playable stages of OPERATION X : CIPHER QUEST.
#   Stage 1: RSA Key Generation
#   Stage 2: DES Key Generation and Encryption (with S-box mini-challenge)
#   Stage 3: Secure Key Exchange using RSA
#   Stage 4: Message Hashing using MD5 (with Avalanche challenge)
#   Stage 5: Decryption and Integrity Verification (Authentic vs Tampered)
#
# Uses game/features.py (GameState, DIFFICULTY, HINTS, helpers) as the single
# source of truth for scoring, timers, hints, and difficulty settings.

import os
import random

from crypto import des_engine as des, md5_engine as md5, rsa_engine as rsa
from game.features import banner, line, ask, ask_yn, ask_int, chunk


# ---------------------------------------------------------------------------
# Small display helpers specific to stages.py
# ---------------------------------------------------------------------------

def _find_small_factor(n: int) -> int | None:
    """Find a small divisor of a composite number to explain why it is not prime."""
    if n < 2:
        return None
    limit = min(int(n ** 0.5) + 1, 10000)
    for d in range(2, limit):
        if n % d == 0:
            return d
    return None


def _print_sbox_table(box_index: int) -> None:
    """Print one DES S-box (4 rows x 16 columns) so the player can solve it by hand."""
    table = des.SBOXES[box_index]
    print(f"\n  --- S-Box S{box_index + 1} Lookup Table ---")
    header = "  Row\\Col | " + " ".join(f"{col:2d}" for col in range(16))
    print(header)
    print("  " + "-" * (len(header) - 2))
    for row_idx, row in enumerate(table):
        values = " ".join(f"{val:2d}" for val in row)
        print(f"     {row_idx}    | {values}")


# ---------------------------------------------------------------------------
# STAGE 1: RSA Key Generation (Challenge 1)
# ---------------------------------------------------------------------------

def stage1(g) -> None:
    """Stage 1: Validate random primes p & q, choose e, and generate RSA keys."""
    banner("STAGE 1: RSA KEY GENERATION (CHALLENGE 1)")
    g.begin_stage(1)

    bits = g.cfg["prime_bits"]
    print("  Mission: Generate your RSA public key (n, e) and private key (n, d).")
    g.hint(1)

    # --- Step 1: Pick and validate two random prime numbers p and q ---
    p, q = None, None
    attempt = 0

    while True:
        attempt += 1
        # After 2 tries, guarantee real primes so the player never gets stuck
        prime_chance = 1.0 if attempt >= 3 else 0.65

        cand_p = rsa.random_candidate(bits, prime_chance)
        cand_q = rsa.random_candidate(bits, prime_chance)
        while cand_q == cand_p:
            cand_q = rsa.random_candidate(bits, prime_chance)

        print(f"\n  Your random candidates are p = {cand_p}, q = {cand_q}.")
        player_says_prime = ask_yn("  Are BOTH p and q prime? [Y/N] ")

        # Validate both numbers using our RSA engine's primality test
        p_is_prime = rsa.is_prime(cand_p)
        q_is_prime = rsa.is_prime(cand_q)
        both_prime = p_is_prime and q_is_prime

        # Give clear feedback on each candidate
        if p_is_prime:
            print(f"  - p = {cand_p} IS prime.")
        else:
            factor = _find_small_factor(cand_p)
            detail = f" (divisible by {factor})" if factor else ""
            print(f"  - p = {cand_p} is NOT prime{detail}.")

        if q_is_prime:
            print(f"  - q = {cand_q} IS prime.")
        else:
            factor = _find_small_factor(cand_q)
            detail = f" (divisible by {factor})" if factor else ""
            print(f"  - q = {cand_q} is NOT prime{detail}.")

        # Score the player's primality check via GameState.add()
        if player_says_prime == both_prime:
            print("  Correct prime check!")
            g.add(20, "Prime validation")
        else:
            print("  Incorrect prime check.")
            g.add(-5, "Wrong prime check")

        # Only proceed once we have two genuine distinct primes
        if both_prime:
            p, q = cand_p, cand_q
            break
        print("  We need two valid prime numbers. Generating a new pair...")

    # --- Step 2: Compute n = p * q and phi(n) = (p - 1) * (q - 1) ---
    print("\n  Calculating n and phi(n)...")
    n = p * q
    phi = (p - 1) * (q - 1)
    print(f"  n      = p * q           = {p} * {q} = {n}")
    print(f"  phi(n) = (p - 1)*(q - 1) = {p - 1} * {q - 1} = {phi}")

    # --- Step 3: Ask the player to choose a valid public exponent e ---
    options = rsa.valid_exponents(phi, count=6)
    print("\n  Choose a public key exponent (e) where gcd(e, phi(n)) = 1:")
    for idx, val in enumerate(options, 1):
        print(f"    [{idx}] e = {val}")

    e = None
    while e is None:
        num = ask_int(f"  Select an option number (1-{len(options)}): ")
        if num is None:
            print("  Please enter a valid number.")
            continue
        # Select by menu number (1..len(options)), or accept a typed valid e > len(options)
        if 1 <= num <= len(options):
            e = options[num - 1]
        elif num in options or (1 < num < phi and rsa.gcd(num, phi) == 1):
            e = num
        else:
            print(f"  Invalid choice. Pick 1-{len(options)} or a number coprime to {phi}.")
    print(f"  Selected public key exponent: e = {e}")

    # --- Step 4: Calculate private key d using Extended Euclidean Algorithm ---
    keys = rsa.generate_keypair(p, q, e)
    d = keys["d"]
    print("\n  Private key (d) calculated using Extended Euclidean Algorithm!")

    # Show intermediate Extended Euclid steps when Step View is enabled
    if g.step_view:
        print("\n  [Step View] Extended Euclidean Algorithm steps:")
        for step_line in keys["egcd_steps"]:
            print(f"    {step_line}")
        print(f"    Check: (e * d) mod phi(n) = ({e} * {d}) mod {phi} = {(e * d) % phi}")

    # --- Step 5: Display keys and store in g.rsa ---
    line("-")
    print(f"  Public Key  (n, e) = ({n}, {e})")
    print(f"  Private Key (n, d) = ({n}, {d})")
    print("  Keep your private key (d) handy — you will need it in Stage 3!")
    line("-")

    g.rsa = keys
    g.add(10, "RSA keypair generated")
    g.end_stage()


# ---------------------------------------------------------------------------
# STAGE 2: DES Key Generation and Encryption (Challenge 2)
# ---------------------------------------------------------------------------

def stage2(g) -> None:
    """Stage 2: Generate DES key & 16 subkeys, encrypt message, and solve S-box challenge."""
    banner("STAGE 2: DES KEY GENERATION & ENCRYPTION (CHALLENGE 2)")
    g.begin_stage(2)

    mode = g.cfg["mode"]
    max_msg = g.cfg["max_msg"]
    one_block = (max_msg <= 7)

    print(f"  Mission: Encrypt your secret message using DES ({mode} mode).")
    g.hint(2)

    # --- Step 1: Random 64-bit DES key or player-entered 8-character key ---
    des_key = None
    while des_key is None:
        raw_key = ask("\n  Enter an 8-character DES key (or press Enter for a random key): ")
        if raw_key == "":
            des_key = des.random_key()
        else:
            key_bytes = raw_key.encode("utf-8")
            if len(key_bytes) == 8:
                des_key = key_bytes
            else:
                print(f"  Key must be exactly 8 bytes (you entered {len(key_bytes)}). Try again.")

    print(f"  Your DES key: {des_key.hex().upper()}")

    # --- Step 2: Generate the 16 round subkeys (PC-1, left shifts, PC-2) ---
    schedule = des.key_schedule(des_key)
    if ask_yn("  View 16 subkeys? [Y/N] "):
        print("\n  --- 16 DES Round Subkeys (PC-1 -> Left Shifts -> PC-2) ---")
        for row in schedule:
            subkey_hex = des.bits_to_hex(row["subkey"])
            if g.step_view:
                print(f"  Round {row['round']:2d} (shift {row['shift']}): "
                      f"K{row['round']:02d} = {subkey_hex}  ({chunk(row['subkey'], 8)})")
            else:
                print(f"  Round {row['round']:2d} (shift {row['shift']}): K{row['round']:02d} = {subkey_hex}")

    # --- Step 3: Enter plaintext message respecting g.cfg["max_msg"] ---
    if one_block:
        prompt = f"\n  Enter a short message to encrypt (1 to {max_msg} chars for 1 DES block): "
    else:
        prompt = f"\n  Enter a message to encrypt (8 to {max_msg} chars for multi-block DES): "

    plaintext = ""
    while True:
        plaintext = ask(prompt)
        raw_bytes = plaintext.encode("utf-8")
        if not raw_bytes:
            print("  Message cannot be empty.")
            continue
        if len(raw_bytes) > max_msg:
            print(f"  Message is too long (max {max_msg} bytes for {g.cfg['label']} mode).")
            continue
        if (not one_block) and len(raw_bytes) < 8:
            print("  This difficulty requires a multi-block message (at least 8 bytes).")
            continue
        break

    # --- Step 4: Convert text to binary, apply PKCS#7 padding, split into 64-bit blocks ---
    plaintext_bytes = plaintext.encode("utf-8")
    padded_bytes = des.pad_pkcs7(plaintext_bytes)
    blocks = des.split_blocks(padded_bytes)
    pad_len = len(padded_bytes) - len(plaintext_bytes)

    print(f"\n  Message length: {len(plaintext_bytes)} bytes -> PKCS#7 adds {pad_len} padding byte(s) "
          f"(value 0x{pad_len:02X}) -> {len(blocks)} block(s) of 64 bits.")

    for idx, blk in enumerate(blocks, 1):
        blk_bits = des.bytes_to_bits(blk)
        print(f"  Block {idx} (Hex): {blk.hex().upper()}")
        if g.step_view or len(blocks) <= 2:
            print(f"  Block {idx} (Bin): {chunk(blk_bits, 8)}")

    # Generate an 8-byte IV when using CBC mode
    iv = os.urandom(8) if mode == "CBC" else None
    if iv is not None:
        print(f"  CBC Initialization Vector (IV): {iv.hex().upper()}")

    # --- Step 5: Encrypt each block and display round outputs ---
    ciphertext, traces = des.encrypt(plaintext_bytes, des_key, mode=mode, iv=iv, want_trace=True)

    print("\n  --- DES Feistel Round Outputs (Block 1) ---")
    block1_trace = traces[0]  # list of (round_num, left_bits, right_bits) for rounds 0..16
    if g.step_view:
        for rnd, left, right in block1_trace:
            label = "After IP" if rnd == 0 else f"Round {rnd:2d}"
            print(f"  {label}: [{des.bits_to_hex(left)} | {des.bits_to_hex(right)}]")
    else:
        for rnd in (1, 8, 16):
            _, left, right = block1_trace[rnd]
            print(f"  Round {rnd:2d} output: [{des.bits_to_hex(left)} | {des.bits_to_hex(right)}]")

    line("-")
    print(f"  Your ciphertext ({mode}): {chunk(ciphertext.hex().upper(), 16)}")
    line("-")

    # --- Step 6: Mini-challenge (S-box lookup for a real 6-bit input from Round 1) ---
    print("\n  --- Stage 2 Mini-Challenge: DES S-Box Lookup ---")
    _, _, r0_bits = block1_trace[0]
    k1_bits = schedule[0]["subkey"]
    _, feistel_info = des.feistel(r0_bits, k1_bits, detail=True)

    # Pick one of the 8 S-boxes at random
    chosen_sbox = random.choice(feistel_info["sboxes"])
    box_idx = chosen_sbox["box"] - 1
    six_bits = chosen_sbox["input"]
    expected_row = chosen_sbox["row"]
    expected_col = chosen_sbox["col"]
    expected_val = chosen_sbox["value"]
    expected_bin = f"{expected_val:04b}"

    _print_sbox_table(box_idx)
    print(f"\n  In Round 1, S-Box S{box_idx + 1} receives the 6-bit input: {six_bits}")
    if g.step_view:
        print("  [Step View] Row = 1st + 6th bit in binary; Column = middle 4 bits in binary.")

    answer = ask(f"  What is the output of S{box_idx + 1} (enter decimal 0-15 or 4-bit binary)? ")
    is_correct = False
    if answer.isdigit():
        # Accept either 4-bit binary (4 chars of 0/1) or decimal (0..15)
        if len(answer) == 4 and set(answer) <= {"0", "1"}:
            is_correct = (int(answer, 2) == expected_val)
        else:
            is_correct = (int(answer) == expected_val)

    if is_correct:
        print(f"  Correct! Row {expected_row} ({six_bits[0]}{six_bits[5]}), "
              f"Col {expected_col} ({six_bits[1:5]}) -> {expected_val} (binary {expected_bin}).")
        g.add(20, "DES S-box challenge")
    else:
        print(f"  Not quite! Row = {six_bits[0]}{six_bits[5]} ({expected_row}), "
              f"Col = {six_bits[1:5]} ({expected_col}) -> {expected_val} (binary {expected_bin}).")
        g.add(-5, "Wrong S-box answer")

    # Store all DES values in g.des (pre-initialized bucket in GameState)
    g.des = {
        "key": des_key,
        "mode": mode,
        "iv": iv,
        "plaintext": plaintext,
        "ciphertext": ciphertext,
    }
    g.end_stage()


# ---------------------------------------------------------------------------
# STAGE 3: Secure Key Exchange using RSA (Challenge 3)
# ---------------------------------------------------------------------------

def stage3(g) -> None:
    """Stage 3: Encrypt the DES key with RSA public key and recover it with private key d."""
    banner("STAGE 3: SECURE KEY EXCHANGE USING RSA (CHALLENGE 3)")
    g.begin_stage(3)

    n = g.rsa["n"]
    e = g.rsa["e"]
    d_real = g.rsa["d"]
    des_key = g.des["key"]

    print("  Mission: Protect the 64-bit DES key using the receiver's RSA public key (n, e),")
    print("           then recover it using the private key (n, d).")
    g.hint(3)

    # --- Step 1: Encrypt the DES key (whole integer if n is large enough, else byte by byte) ---
    rsa_mode, encrypted_key = rsa.encrypt_key(des_key, e, n)

    if rsa_mode == "whole":
        print("\n  n is large enough to encrypt the entire 64-bit DES key as one integer.")
    else:
        print("\n  n is smaller than the 64-bit DES key, so it is encrypted byte by byte.")

    print(f"  DES key encrypted with RSA public key ({n}, {e}):")
    print(f"    {encrypted_key}")

    if g.step_view:
        if rsa_mode == "bytewise":
            print(f"\n  [Step View] Example (byte 1): {des_key[0]}^{e} mod {n} = {encrypted_key[0]}")
        else:
            key_int = int.from_bytes(des_key, "big")
            print(f"\n  [Step View] Whole key int: {key_int}^{e} mod {n} = {encrypted_key[0]}")

    # --- Step 2: Ask the player to enter private key d (without leaking d!) ---
    print("\n  Now act as the receiver to recover the DES key.")
    print("  (Check the Private Key (n, d) displayed at the end of Stage 1.)")

    recovered = False
    for attempt in range(1, 4):
        entered_d = ask_int(f"  Enter your private key (d) to recover the DES key (attempt {attempt}/3): ")
        if entered_d is None or entered_d <= 0:
            print("  Please enter a positive integer for d.")
            continue

        # Defensive try/except around RSA decryption for any unexpected bad-key value
        try:
            recovered_key = rsa.decrypt_key(
                encrypted_key, entered_d, n, rsa_mode, length=len(des_key)
            )
        except (ValueError, OverflowError):
            recovered_key = b""

        if recovered_key == des_key:
            print(f"  Key recovered successfully: {recovered_key.hex().upper()}")
            print("  Match confirmed: Recovered DES key equals the original DES key!")
            g.add(20, "RSA key recovery")
            recovered = True
            break
        else:
            shown = recovered_key.hex().upper() if recovered_key else "invalid bytes"
            print(f"  Recovered result ({shown}) does NOT match the original key.")
            g.add(-5, "Wrong private key d")

    if not recovered:
        # Recover with the real private key so the player can continue to Stages 4 & 5
        print(f"  Out of attempts! The correct private key was d = {d_real}.")
        recovered_key = rsa.decrypt_key(
            encrypted_key, d_real, n, rsa_mode, length=len(des_key)
        )
        print(f"  Key recovered automatically: {recovered_key.hex().upper()}")

    # Save encrypted key exchange details inside g.rsa
    g.rsa["key_mode"] = rsa_mode
    g.rsa["encrypted_des_key"] = encrypted_key
    g.end_stage()


# ---------------------------------------------------------------------------
# STAGE 4: Message Hashing using MD5 (Challenge 4)
# ---------------------------------------------------------------------------

def stage4(g) -> None:
    """Stage 4: Compute MD5 digest, show padding & 4 rounds, run Avalanche challenge."""
    banner("STAGE 4: MESSAGE HASHING USING MD5 (CHALLENGE 4)")
    g.begin_stage(4)

    plaintext = g.des["plaintext"]
    print("  Mission: Generate a 128-bit MD5 fingerprint of your plaintext message")
    print("           and test the avalanche effect.")
    g.hint(4)

    # --- Step 1: Compute MD5 and show the padding step ---
    md5_res = md5.md5_hash(plaintext)
    orig_digest = md5_res["digest"]
    padded_hex = md5_res["padded_hex"]

    orig_bits = len(plaintext.encode("utf-8")) * 8
    padded_bits = len(padded_hex) * 4
    num_blocks = padded_bits // 512

    print("\n  --- MD5 Padding Step ---")
    print(f"  Original message : {plaintext!r} ({orig_bits} bits)")
    print(f"  Padded length    : {padded_bits} bits ({num_blocks} block(s) of 512 bits)")
    print("  Padding rule     : append '1' bit (0x80), then '0' bits until 448 mod 512,")
    print("                     then 64-bit little-endian original bit length.")

    if g.step_view or len(padded_hex) <= 128:
        print(f"  Padded Hex       : {chunk(padded_hex, 16)}")
    else:
        print(f"  Padded Hex       : {chunk(padded_hex[:64], 16)} ... {chunk(padded_hex[-64:], 16)}")

    # --- Step 2: Show the result after each of the 4 rounds (4 lines per block) ---
    print("\n  --- MD5 Result After Each of the 4 Rounds ---")
    for r in md5_res["round_summaries"]:
        print(
            f"  Block {r['block']} | Round {r['round']} ({r['function']}, step {r['step']:2d}): "
            f"A={r['A']}  B={r['B']}  C={r['C']}  D={r['D']}"
        )

    line("-")
    print(f"  MD5 digest of your message: {orig_digest}")
    line("-")

    # --- Step 3: Avalanche Challenge (change 1 character and count differing bits) ---
    print("\n  --- Stage 4 Challenge: Avalanche Effect ---")
    print(f"  Original message: {plaintext!r}")

    modified_msg = None
    while modified_msg is None:
        candidate = ask("  Change one character to see the avalanche effect: ")
        if candidate == plaintext:
            print("  That is identical to the original! Please change one character.")
            continue
        if len(candidate) != len(plaintext):
            print(f"  Keep the same length ({len(plaintext)} chars) and change exactly 1 character.")
            continue
        diffs = sum(1 for a, b in zip(plaintext, candidate) if a != b)
        if diffs != 1:
            print(f"  You changed {diffs} characters. Please change exactly 1 character.")
            continue
        modified_msg = candidate

    new_digest = md5.md5_hash(modified_msg)["digest"]
    changed_bits = md5.count_bit_diff(orig_digest, new_digest)
    percent = (changed_bits / 128) * 100

    print(f"\n  Original digest : {orig_digest}")
    print(f"  Modified digest : {new_digest}")
    print(f"  Bits changed    : {changed_bits} / 128 bits ({percent:.1f}%)!")
    g.add(15, "Avalanche challenge")

    # --- Step 4: Assemble the final packet in g.packet ---
    g.packet = {
        "ciphertext": g.des["ciphertext"],
        "encrypted_key": g.rsa["encrypted_des_key"],
        "rsa_key_mode": g.rsa["key_mode"],
        "des_mode": g.des["mode"],
        "iv": g.des["iv"],
        "digest": orig_digest,
    }

    print("\n  --- Final Packet Sent to Receiver ---")
    print(f"  1. DES Ciphertext ({g.des['mode']}) : {chunk(g.des['ciphertext'].hex().upper(), 16)}")
    print(f"  2. RSA-Encrypted DES Key : {g.rsa['encrypted_des_key']}")
    print(f"  3. MD5 Digest            : {orig_digest}")
    g.end_stage()


# ---------------------------------------------------------------------------
# STAGE 5: Decryption and Integrity Verification (Challenge 5)
# ---------------------------------------------------------------------------

def _tamper_packet(packet: dict, targets: list[str]) -> tuple[dict, str]:
    """Return a secretly tampered copy of the packet and which part was altered.

    Supports all tamper_targets configured in features.py DIFFICULTY:
      - 'ciphertext': flip 1 bit in the DES ciphertext (corrupts decrypted bytes)
      - 'digest'    : alter 1 hex character in the received MD5 digest (hidden tamper!)
      - 'iv'        : flip 1 bit in the CBC IV (subtly alters Block 1 on decryption!)
    """
    tampered = dict(packet)

    # Filter out 'iv' if ECB mode is active (no IV exists)
    valid_targets = [t for t in targets if t != "iv" or packet["iv"] is not None]
    target = random.choice(valid_targets or ["ciphertext"])

    if target == "digest":
        # Change the last hex digit of the MD5 digest so plaintext still reads cleanly
        d = packet["digest"]
        new_last = "0" if d[-1] != "0" else "1"
        tampered["digest"] = d[:-1] + new_last
    elif target == "iv":
        # Flip 1 bit of the CBC IV (alters 1 bit of Block 1 plaintext without breaking padding)
        iv_bytes = bytearray(packet["iv"])
        iv_bytes[0] ^= 0x01
        tampered["iv"] = bytes(iv_bytes)
    else:
        # Flip 1 bit of the first byte of the DES ciphertext
        ct_bytes = bytearray(packet["ciphertext"])
        ct_bytes[0] ^= 0x01
        tampered["ciphertext"] = bytes(ct_bytes)

    return tampered, target


def stage5(g) -> None:
    """Stage 5: Decrypt RSA key & DES ciphertext, verify MD5 digest, spot tampering."""
    banner("STAGE 5: DECRYPTION & INTEGRITY VERIFICATION (CHALLENGE 5)")
    g.begin_stage(5)

    print("  Mission: You are now the receiver at HQ. Decrypt the incoming packet")
    print("           and decide if the message is AUTHENTIC or TAMPERED.")
    g.hint(5)

    # Secretly decide whether an attacker tampers with the packet in transit
    was_tampered = random.random() < g.cfg["tamper_chance"]
    tamper_target = None
    if was_tampered:
        rx_packet, tamper_target = _tamper_packet(g.packet, g.cfg["tamper_targets"])
    else:
        rx_packet = dict(g.packet)

    n = g.rsa["n"]
    d = g.rsa["d"]
    key_len = len(g.des["key"])

    # --- Step 1: Decrypt the DES key using RSA private key (n, d) ---
    print("\n  [Step 1] Decrypting DES key using RSA private key (n, d)...")
    rx_des_key = rsa.decrypt_key(
        rx_packet["encrypted_key"],
        d,
        n,
        rx_packet["rsa_key_mode"],
        length=key_len,
    )
    if g.step_view:
        print(f"  [Step View] Recovered DES Key: {rx_des_key.hex().upper()}")

    # --- Step 2: Decrypt the ciphertext using DES (subkeys in reverse order) ---
    print(f"  [Step 2] Decrypting DES ciphertext ({rx_packet['des_mode']} mode, subkeys K16..K1)...")
    padding_ok = True
    try:
        decrypted_bytes = des.decrypt(
            rx_packet["ciphertext"],
            rx_des_key,
            mode=rx_packet["des_mode"],
            iv=rx_packet["iv"],
            unpad=True,
        )
    except ValueError:
        # Ciphertext tampering broke PKCS#7 padding; decrypt with unpad=False to show raw bytes
        padding_ok = False
        decrypted_bytes = des.decrypt(
            rx_packet["ciphertext"],
            rx_des_key,
            mode=rx_packet["des_mode"],
            iv=rx_packet["iv"],
            unpad=False,
        )

    decrypted_text = decrypted_bytes.decode("utf-8", errors="replace")

    # --- Step 3: Compute MD5 digest of the decrypted message and compare ---
    print("  [Step 3] Computing MD5 digest of the decrypted message...")
    received_digest = rx_packet["digest"]
    computed_digest = md5.md5_hash(decrypted_bytes)["digest"]

    line("-")
    print(f"  Decrypted message : {decrypted_text}")
    if g.step_view and not padding_ok:
        print("  [Step View] Warning: PKCS#7 padding was invalid during DES decryption.")
    print(f"  Received digest   : {received_digest}")
    print(f"  Computed digest   : {computed_digest}")

    # Easy mode (show_diff=True) displays the bit difference as a visual aid
    if g.cfg["show_diff"]:
        diff_bits = md5.count_bit_diff(received_digest, computed_digest)
        print(f"  Digest bit diff   : {diff_bits} / 128 bits")
    line("-")

    # --- Step 4: Ask the player to decide AUTHENTIC or TAMPERED ---
    decision = None
    while decision is None:
        raw = ask("  Is this message AUTHENTIC or TAMPERED? ").lower()
        if raw in ("authentic", "a"):
            decision = "authentic"
        elif raw in ("tampered", "t"):
            decision = "tampered"
        else:
            print("  Please type AUTHENTIC (or A) or TAMPERED (or T).")

    actual = "tampered" if was_tampered else "authentic"
    if decision == actual:
        if was_tampered:
            print(f"\n  EXCELLENT WORK, AGENT! You caught the tampered packet (altered: {tamper_target})!")
            print("  The MD5 digests did not match, proving the data was modified in transit.")
        else:
            print("\n  EXCELLENT WORK, AGENT! Message verified as AUTHENTIC!")
            print("  The MD5 digests match identically — integrity is intact.")
        g.add(30, "Correct integrity decision")
    else:
        if was_tampered:
            print(f"\n  MISSION BREACH! The packet WAS tampered with (altered: {tamper_target}).")
            print("  Notice that the Received and Computed MD5 digests do not match.")
        else:
            print("\n  FALSE ALARM! The packet was actually AUTHENTIC.")
            print("  Both MD5 digests match identically.")
        g.add(-15, "Wrong integrity decision")

    g.end_stage()
