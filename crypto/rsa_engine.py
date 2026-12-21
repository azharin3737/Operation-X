#---------------------------------------------------------------------------------------------------------------------------------------------------------------
# RSA engine built from scratch (no built-in crypto libraries)
# Handles prime checking, generating primes, gcd/Extended Euclid,
# finding the modular inverse, key generation, and encrypting/decrypting the DES key
import random

# Use SystemRandom so the random numbers are more secure than normal random
_rng = random.SystemRandom()


# --- Prime number helpers -------------------------------------------------------------------------------------------------------------------------------------
#this is easy/medium mode
def is_prime(n: int) -> bool:
    # Check small numbers directly, then use Miller-Rabin for larger numbers
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37) #check n again first 12 prime numbers
    for sp in small:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    if n < 1369:  # 37 * 37, so checking the small primes above is already enough
        return True

    #this is hard mode
    # Write n - 1 as d * 2^s for the Miller-Rabin test
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    # Testing with these bases gives exact answers for numbers below 3.3 * 10^24
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


#okay, so first this create odd number first because python cant make prime number, since all prime number is odd number except 2, then it search if that is
#prime number at is_prime (basically we just ignore 2, and thats fine because 2 is too small too, right)
def random_prime(bits: int) -> int:
    # Keep picking random odd numbers with the exact bit length until one is prime
    while True:
        c = _rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c):
            return c

#same as random_prime, where first we find odd number, then we also check it at the is_prime, but we check if it is not prime, and if yes we return it, so it find 
#no prime number
def random_composite(bits: int) -> int:
    # Keep picking random odd numbers until one is NOT prime (useful for Stage 1 quizzes)
    while True:
        c = _rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if not is_prime(c):
            return c

#happen when we run, it choose from both method at top whether it is non prime or prime number
def random_candidate(bits: int, prime_chance: float = 0.5) -> int:
    # Randomly return either a prime or a non-prime so the player has to actually check
    return random_prime(bits) if _rng.random() < prime_chance else random_composite(bits)


# --- Math helpers for RSA keys -------------------------------------------------------------------------------------------------------------------------------------------

def gcd(a: int, b: int) -> int:
    # Basic Euclidean algorithm to find the greatest common divisor
    while b:
        a, b = b, a % b
    return a


#this egcd_steps and mod_inverse is method to find "d"
#this is helper for mod_inverse 
def egcd_steps(a: int, b: int):
    # Extended Euclidean Algorithm: returns (gcd, x, y, steps) where a*x + b*y = gcd
    # We also save each division line as text so the game can show the workings
    steps = []
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        steps.append(f"{old_r} = {q} * {r} + {old_r - q * r}")
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t, steps


#this is the one that give us the letter "d"
def mod_inverse(e: int, phi: int):
    # Find private exponent d such that (e * d) mod phi == 1
    g, x, _, steps = egcd_steps(e, phi)
    if g != 1:
        raise ValueError("e and phi(n) are not coprime")
    return x % phi, steps


#will give us 6 choice of "e" that we can choose it from
def valid_exponents(phi: int, count: int = 6):
    # Pick a few valid public exponent (e) options that share no common factor with phi(n)
    top = min(phi - 1, 300)
    pool = [e for e in range(3, top + 1) if gcd(e, phi) == 1]
    if 65537 < phi and gcd(65537, phi) == 1:
        pool.append(65537)
    if len(pool) <= count:
        return pool
    return sorted(_rng.sample(pool, count))


# --- Key generation -------------------------------------------------------------------------------------------------------------------------------------------
#compute n and phi, and d, then return all p, q, n, phi, e, d and egcd_steps
def generate_keypair(p: int, q: int, e: int):
    # Calculate n, phi(n), and d, then return everything in one dictionary
    n = p * q
    phi = (p - 1) * (q - 1)
    d, steps = mod_inverse(e, phi)
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d, "egcd_steps": steps}


# --- Encryption and decryption -------------------------------------------------------------------------------------------------------------------------------
#give us the M and C
def encrypt_int(m: int, e: int, n: int) -> int:
    #standard RSA encryption formula: c = m^e mod n
    return pow(m, e, n)


def decrypt_int(c: int, d: int, n: int) -> int:
    #standard RSA decryption formula: m = c^d mod n
    return pow(c, d, n)

#same, also get the M and C, but it wrap the C and M instead of show just plaintext...
def encrypt_key(key: bytes, e: int, n: int):
    # Encrypt the DES key: do it as one big number if n is bigger than the key,
    # otherwise fall back to encrypting one byte at a time
    if n <= 255:
        raise ValueError("n must be larger than 255 to encrypt bytes")
    k = int.from_bytes(key, "big")
    if n > k:
        return "whole", [encrypt_int(k, e, n)]
    return "bytewise", [encrypt_int(b, e, n) for b in key]


def decrypt_key(cipher, d: int, n: int, mode: str, length: int = 8) -> bytes:
    # Reverse of encrypt_key: decrypt either the whole number or each byte back into bytes
    if mode == "whole":
        value = decrypt_int(cipher[0], d, n)
        return (value % (1 << (8 * length))).to_bytes(length, "big")
    return bytes(decrypt_int(c, d, n) % 256 for c in cipher)

