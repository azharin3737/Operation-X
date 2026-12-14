def is_prime(n: int) -> bool:
    raise NotImplementedError

def generate_prime(min_val: int, max_val: int) -> int:
    raise NotImplementedError

def generate_keypair(p: int, q: int, e: int) -> dict:
    """Returns {'public': (n, e), 'private': (n, d), 'steps': {...}}"""
    raise NotImplementedError

def get_valid_e_options(phi: int, count: int = 5) -> list[int]:
    raise NotImplementedError

def encrypt_bytes(data: bytes, e: int, n: int) -> list[int]:
    raise NotImplementedError

def decrypt_bytes(cipher_ints: list[int], d: int, n: int) -> bytes:
    raise NotImplementedError