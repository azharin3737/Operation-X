def generate_subkeys(key_bytes: bytes) -> list[str]:
    """Returns 16 round subkeys (48-bit binary or hex strings)."""
    raise NotImplementedError

def des_encrypt(plaintext: str, key_bytes: bytes, mode: str = "ECB", iv_bytes: bytes | None = None) -> dict:
    """Returns {'ciphertext_hex': str, 'iv_hex': str | None, 'subkeys': list, 'rounds': list}"""
    raise NotImplementedError

def des_decrypt(ciphertext_hex: str, key_bytes: bytes, mode: str = "ECB", iv_bytes: bytes | None = None) -> dict:
    """Returns {'plaintext': str, 'raw_bytes': bytes, 'padding_valid': bool, 'rounds': list}"""
    raise NotImplementedError