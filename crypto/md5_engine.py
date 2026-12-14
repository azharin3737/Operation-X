def md5_hash(message: str) -> dict:
    """Returns {'digest': str, 'padded_hex': str, 'rounds': list[dict]}"""
    raise NotImplementedError

def count_bit_diff(hex1: str, hex2: str) -> int:
    """Counts differing bits between two 32-char hex MD5 digests."""
    raise NotImplementedError