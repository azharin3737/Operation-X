# verify_crypto.py
# Checks that our own DES, RSA and MD5 give the correct answers.
# We compare with hashlib / pycryptodome and with known test values.
# (These libraries are used ONLY here for checking, never in the game.)

# How to run, from the main project folder:   python -m tests.verify_crypto

import hashlib
import os
import sys
import unittest

# so Python can find the crypto folder when we run this file
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto import des_engine as des, md5_engine as md5, rsa_engine as rsa

# pycryptodome is optional. without it we just skip one DES test
try:
    from Crypto.Cipher import DES as REF_DES
except ImportError:
    REF_DES = None


class TestMD5(unittest.TestCase):
    def test_rfc_vectors(self):
        # official test values from the MD5 standard (RFC 1321)
        vectors = {"": "d41d8cd98f00b204e9800998ecf8427e",
                   "a": "0cc175b9c0f1b6a831c399e269772661",
                   "abc": "900150983cd24fb0d6963f7d28e17f72",
                   "message digest": "f96b697d7cb7938d525a2f31aaf161d0"}
        for msg, digest in vectors.items():
            self.assertEqual(md5.md5_hash(msg)["digest"], digest)

    def test_against_hashlib(self):
        # random data of different lengths (around 55/56 and 63/64 are the tricky padding cases)
        for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000):
            data = os.urandom(n)
            self.assertEqual(md5.md5_hash(data)["digest"], hashlib.md5(data).hexdigest())

    def test_trace_and_avalanche(self):
        # 2 blocks of data -> 64 steps per block and 4 round summaries per block
        result = md5.md5_hash("A" * 64)
        self.assertEqual(len(result["rounds"]), 128)
        self.assertEqual(len(result["round_summaries"]), 8)
        # changing one character must change some bits, but not all of them
        diff = md5.count_bit_diff(md5.md5_hash("ATTACK AT DAWN")["digest"],
                                  md5.md5_hash("ATTACK AT DAWM")["digest"])
        self.assertTrue(0 < diff < 128)


class TestDES(unittest.TestCase):
    def test_classic_vector(self):
        # the famous DES example that is used in many textbooks
        key = bytes.fromhex("133457799BBCDFF1")
        pt = bytes.fromhex("0123456789ABCDEF")
        self.assertEqual(des.encrypt_block(pt, key).hex().upper(), "85E813540F0AB405")
        self.assertEqual(des.decrypt_block(bytes.fromhex("85E813540F0AB405"), key), pt)

    def test_first_subkey(self):
        # K1 for the same textbook key
        rows = des.key_schedule(bytes.fromhex("133457799BBCDFF1"))
        self.assertEqual(rows[0]["subkey"],
                         "000110110000001011101111111111000111000001110010")

    def test_round_trip_modes(self):
        # encrypt then decrypt must give back the original message
        for mode in ("ECB", "CBC"):
            for n in (1, 7, 8, 9, 40):
                key, iv, msg = des.random_key(), os.urandom(8), os.urandom(n)
                ct, _ = des.encrypt(msg, key, mode, iv)
                self.assertEqual(des.decrypt(ct, key, mode, iv), msg)

    def test_bad_mode_and_iv(self):
        # wrong mode or a missing IV must give a clear error, and "cbc" must work
        key = des.random_key()
        with self.assertRaises(ValueError):
            des.encrypt(b"hi", key, "XYZ")
        with self.assertRaises(ValueError):
            des.encrypt(b"hi", key, "CBC", None)
        iv = os.urandom(8)
        ct, _ = des.encrypt(b"hi", key, "cbc", iv)
        self.assertEqual(des.decrypt(ct, key, "CBC", iv), b"hi")

    @unittest.skipIf(REF_DES is None, "pycryptodome not installed")
    def test_against_pycryptodome(self):
        # our ciphertext must be exactly the same as the library's ciphertext
        for mode in ("ECB", "CBC"):
            key, iv, msg = des.random_key(), os.urandom(8), os.urandom(29)
            ours, _ = des.encrypt(msg, key, mode, iv)
            ref = (REF_DES.new(key, REF_DES.MODE_ECB) if mode == "ECB"
                   else REF_DES.new(key, REF_DES.MODE_CBC, iv))
            padded = des.pad_pkcs7(msg)
            self.assertEqual(ours, ref.encrypt(padded))


class TestRSA(unittest.TestCase):
    def test_primes(self):
        # compare our is_prime with a slow simple method for numbers below 200
        primes = [n for n in range(2, 200) if rsa.is_prime(n)]
        slow = [n for n in range(2, 200) if all(n % k for k in range(2, int(n ** .5) + 1))]
        self.assertEqual(primes, slow)
        self.assertTrue(rsa.is_prime(65537))
        self.assertFalse(rsa.is_prime(65537 * 3))

    def test_textbook_example(self):
        # classic example: p=61, q=53, e=17 gives n=3233, phi=3120, d=2753
        keys = rsa.generate_keypair(61, 53, 17)
        self.assertEqual((keys["n"], keys["phi"], keys["d"]), (3233, 3120, 2753))
        self.assertEqual(rsa.encrypt_int(65, 17, 3233), 2790)

    def test_key_round_trip(self):
        # encrypt a DES key with RSA and decrypt it again, for different prime sizes
        for bits in (8, 12, 16, 40):
            p, q = rsa.random_prime(bits), rsa.random_prime(bits)
            while q == p:
                q = rsa.random_prime(bits)
            phi = (p - 1) * (q - 1)
            e = rsa.valid_exponents(phi, 1)[0]
            k = rsa.generate_keypair(p, q, e)
            key = des.random_key()
            mode, c = rsa.encrypt_key(key, k["e"], k["n"])
            self.assertEqual(rsa.decrypt_key(c, k["d"], k["n"], mode), key)


if __name__ == "__main__":
    unittest.main(verbosity=2)