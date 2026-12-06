"""Legacy PIV management authentication, only for the isolated hardware double.

The pinned cryptography dependency supplies Triple DES for the PIV algorithm 03
(and legacy alias 00) handshake. This is not a recommended cipher for new
protocols or production keys.
"""

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes


def _cipher(data: bytes, key24: bytes) -> Cipher:
    if len(key24) != 24:
        raise ValueError("PIV Triple DES requires a 24-byte management key")
    if len(data) % 8:
        raise ValueError("DES operates on whole 8-byte blocks")
    return Cipher(TripleDES(key24), modes.ECB())


def triple_des_ecb_encrypt(data: bytes, key24: bytes) -> bytes:
    """3-key Triple DES-ECB encryption, without padding."""
    context = _cipher(data, key24).encryptor()
    return context.update(data) + context.finalize()


def triple_des_ecb_decrypt(data: bytes, key24: bytes) -> bytes:
    """3-key Triple DES-ECB decryption, without padding."""
    context = _cipher(data, key24).decryptor()
    return context.update(data) + context.finalize()
