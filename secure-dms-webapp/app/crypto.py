"""Thin wrappers over the `cryptography` library (no home-made primitives).

AES-256-GCM  : document / filename / private-key encryption (authenticated)
RSA-OAEP     : wrapping a per-document key (DEK) for each authorised user
SHA-256      : integrity hashes, token hashing, audit hash chain
DSA          : digital signatures (document versions, audit entries)
PBKDF2-SHA256: password verifier and key-encryption-key derivation
"""
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import config

NONCE_LEN = 12
TAG_LEN = 16


class CryptoError(Exception):
    """Authentication/decryption/signature failure."""


# ---------------------------------------------------------------- hashing
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ct_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


# ---------------------------------------------------------------- AES-GCM
def random_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Returns nonce || ciphertext || tag. A fresh random 96-bit nonce each call."""
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise CryptoError("ciphertext too short")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag as exc:
        raise CryptoError("authentication tag mismatch (wrong key, wrong context, or modified data)") from exc


# ---------------------------------------------------------------- RSA-OAEP
def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_generate():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=config.RSA_BITS)
    return priv, priv.public_key()


def rsa_wrap(pub, dek: bytes) -> bytes:
    return pub.encrypt(dek, _oaep())


def rsa_unwrap(priv, wrapped: bytes) -> bytes:
    try:
        return priv.decrypt(wrapped, _oaep())
    except ValueError as exc:
        raise CryptoError("RSA-OAEP unwrap failed") from exc


# ---------------------------------------------------------------- DSA
def dsa_new_parameters():
    p = dsa.generate_parameters(key_size=config.DSA_BITS)
    n = p.parameter_numbers()
    return {"p": str(n.p), "q": str(n.q), "g": str(n.g)}


def dsa_load_parameters(d):
    return dsa.DSAParameterNumbers(int(d["p"]), int(d["q"]), int(d["g"])).parameters()


def dsa_generate_keypair(params):
    priv = params.generate_private_key()
    return priv, priv.public_key()


def dsa_sign(priv, message: bytes) -> bytes:
    return priv.sign(message, hashes.SHA256())


def dsa_verify(pub, signature: bytes, message: bytes) -> bool:
    try:
        pub.verify(signature, message, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------- key (de)serialisation
def priv_to_der(priv) -> bytes:
    return priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())


def pub_to_der(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_priv(der: bytes):
    return serialization.load_der_private_key(der, password=None)


def load_pub(der: bytes):
    return serialization.load_der_public_key(der)


def wrap_private_key(kek: bytes, priv, label: str) -> bytes:
    """Encrypt a private key under the password-derived KEK (AES-256-GCM, label as AAD)."""
    return aes_encrypt(kek, priv_to_der(priv), label.encode())


def unwrap_private_key(kek: bytes, blob: bytes, label: str):
    return load_priv(aes_decrypt(kek, blob, label.encode()))
