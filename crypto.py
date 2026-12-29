"""Hybrid encryption. Wire format, base64 of:
[256 bytes RSA-OAEP encrypted AES key][12 bytes IV][AES-256-GCM ciphertext + 16-byte tag]
"""
import base64
import hashlib
import logging
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .models import PaymentInstruction

log = logging.getLogger(__name__)

IV_BYTES = 12
TAG_BYTES = 16
ENCRYPTED_KEY_BYTES = 256  # RSA-2048

_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class ServerKey:
    """New RSA-2048 key pair on every start."""

    def __init__(self):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()
        log.info("Server RSA keypair generated (2048-bit). Public key fingerprint: %s...",
                 self.public_key_base64()[:32])

    def public_key_base64(self) -> str:
        der = self.public_key.public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode()


server_key = ServerKey()


def sign(instruction: PaymentInstruction, device_key: ed25519.Ed25519PrivateKey) -> str:
    return base64.b64encode(device_key.sign(instruction.signed_bytes())).decode()


def signature_is_valid(instruction: PaymentInstruction, public_key: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(
            base64.b64decode(instruction.signature, validate=True), instruction.signed_bytes())
        return True
    except (InvalidSignature, ValueError):
        return False


def encrypt(instruction: PaymentInstruction, public_key) -> str:
    aes_key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(IV_BYTES)
    ciphertext = AESGCM(aes_key).encrypt(iv, instruction.model_dump_json().encode(), None)
    return base64.b64encode(public_key.encrypt(aes_key, _OAEP) + iv + ciphertext).decode()


def decrypt(blob: str) -> PaymentInstruction:
    raw = base64.b64decode(blob, validate=True)
    if len(raw) < ENCRYPTED_KEY_BYTES + IV_BYTES + TAG_BYTES:
        raise ValueError("Ciphertext too short")
    key_end = ENCRYPTED_KEY_BYTES
    iv_end = key_end + IV_BYTES
    aes_key = server_key.private_key.decrypt(raw[:key_end], _OAEP)
    plaintext = AESGCM(aes_key).decrypt(raw[key_end:iv_end], raw[iv_end:], None)
    return PaymentInstruction.model_validate_json(plaintext)
