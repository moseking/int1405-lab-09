"""AES-256-CBC with PKCS#7 and Encrypt-then-MAC for Lab 09."""

import base64
import binascii
import hashlib
import hmac
import json
import secrets

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
KEY_SIZE = 32
BLOCK_SIZE = 16


class CryptoError(ValueError):
    """Invalid encoding or authenticated envelope."""


def json_bytes(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("non-finite JSON constant")


def parse_json(data):
    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as error:
        raise CryptoError("invalid JSON") from error


def random_nonce():
    return secrets.token_hex(16)


def is_nonce(value):
    return (
        isinstance(value, str) and len(value) == 32
        and all(char in "0123456789abcdef" for char in value)
    )


def decode_key(value):
    if not isinstance(value, str) or len(value) != 2 * KEY_SIZE:
        raise CryptoError("expected a 256-bit key in hexadecimal")
    try:
        key = bytes.fromhex(value)
    except ValueError as error:
        raise CryptoError("invalid key encoding") from error
    if len(key) != KEY_SIZE:
        raise CryptoError("incorrect key length")
    return key


def _derive(master_key, label, context, length):
    if len(master_key) != KEY_SIZE:
        raise CryptoError("incorrect key length")
    info = b"Lecture09/SecureRPC/v1/" + json_bytes([label, context])
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master_key)


def derive_channel_key(session_key, client_nonce, server_nonce):
    return _derive(session_key, "channel", [client_nonce, server_nonce], KEY_SIZE)


def _keys(master_key, purpose):
    material = _derive(master_key, "encrypt-then-mac", purpose, 2 * KEY_SIZE)
    return material[:KEY_SIZE], material[KEY_SIZE:]


def _encode(value):
    return base64.b64encode(value).decode("ascii")


def _decode(value):
    if not isinstance(value, str):
        raise CryptoError("invalid Base64 field")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        raise CryptoError("invalid Base64 field") from error


def _tag(key, purpose, iv, ciphertext):
    metadata = json_bytes([VERSION, purpose])
    mac_input = len(metadata).to_bytes(4, "big") + metadata + iv + ciphertext
    return hmac.digest(key, mac_input, hashlib.sha256)


def seal_bytes(master_key, purpose, plaintext):
    encryption_key, mac_key = _keys(master_key, purpose)
    iv = secrets.token_bytes(BLOCK_SIZE)
    padder = padding.PKCS7(BLOCK_SIZE * 8).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(encryption_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return {
        "v": VERSION,
        "iv": _encode(iv),
        "ciphertext": _encode(ciphertext),
        "tag": _encode(_tag(mac_key, purpose, iv, ciphertext)),
    }


def _decrypt(key, iv, ciphertext):
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as error:
        raise CryptoError("invalid padding") from error


def open_bytes(master_key, purpose, envelope):
    if not isinstance(envelope, dict) or set(envelope) != {"v", "iv", "ciphertext", "tag"}:
        raise CryptoError("invalid envelope fields")
    if type(envelope["v"]) is not int or envelope["v"] != VERSION:
        raise CryptoError("invalid envelope version")
    iv = _decode(envelope["iv"])
    ciphertext = _decode(envelope["ciphertext"])
    tag = _decode(envelope["tag"])
    if len(iv) != BLOCK_SIZE or len(tag) != KEY_SIZE or not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise CryptoError("invalid envelope length")
    encryption_key, mac_key = _keys(master_key, purpose)
    if not hmac.compare_digest(tag, _tag(mac_key, purpose, iv, ciphertext)):
        raise CryptoError("invalid message authentication")
    return _decrypt(encryption_key, iv, ciphertext)


def seal_json(master_key, purpose, message):
    return seal_bytes(master_key, purpose, json_bytes(message))


def open_json(master_key, purpose, envelope):
    return parse_json(open_bytes(master_key, purpose, envelope))
