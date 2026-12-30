import base64
import secrets
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from crypto_utils import (
    CryptoError, _keys, _tag, derive_channel_key, open_bytes, open_json,
    parse_json, seal_bytes, seal_json,
)


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.purpose = ["rpc-request", "demo"]
        self.envelope = seal_bytes(self.key, self.purpose, b"hello")

    def round_trip(self, value):
        self.assertEqual(open_bytes(self.key, self.purpose,
                                    seal_bytes(self.key, self.purpose, value)), value)

    def change_field(self, field):
        raw = bytearray(base64.b64decode(self.envelope[field]))
        raw[0] ^= 1
        return {**self.envelope, field: base64.b64encode(raw).decode("ascii")}

    def test_empty_payload(self):
        self.round_trip(b"")

    def test_short_payload(self):
        self.round_trip(b"x")

    def test_large_payload(self):
        self.round_trip(secrets.token_bytes(256 * 1024))

    def test_unicode_payload(self):
        message = {"value": "Kênh bảo mật 🔐"}
        self.assertEqual(open_json(self.key, self.purpose,
                                   seal_json(self.key, self.purpose, message)), message)

    def test_special_characters(self):
        self.round_trip(b"'\"\\\x00\r\n\t<>")

    def test_fresh_iv_on_each_encryption(self):
        second = seal_bytes(self.key, self.purpose, b"hello")
        self.assertNotEqual(self.envelope["iv"], second["iv"])
        self.assertNotEqual(self.envelope["ciphertext"], second["ciphertext"])

    def test_modified_ciphertext(self):
        with self.assertRaises(CryptoError):
            open_bytes(self.key, self.purpose, self.change_field("ciphertext"))

    def test_modified_iv(self):
        with self.assertRaises(CryptoError):
            open_bytes(self.key, self.purpose, self.change_field("iv"))

    def test_wrong_hmac_rejected_before_decryption(self):
        with patch("crypto_utils._decrypt") as decrypt:
            with self.assertRaisesRegex(CryptoError, "authentication"):
                open_bytes(self.key, self.purpose, self.change_field("tag"))
            decrypt.assert_not_called()

    def test_authenticated_but_invalid_pkcs7_padding(self):
        encryption_key, mac_key = _keys(self.key, self.purpose)
        iv = secrets.token_bytes(16)
        encryptor = Cipher(algorithms.AES(encryption_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(bytes(16)) + encryptor.finalize()
        tag = _tag(mac_key, self.purpose, iv, ciphertext)
        encoded = {
            name: base64.b64encode(value).decode("ascii")
            for name, value in (("iv", iv), ("ciphertext", ciphertext), ("tag", tag))
        }
        envelope = {"v": 1, **encoded}
        with self.assertRaisesRegex(CryptoError, "padding"):
            open_bytes(self.key, self.purpose, envelope)

    def test_wrong_session_key(self):
        with self.assertRaises(CryptoError):
            open_bytes(secrets.token_bytes(32), self.purpose, self.envelope)

    def test_truncated_ciphertext(self):
        raw = base64.b64decode(self.envelope["ciphertext"])[:-1]
        with self.assertRaisesRegex(CryptoError, "length"):
            open_bytes(self.key, self.purpose,
                       {**self.envelope, "ciphertext": base64.b64encode(raw).decode("ascii")})

    def test_purpose_and_version_are_bound(self):
        with self.assertRaises(CryptoError):
            open_bytes(self.key, ["rpc-response", "demo"], self.envelope)
        with self.assertRaises(CryptoError):
            open_bytes(self.key, self.purpose, {**self.envelope, "v": 2})

    def test_channel_keys_change_with_each_handshake_nonce(self):
        first = derive_channel_key(self.key, "client-1", "server-1")
        self.assertNotEqual(first, derive_channel_key(self.key, "client-2", "server-1"))
        self.assertNotEqual(first, derive_channel_key(self.key, "client-1", "server-2"))

    def test_duplicate_json_fields_are_refused(self):
        with self.assertRaises(CryptoError):
            parse_json(b'{"op":"read","op":"write"}')
