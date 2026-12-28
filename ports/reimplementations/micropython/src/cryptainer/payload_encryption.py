# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Step 2 of the encryption workflow (payload encryption, section 7 of the encryptor specification), streamed: each
payload cipher layer has ONE cipher context, which encrypts the whole payload, chunk after chunk.

The payload must never be encrypted chunk by chunk with the one-shot FlightboxUtilitiesImpl.encrypt_bytestring(),
which is reserved to key wrapping: each call would restart the ChaCha20 keystream with the same nonce (a keystream
reuse, which reveals the XOR of plaintexts and allows forgeries), and give one tag per chunk.

Digests (hence signatures, which this port doesn't support) are not computed.
"""

from .input_validation import FlightboxError, UnsupportedFeatureError

AES_BLOCK_SIZE = 16


class PayloadEncryptionError(FlightboxError):
    """Misuse of a payload encryptor (e.g. a chunk after finalization), or failure of its cipher."""


class PayloadCipherLayerEncryptor:
    """Streaming encryptor of one payload cipher layer, with the symkey generated for it by step 1."""

    def __init__(self, cipher_algo: str, symkey: dict):
        key = symkey.get("key") if isinstance(symkey, dict) else None
        if not isinstance(key, bytes) or len(key) != 32:
            raise PayloadEncryptionError("The symmetric key of a payload cipher layer must be 32 bytes")
        if cipher_algo == "CHACHA20_POLY1305":
            import chacha20_poly1305  # Lazy, to spare RAM on deployments without it

            self._cipher = chacha20_poly1305.ChaCha20Poly1305Cipher(key, symkey["nonce"])
            self._encrypt = self._cipher.encrypt
        elif cipher_algo == "AES_CBC":
            import pyaes

            # PKCS#7 padding, applied by the final feed(); full blocks are output as soon as possible, except the
            # last one, kept until finalization to compute the padding
            self._cipher = pyaes.Encrypter(pyaes.AESModeOfOperationCBC(key, iv=symkey["iv"]))
            self._encrypt = self._cipher.feed
        else:
            raise UnsupportedFeatureError("Unsupported payload cipher algo %r" % (cipher_algo,))
        self.cipher_algo = cipher_algo
        self._finalized = False

    def encrypt(self, chunk: bytes) -> bytes:
        """Encrypt a chunk of the payload, returning the ciphertext available so far (possibly empty)."""
        if self._finalized:
            raise PayloadEncryptionError("Payload cipher layer %s is already finalized" % self.cipher_algo)
        if len(chunk) == 0:  # An empty chunk is a no-op; not a truthiness test, which would let None through
            return b""
        return bytes(self._encrypt(bytes(chunk)))

    def finalize(self) -> tuple:
        """Return the last bytes of ciphertext, and the `payload_macs` of the layer ({"tag": ...} or {})."""
        if self._finalized:
            raise PayloadEncryptionError("Payload cipher layer %s is already finalized" % self.cipher_algo)
        self._finalized = True
        if self.cipher_algo == "CHACHA20_POLY1305":
            return b"", {"tag": self._cipher.digest()}
        return bytes(self._cipher.feed()), {}  # Padded last block


class PayloadEncryptor:
    """
    Streaming payload encryptor, chaining the payload cipher layers in cryptoconf order (layer 1 encrypts the
    plaintext, layer 2 the output of layer 1, etc.), with the `secrets` returned by step 1
    (FlightBox.generate_cryptainer_base_and_secrets()).

    Usage: output `encrypt(chunk)` for each chunk (a bytes, bytearray or memoryview, any other type being refused),
    then the first item of `finalize()`; their concatenation is the
    payload ciphertext, identical to wacryptolib's for the same symkeys, whatever the chunk sizes. Then
    `apply_payload_macs(cryptainer, payload_macs_list)` sets the `payload_macs` of the layers of the cryptainer.

    Each symkey MUST be used by a single encryptor. Chunks are refused after finalization, and finalization
    happens once; after a failure, the encryptor refuses every call, so that no finished cryptainer is produced.
    """

    def __init__(self, secrets: dict):
        extracts = secrets["payload_cipher_layer_extracts"]
        if not extracts:
            raise PayloadEncryptionError("No payload cipher layer")
        for extract in extracts:
            if extract.get("hash_algos"):
                raise UnsupportedFeatureError("Payload digests (for signatures) are not supported by this port")
        if secrets.get("payload_plaintext_hash_algos"):
            raise UnsupportedFeatureError("Payload digests (for signatures) are not supported by this port")
        self._layers = [PayloadCipherLayerEncryptor(extract["cipher_algo"], extract["symkey"]) for extract in extracts]
        self._finished = False
        self._failed = False

    def _check_usable(self):
        if self._failed:
            raise PayloadEncryptionError("Payload encryptor has failed, and can't be used anymore")
        if self._finished:
            raise PayloadEncryptionError("Payload encryptor is already finalized")

    def encrypt(self, chunk: bytes) -> bytes:
        """Encrypt a chunk of the payload (a bytes, bytearray or memoryview) through all layers, returning the
        ciphertext available so far."""
        self._check_usable()
        try:
            # Else bytes() would turn an int into as many zero bytes, and a list of ints into these bytes
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise PayloadEncryptionError(
                    "A payload chunk must be a bytes, bytearray or memoryview, not %s" % type(chunk).__name__
                )
            for layer in self._layers:
                chunk = layer.encrypt(chunk)
        except Exception:
            self._failed = True
            raise
        return chunk

    def finalize(self) -> tuple:
        """Return the last bytes of the payload ciphertext, and the list of the `payload_macs` of the layers."""
        self._check_usable()
        pending = b""
        payload_macs_list = []
        try:
            for layer in self._layers:
                ciphertext = layer.encrypt(pending)
                last_bytes, payload_macs = layer.finalize()
                pending = ciphertext + last_bytes
                payload_macs_list.append(payload_macs)
        except Exception:
            self._failed = True
            raise
        self._finished = True
        return pending, payload_macs_list

    @staticmethod
    def apply_payload_macs(cryptainer: dict, payload_macs_list: list):
        """Set the `payload_macs` of each payload cipher layer of the cryptainer (built by step 1)."""
        payload_cipher_layers = cryptainer["payload_cipher_layers"]
        if len(payload_cipher_layers) != len(payload_macs_list):
            raise PayloadEncryptionError("Payload MACs don't match the payload cipher layers of the cryptainer")
        for payload_cipher_layer, payload_macs in zip(payload_cipher_layers, payload_macs_list):
            payload_cipher_layer["payload_macs"] = payload_macs
