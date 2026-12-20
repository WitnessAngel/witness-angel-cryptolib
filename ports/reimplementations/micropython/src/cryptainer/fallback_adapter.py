# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import hashlib
import pkcs1
import pyaes


def encrypt_via_aes_cbc(plaintext, key, iv):
    # Default padding is PKCS7
    cipher = pyaes.Encrypter(pyaes.AESModeOfOperationCBC(key, iv=iv))
    ciphertext = cipher.feed(plaintext)
    ciphertext += cipher.feed()
    return ciphertext


def encrypt_via_rsa_oaep(plaintext_chunks: list[bytes], public_key, get_random_bytes=None) -> list[bytes]:
    """We expect each plaintext chunk to be small enough for the RSA key size.

    :param get_random_bytes: function giving the OAEP seeds (64 bytes, the SHA-512 digest size), else pkcs1 draws
        them from os.urandom()"""
    def encrypter(chunk):
        seed = get_random_bytes(64) if get_random_bytes else None
        return pkcs1.rsaes_oaep.encrypt(public_key, message=chunk, label=b'', hash_class=hashlib.sha512, seed=seed)
    ciphertext_chunks = [encrypter(chunk) for chunk in plaintext_chunks]
    return ciphertext_chunks
