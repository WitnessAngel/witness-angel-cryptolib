# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import copy
import functools
import io
import random

import pytest

from _test_mockups import skip_if_fallback_backend
import wacryptolib
from wacryptolib._crypto_backend import get_random_bytes, generate_rsa_keypair, generate_ecc_keypair
from wacryptolib.cipher import AUTHENTICATED_CIPHER_ALGOS, PayloadEncryptionPipeline
from wacryptolib.cipher import STREAMABLE_CIPHER_ALGOS, SUPPORTED_CIPHER_ALGOS, check_cipherdict_sanity
from wacryptolib.exceptions import DecryptionError, EncryptionError, DecryptionIntegrityError, OperationNotSupported, \
    SchemaValidationError, KeyLoadingError
from wacryptolib.keygen import SUPPORTED_SYMMETRIC_KEY_ALGOS, generate_symkey, load_asymmetric_key_from_pem_bytestring
from wacryptolib.hash import SUPPORTED_HASH_ALGOS, hash_message



def _get_binary_content():
    bytes_length = random.randint(1, 1000)
    return get_random_bytes(bytes_length)


def test_generic_encryption_and_decryption_errors():
    key_dict = {"key": get_random_bytes(32)}
    binary_content = _get_binary_content()

    with pytest.raises(ValueError, match="Unknown cipher type"):
        wacryptolib.cipher.encrypt_bytestring(key_dict=key_dict, plaintext=binary_content, cipher_algo="EXHD")

    with pytest.raises(ValueError, match="Unknown cipher type"):
        wacryptolib.cipher.decrypt_bytestring(key_dict=key_dict, cipherdict={}, cipher_algo="EXHD")

    # Algo names are normalized to uppercase, also in error messages
    with pytest.raises(EncryptionError, match="Failed AES_EAX encryption"):
        wacryptolib.cipher.encrypt_bytestring(key_dict={"key": b"x", "nonce": b"y"}, plaintext=binary_content, cipher_algo="aes_eax")

    with pytest.raises(ValueError, match="Unknown cipher type"):
        check_cipherdict_sanity({}, cipher_algo="EXHD")


@pytest.mark.parametrize(
    "cipher_algo, valid_cipherdicts, invalid_cipherdicts",
    [
        ("AES_CBC", [{"ciphertext": b"abc"}], [{}, {"ciphertext": "abc"}, {"tag": b"abc"}]),
        ("AES_EAX", [{"ciphertext": b"abc", "tag": b"def"}], [{"ciphertext": b"abc"}, {"ciphertext": b"abc", "tag": 1}]),
        ("CHACHA20_POLY1305", [{"ciphertext": b"abc", "tag": b"def"}], [{"tag": b"def"}]),
        (
            "RSA_OAEP",
            [{"ciphertext_chunks": [b"abc", b"def"]}, {"ciphertext_chunks": []}, {"digest_list": [b"abc"]}],
            [
                {},
                {"ciphertext_chunks": b"abc"},
                {"ciphertext_chunks": [b"abc", None]},
                {"digest_list": None},
                {"ciphertext_chunks": [b"abc"], "digest_list": 123},
                {"ciphertext_chunks": [b"abc"], "digest_list": []},
            ],
        ),
        (
            "ECIES_X25519",
            [{"kem_ciphertext": b"abc", "ciphertext": b"def", "unused_field": 1}],  # Extra fields are tolerated
            [{"ciphertext": b"def"}, {"kem_ciphertext": None, "ciphertext": b"def"}, [b"abc"], None],
        ),
    ],
)
def test_cipherdict_sanity_checks(cipher_algo, valid_cipherdicts, invalid_cipherdicts):
    assert cipher_algo in SUPPORTED_CIPHER_ALGOS
    for valid_cipherdict in valid_cipherdicts:
        check_cipherdict_sanity(valid_cipherdict, cipher_algo=cipher_algo)
        check_cipherdict_sanity(valid_cipherdict, cipher_algo=cipher_algo.lower())  # Algo names are normalized
    for invalid_cipherdict in invalid_cipherdicts:
        with pytest.raises(SchemaValidationError):
            check_cipherdict_sanity(invalid_cipherdict, cipher_algo=cipher_algo)
        # The key is not even used, since the cipherdict is checked first
        with pytest.raises(DecryptionError, match="Malformed %s cipherdict" % cipher_algo):
            wacryptolib.cipher.decrypt_bytestring(invalid_cipherdict, cipher_algo=cipher_algo, key_dict={})


def _test_random_ciphertext_corruption(decryption_func, cipherdict, initial_content):
    initial_cipherdict = copy.deepcopy(cipherdict)

    def _check_decryption_fails(new_cipherdict):
        try:
            decrypted_content_bad = decryption_func(cipherdict=new_cipherdict)
            assert decrypted_content_bad != initial_content  # Decryption weirdly succeeded but gave bad content
        except DecryptionError as exc:
            pass  # Proper failure

    for _ in range(5):
        # Test in-place modification of encrypted data

        encryption = copy.deepcopy(initial_cipherdict)

        if encryption.get("ciphertext_chunks"):  # RSA OAEP CASE
            ciphertext_chunks = encryption["ciphertext_chunks"][:]
            idx = random.randint(0, len(ciphertext_chunks) - 1)
            encryption["ciphertext_chunks"][idx] = get_random_bytes(random.randint(1, 10))
        else:
            original_ciphertext = encryption["ciphertext"]
            editable_ciphertext = bytearray(original_ciphertext)
            idx = random.randint(0, len(editable_ciphertext) - 1)
            editable_ciphertext[idx] = (editable_ciphertext[idx] + random.randint(1, 100)) % 256
            corrupted_ciphertext = bytes(editable_ciphertext)
            encryption["ciphertext"] = corrupted_ciphertext

        _check_decryption_fails(encryption)

    for _ in range(3):
        # Test extension of encrypetd data with random bytes

        suffix = get_random_bytes(random.randint(4, 10))
        if encryption.get("ciphertext_chunks"):
            encryption["ciphertext_chunks"].append(suffix)
        else:
            encryption["ciphertext"] += suffix

        _check_decryption_fails(encryption)


@pytest.mark.parametrize("cipher_algo", SUPPORTED_SYMMETRIC_KEY_ALGOS)
@pytest.mark.parametrize("use_empty_data", [True, False])
def test_symmetric_encryption_and_decryption_for_algo(cipher_algo, use_empty_data):
    key_dict = generate_symkey(cipher_algo)

    binary_content = b"" if use_empty_data else _get_binary_content()

    cipherdict = wacryptolib.cipher.encrypt_bytestring(
        key_dict=key_dict, plaintext=binary_content, cipher_algo=cipher_algo
    )

    assert "ciphertext" in cipherdict  # Mandatory field
    assert isinstance(cipherdict["ciphertext"], bytes)

    decrypted_content = wacryptolib.cipher.decrypt_bytestring(
        key_dict=key_dict, cipherdict=cipherdict, cipher_algo=cipher_algo
    )

    assert decrypted_content == binary_content

    if not use_empty_data:
        decryption_func = functools.partial(
            wacryptolib.cipher.decrypt_bytestring, key_dict=key_dict, cipher_algo=cipher_algo
        )
        _test_random_ciphertext_corruption(decryption_func, cipherdict=cipherdict, initial_content=binary_content)

    main_key_too_short = get_random_bytes(16)

    main_key_too_short_dict = key_dict.copy()
    main_key_too_short_dict["key"] = main_key_too_short

    with pytest.raises(EncryptionError, match="symmetric key length"):
        wacryptolib.cipher.encrypt_bytestring(
            key_dict=main_key_too_short_dict, plaintext=binary_content, cipher_algo=cipher_algo
        )

    with pytest.raises(DecryptionError, match="symmetric key length"):
        wacryptolib.cipher.decrypt_bytestring(
            key_dict=main_key_too_short_dict, cipherdict=cipherdict, cipher_algo=cipher_algo
        )


def test_rsa_oaep_asymmetric_encryption_and_decryption():
    key_length_bits = random.choice([2048, 3072, 4096])
    cipher_algo = "RSA_OAEP"
    keypair = wacryptolib.keygen.generate_keypair(key_algo="RSA_OAEP", serialize=False, key_length_bits=key_length_bits)

    binary_content = _get_binary_content()

    cipherdict = wacryptolib.cipher.encrypt_bytestring(
        key_dict=dict(key=keypair["public_key"]), plaintext=binary_content, cipher_algo=cipher_algo
    )

    decrypted_content = wacryptolib.cipher.decrypt_bytestring(
        key_dict=dict(key=keypair["private_key"]), cipherdict=cipherdict, cipher_algo=cipher_algo
    )

    assert decrypted_content == binary_content

    decryption_func = functools.partial(
        wacryptolib.cipher.decrypt_bytestring, key_dict=dict(key=keypair["private_key"]), cipher_algo="RSA_OAEP"
    )
    _test_random_ciphertext_corruption(decryption_func, cipherdict=cipherdict, initial_content=binary_content)

    public_key_too_short, private_key_too_short = generate_rsa_keypair(1024)

    with pytest.raises(EncryptionError, match="asymmetric key length"):
        wacryptolib.cipher.encrypt_bytestring(
            key_dict=dict(key=public_key_too_short), plaintext=binary_content, cipher_algo=cipher_algo
        )

    with pytest.raises(DecryptionError, match="asymmetric key length"):
        wacryptolib.cipher.decrypt_bytestring(
            key_dict=dict(key=private_key_too_short), cipherdict=cipherdict, cipher_algo=cipher_algo
        )


def test_rsa_oaep_encryption_refuses_invalid_public_numbers():
    from types import SimpleNamespace

    public_key = wacryptolib.keygen.generate_keypair(key_algo="RSA_OAEP", serialize=False)["public_key"]
    n, e = int(public_key.n), int(public_key.e)
    assert e == 65537

    def _encrypt(key):
        return wacryptolib.cipher.encrypt_bytestring(key_dict=dict(key=key), plaintext=b"abc", cipher_algo="RSA_OAEP")

    assert _encrypt(public_key)["ciphertext_chunks"]

    # Backends import some of these keys (e.g. pycryptodome accepts even exponents), so wacryptolib checks them itself
    for wrong_n, wrong_e, error_regex in [
        (n, 0, "public exponent"),
        (n, 1, "public exponent"),  # Would leave the padded plaintext unencrypted
        (n, 2, "public exponent"),  # Even exponents can't be inverted, so nothing could decrypt
        (n, 4, "public exponent"),
        (n, 65536, "public exponent"),
        (n, n, "public exponent"),
        (n, n + 2, "public exponent"),
        (n - 1, e, "modulus must be odd"),
        (n * 3, 3, "coprime"),
        (n >> 1 | 1, e, "asymmetric key length"),  # 2047 bits
    ]:
        fake_key = SimpleNamespace(n=wrong_n, e=wrong_e, bit_size=wrong_n.bit_length())  # Rejected before any backend use
        with pytest.raises(EncryptionError, match=error_regex):
            _encrypt(fake_key)
    for valid_e in (3, 17, 65537, n - 2):
        wacryptolib.cipher._check_rsa_encryption_key(SimpleNamespace(n=n, e=valid_e, bit_size=n.bit_length()))


@pytest.mark.requires_pycryptodome
def test_rsa_oaep_encryption_refuses_imported_key_with_even_exponent():
    skip_if_fallback_backend("Building RSA keys with arbitrary public numbers")
    from Crypto.PublicKey import RSA

    public_key = wacryptolib.keygen.generate_keypair(key_algo="RSA_OAEP", serialize=False)["public_key"]
    for wrong_e in (2, 4, 65536):
        key_pem = RSA.construct((public_key.n, wrong_e), consistency_check=False).export_key()
        key = load_asymmetric_key_from_pem_bytestring(key_pem, key_algo="RSA_OAEP")  # Imported by pycryptodome
        with pytest.raises(EncryptionError, match="public exponent must be odd"):
            wacryptolib.cipher.encrypt_bytestring(key_dict=dict(key=key), plaintext=b"abc", cipher_algo="RSA_OAEP")


@pytest.mark.parametrize("plaintext_length", [0, 10, 61, 500])
def test_ecies_x25519_asymmetric_encryption_and_decryption(plaintext_length):
    cipher_algo = "ECIES_X25519"
    keypair = wacryptolib.keygen.generate_keypair(key_algo=cipher_algo, serialize=False)
    encrypt = functools.partial(wacryptolib.cipher.encrypt_bytestring, cipher_algo=cipher_algo)
    decrypt = functools.partial(wacryptolib.cipher.decrypt_bytestring, cipher_algo=cipher_algo)

    binary_content = get_random_bytes(plaintext_length)

    cipherdict = encrypt(key_dict=dict(key=keypair["public_key"]), plaintext=binary_content)
    assert set(cipherdict) == {"kem_ciphertext", "ciphertext"}
    assert len(cipherdict["kem_ciphertext"]) == 32
    assert len(cipherdict["ciphertext"]) == plaintext_length + 16  # With MAC tag

    other_cipherdict = encrypt(key_dict=dict(key=keypair["public_key"]), plaintext=binary_content)
    assert other_cipherdict["kem_ciphertext"] != cipherdict["kem_ciphertext"]  # Randomized
    assert other_cipherdict["ciphertext"] != cipherdict["ciphertext"]

    private_key_dict = dict(key=keypair["private_key"])
    assert decrypt(key_dict=private_key_dict, cipherdict=cipherdict) == binary_content

    # Like RSA_OAEP, encryption only uses the public part of a private key
    cipherdict_from_private_key = encrypt(key_dict=private_key_dict, plaintext=binary_content)
    assert decrypt(key_dict=private_key_dict, cipherdict=cipherdict_from_private_key) == binary_content

    tampered_tag_cipherdict = dict(cipherdict, ciphertext=cipherdict["ciphertext"][:-1] + bytes([cipherdict["ciphertext"][-1] ^ 1]))
    for verify_integrity_tags in (True, False):  # Flag is ignored
        with pytest.raises(DecryptionError, match="wrong MAC tag") as exc_info:
            decrypt(key_dict=private_key_dict, cipherdict=tampered_tag_cipherdict, verify_integrity_tags=verify_integrity_tags)
        assert not isinstance(exc_info.value, DecryptionIntegrityError)  # Indistinguishable from a wrong key

    decryption_func = functools.partial(decrypt, key_dict=private_key_dict)
    _test_random_ciphertext_corruption(decryption_func, cipherdict=cipherdict, initial_content=binary_content)

    corrupted_cipherdict = dict(cipherdict, kem_ciphertext=get_random_bytes(32))
    with pytest.raises(DecryptionError):
        decrypt(key_dict=private_key_dict, cipherdict=corrupted_cipherdict)

    _other_public_key, other_private_key = generate_ecc_keypair("curve25519")  # Bypasses keypair cache of tests
    with pytest.raises(DecryptionError) as exc_info:
        decrypt(key_dict=dict(key=other_private_key), cipherdict=cipherdict)
    assert not isinstance(exc_info.value, DecryptionIntegrityError)  # Not reported as tampering

    with pytest.raises(EncryptionError, match="X25519 key"):  # E.g. a symmetric key mistaken for a public key
        encrypt(key_dict=dict(key=get_random_bytes(32)), plaintext=binary_content)
    with pytest.raises(EncryptionError, match="Failed ECIES_X25519 encryption"):  # Algo name normalized to uppercase
        wacryptolib.cipher.encrypt_bytestring(
            key_dict=dict(key=get_random_bytes(32)), plaintext=binary_content, cipher_algo="ecies_x25519"
        )
    with pytest.raises(DecryptionError, match="Failed ECIES_X25519 decryption"):
        wacryptolib.cipher.decrypt_bytestring(
            key_dict=dict(key=get_random_bytes(32)), cipherdict=cipherdict, cipher_algo="ecies_x25519"
        )

    with pytest.raises(DecryptionError, match="X25519 key"):
        decrypt(key_dict=dict(key=get_random_bytes(32)), cipherdict=cipherdict)

    rsa_public_key, rsa_private_key = generate_rsa_keypair(2048)
    p256_keypair = wacryptolib.keygen.generate_keypair(key_algo="ECC_DSS", serialize=False, curve="p256")
    for wrong_public_key, wrong_private_key in [
        (rsa_public_key, rsa_private_key),
        (p256_keypair["public_key"], p256_keypair["private_key"]),
    ]:
        with pytest.raises(EncryptionError, match="X25519 key, not (<class '.*Rsa.*Key'>|a NIST.*256.* one)"):
            encrypt(key_dict=dict(key=wrong_public_key), plaintext=binary_content)
        with pytest.raises(DecryptionError, match="X25519 key"):
            decrypt(key_dict=dict(key=wrong_private_key), cipherdict=cipherdict)


# Test each node separately, then a pipeline with all nodes
_stream_algo_nodes = [[algo] for algo in STREAMABLE_CIPHER_ALGOS] + [STREAMABLE_CIPHER_ALGOS]


@pytest.mark.parametrize("cipher_algo_list", _stream_algo_nodes)
def test_valid_payload_encryption_pipeline(cipher_algo_list):
    output_stream = io.BytesIO()

    payload_plaintext_hash_algos = random.choices(
        SUPPORTED_HASH_ALGOS, k=random.randint(1, len(SUPPORTED_HASH_ALGOS))  # Length of the returned list
    )

    payload_cipher_layer_extracts = []
    for cipher_algo in cipher_algo_list:
        payload_cipher_layers_extract = {
            "cipher_algo": cipher_algo,
            "symkey": generate_symkey(cipher_algo),
            "hash_algos": random.choices(
                SUPPORTED_HASH_ALGOS, k=random.randint(1, len(SUPPORTED_HASH_ALGOS))  # Length of the returned list
            ),
        }
        payload_cipher_layer_extracts.append(payload_cipher_layers_extract)
    print(payload_cipher_layer_extracts)

    encryption_pipeline = PayloadEncryptionPipeline(
        output_stream=output_stream,
        secrets=dict(
            payload_plaintext_hash_algos=payload_plaintext_hash_algos,
            payload_cipher_layer_extracts=payload_cipher_layer_extracts,
        ),
    )

    plaintext_full = get_random_bytes(random.randint(10, 10000))

    _plaintext_current = plaintext_full
    while _plaintext_current:
        chunk_length = random.randint(1, 300)
        chunk = _plaintext_current[0:chunk_length]
        encryption_pipeline.encrypt_chunk(chunk)
        _plaintext_current = _plaintext_current[chunk_length:]

    encryption_pipeline.finalize()

    current_ciphertext = output_stream.getvalue()

    payload_integrity_tags = encryption_pipeline.get_payload_integrity_tags()

    plaintext_digests = payload_integrity_tags["plaintext_digests"]
    for hash_algo, expected_digest in plaintext_digests.items():
        real_digest = hash_message(message=plaintext_full, hash_algo=hash_algo)
        assert real_digest == expected_digest

    ciphertext_integrity_tags = payload_integrity_tags["ciphertext_integrity_tags"]

    for payload_encryption_node, authentication_data in zip(
        reversed(payload_cipher_layer_extracts), reversed(ciphertext_integrity_tags)
    ):
        for hash_algo in payload_encryption_node["hash_algos"]:
            real_digest  = hash_message(message=current_ciphertext, hash_algo=hash_algo)
            expected_digest = authentication_data["payload_digests"][hash_algo]
            assert real_digest == expected_digest
        assert set(payload_encryption_node["hash_algos"]) == set(authentication_data["payload_digests"])

        cipherdict = {"ciphertext": current_ciphertext}
        cipherdict.update(authentication_data["payload_macs"])

        decrypted_ciphertext = wacryptolib.cipher.decrypt_bytestring(
            cipherdict=cipherdict,
            cipher_algo=payload_encryption_node["cipher_algo"],
            key_dict=payload_encryption_node["symkey"],
        )

        current_ciphertext = decrypted_ciphertext

    assert decrypted_ciphertext == plaintext_full


def test_invalid_payload_encryption_pipeline():
    payload_cipher_layers_extract = {
        "cipher_algo": "RSA_OAEP",
        "symkey": b"123",
        "hash_algos": SUPPORTED_HASH_ALGOS[0],
    }
    secrets = dict(
        payload_plaintext_hash_algos=[],
        payload_cipher_layer_extracts=[payload_cipher_layers_extract],
    )

    output_stream = io.BytesIO()
    with pytest.raises(OperationNotSupported):
        PayloadEncryptionPipeline(output_stream=output_stream, secrets=secrets)


def test_payload_encryption_pipeline_lowercase_cipher_algo():
    secrets = dict(
        payload_plaintext_hash_algos=[],
        payload_cipher_layer_extracts=[
            {"cipher_algo": "aes_eax", "symkey": generate_symkey("AES_EAX"), "hash_algos": []}
        ],
    )
    encryption_pipeline = PayloadEncryptionPipeline(output_stream=io.BytesIO(), secrets=secrets)
    encryption_pipeline.encrypt_chunk(b"abc")
    encryption_pipeline.finalize()

class _FailingOutputStream(io.BytesIO):
    """Stream whose writes fail from the second one"""

    write_count = 0

    def write(self, data):
        self.write_count += 1
        if self.write_count >= 2:
            raise OSError(28, "No space left on device")
        return super().write(data)


@pytest.mark.parametrize("cipher_algo", STREAMABLE_CIPHER_ALGOS)
def test_payload_encryption_pipeline_lifecycle_and_failed_state(cipher_algo):
    def _build_pipeline(output_stream):
        secrets = dict(
            payload_plaintext_hash_algos=[SUPPORTED_HASH_ALGOS[0]],
            payload_cipher_layer_extracts=[
                {"cipher_algo": cipher_algo, "symkey": generate_symkey(cipher_algo), "hash_algos": []}
            ],
        )
        return PayloadEncryptionPipeline(output_stream=output_stream, secrets=secrets)

    # Chunks are refused after finalization, and finalization happens once (real exceptions, not asserts)

    output_stream = io.BytesIO()
    encryption_pipeline = _build_pipeline(output_stream)
    encryption_pipeline.encrypt_chunk(b"a" * 64)
    with pytest.raises(EncryptionError, match="must be finalized"):
        encryption_pipeline.get_payload_integrity_tags()
    encryption_pipeline.finalize()
    ciphertext = output_stream.getvalue()
    with pytest.raises(EncryptionError, match="already finalized"):
        encryption_pipeline.encrypt_chunk(b"b" * 32)
    with pytest.raises(EncryptionError, match="already finalized"):
        encryption_pipeline.finalize()
    assert output_stream.getvalue() == ciphertext
    assert encryption_pipeline.get_payload_integrity_tags()  # Not a failure, so still available

    # A failed chunk makes the pipeline unusable, instead of giving integrity tags for a partial payload

    encryption_pipeline = _build_pipeline(_FailingOutputStream())
    encryption_pipeline.encrypt_chunk(b"a" * 64)
    with pytest.raises(OSError, match="No space left"):
        encryption_pipeline.encrypt_chunk(b"b" * 64)
    for _ in range(2):
        with pytest.raises(EncryptionError, match="has failed"):
            encryption_pipeline.encrypt_chunk(b"c" * 64)
        with pytest.raises(EncryptionError, match="has failed"):
            encryption_pipeline.finalize()
        with pytest.raises(EncryptionError, match="has failed"):
            encryption_pipeline.get_payload_integrity_tags()

    # Same for a failed finalization

    output_stream = _FailingOutputStream()
    output_stream.write_count = 1
    encryption_pipeline = _build_pipeline(output_stream)
    with pytest.raises(OSError, match="No space left"):
        encryption_pipeline.finalize()
    with pytest.raises(EncryptionError, match="has failed"):
        encryption_pipeline.finalize()
    with pytest.raises(EncryptionError, match="has failed"):
        encryption_pipeline.get_payload_integrity_tags()

    # The output stream can be provided after creation, but only once and before any chunk

    output_stream = io.BytesIO()
    encryption_pipeline = _build_pipeline(None)
    with pytest.raises(EncryptionError, match="no output stream"):
        encryption_pipeline.encrypt_chunk(b"abc")
    with pytest.raises(EncryptionError, match="no output stream"):
        encryption_pipeline.finalize()
    encryption_pipeline.set_output_stream(output_stream)
    with pytest.raises(EncryptionError, match="already has an output stream"):
        encryption_pipeline.set_output_stream(io.BytesIO())
    encryption_pipeline.encrypt_chunk(b"abc")
    encryption_pipeline.finalize()
    assert output_stream.getvalue()

    # Encryption nodes refuse lifecycle violations by themselves too

    encryption_node = _build_pipeline(io.BytesIO())._cipher_streams[0]
    with pytest.raises(EncryptionError, match="must be finalized"):
        encryption_node.get_ciphertext_integrity_tags()
    encryption_node.encrypt(b"abc")
    encryption_node.finalize()
    with pytest.raises(EncryptionError, match="already finalized"):
        encryption_node.encrypt(b"abc")
    with pytest.raises(EncryptionError, match="already finalized"):
        encryption_node.finalize()
    assert encryption_node.get_ciphertext_integrity_tags()


@pytest.mark.parametrize("cipher_algo", SUPPORTED_SYMMETRIC_KEY_ALGOS)
def test_symmetric_decryption_verify(cipher_algo):
    attribute_to_corrupt = "tag"  # For now it's the only kind of authentication marker
    is_corruptable = cipher_algo in AUTHENTICATED_CIPHER_ALGOS

    key_dict = generate_symkey(cipher_algo)
    binary_content = _get_binary_content()

    cipherdict = wacryptolib.cipher.encrypt_bytestring(
        key_dict=key_dict, plaintext=binary_content, cipher_algo=cipher_algo
    )

    if is_corruptable:
        assert attribute_to_corrupt in cipherdict, cipherdict
        # Replace the attribute with random bytes
        cipherdict[attribute_to_corrupt] = get_random_bytes(len(cipherdict[attribute_to_corrupt]))

    # Decryption should not fail if verify_integrity_tags==False
    decrypted_content = wacryptolib.cipher.decrypt_bytestring(
        key_dict=key_dict, cipherdict=cipherdict, cipher_algo=cipher_algo, verify_integrity_tags=False
    )
    assert decrypted_content == binary_content

    decryption_callable = lambda: wacryptolib.cipher.decrypt_bytestring(
        key_dict=key_dict, cipherdict=cipherdict, cipher_algo=cipher_algo, verify_integrity_tags=True
    )

    # Decryption should fail if verify_integrity_tags==True, but only for algorithms that enforce an authentication check
    if is_corruptable:
        with pytest.raises(DecryptionIntegrityError):
            decryption_callable()
    else:
        decryption_callable()


def test_ml_kem_768_asymmetric_encryption_and_decryption():
    skip_if_fallback_backend("ML-KEM/ML-DSA")
    cipher_algo = "ML_KEM_768"
    keypair = wacryptolib.keygen.generate_keypair(key_algo=cipher_algo, serialize=False)
    # Bypass the keypair cache of conftest.py, to really get a different keypair
    _other_public_key, other_private_key = wacryptolib._crypto_backend.generate_pq_keypair("ML_KEM_768")
    public_key_dict = dict(key=keypair["public_key"])
    private_key_dict = dict(key=keypair["private_key"])

    for binary_content in (b"", b"a", get_random_bytes(61), _get_binary_content()):
        cipherdict = wacryptolib.cipher.encrypt_bytestring(
            key_dict=public_key_dict, plaintext=binary_content, cipher_algo=cipher_algo
        )
        assert set(cipherdict.keys()) == {"kem_ciphertext", "ciphertext"}
        assert len(cipherdict["kem_ciphertext"]) == 1088  # ML-KEM-768 encapsulation
        assert len(cipherdict["ciphertext"]) == len(binary_content) + 16  # Poly1305 tag appended

        for verify_integrity_tags in (True, False):
            decrypted_content = wacryptolib.cipher.decrypt_bytestring(
                key_dict=private_key_dict, cipherdict=cipherdict, cipher_algo=cipher_algo,
                verify_integrity_tags=verify_integrity_tags,
            )
            assert decrypted_content == binary_content

    decryption_func = functools.partial(
        wacryptolib.cipher.decrypt_bytestring, key_dict=private_key_dict, cipher_algo=cipher_algo
    )
    _test_random_ciphertext_corruption(decryption_func, cipherdict=cipherdict, initial_content=binary_content)

    corrupted_cipherdict = copy.deepcopy(cipherdict)
    corrupted_cipherdict["kem_ciphertext"] = b"\x00" + corrupted_cipherdict["kem_ciphertext"][1:]
    with pytest.raises(DecryptionError):
        decryption_func(cipherdict=corrupted_cipherdict)

    for corrupted_kem_ciphertext in (b"", cipherdict["kem_ciphertext"][:-1], cipherdict["kem_ciphertext"] + b"\x00"):
        corrupted_cipherdict = dict(cipherdict, kem_ciphertext=corrupted_kem_ciphertext)  # Invalid encapsulation length
        with pytest.raises(DecryptionError):
            decryption_func(cipherdict=corrupted_cipherdict)

    for plaintext in (b"", b"a", b"abcdef"):  # Short ciphertexts are checked for length before their tag
        cipherdict_to_truncate = wacryptolib.cipher.encrypt_bytestring(
            key_dict=public_key_dict, plaintext=plaintext, cipher_algo=cipher_algo
        )
        for truncation in (1, 2, 16):
            corrupted_cipherdict = copy.deepcopy(cipherdict_to_truncate)
            corrupted_cipherdict["ciphertext"] = corrupted_cipherdict["ciphertext"][:-truncation]  # Truncated tag
            with pytest.raises(DecryptionError):
                decryption_func(cipherdict=corrupted_cipherdict)

    # Like ECIES_X25519, indistinguishable from a corrupted ciphertext, so not reported as an integrity error
    with pytest.raises(DecryptionError, match="Wrong ML-KEM private key or corrupted ciphertext"):
        wacryptolib.cipher.decrypt_bytestring(
            key_dict=dict(key=other_private_key), cipherdict=cipherdict, cipher_algo=cipher_algo
        )

    cipherdict_from_private_key = wacryptolib.cipher.encrypt_bytestring(  # Like RSA_OAEP, uses the public part
        key_dict=private_key_dict, plaintext=b"abc", cipher_algo=cipher_algo
    )
    assert decryption_func(cipherdict=cipherdict_from_private_key) == b"abc"

    with pytest.raises(DecryptionError, match="private ML-KEM key"):  # Public key can't decrypt
        wacryptolib.cipher.decrypt_bytestring(key_dict=public_key_dict, cipherdict=cipherdict, cipher_algo=cipher_algo)

    # Incompatible key families (RSA, ECC and ML-DSA) are rejected on both sides
    incompatible_keypairs = [
        wacryptolib.keygen.generate_keypair(key_algo="RSA_OAEP", serialize=False, key_length_bits=2048),
        wacryptolib.keygen.generate_keypair(key_algo="ECC_DSS", serialize=False, curve="p256"),
        wacryptolib.keygen.generate_keypair(key_algo="ML_DSA_65", serialize=False),
    ]
    for incompatible_keypair in incompatible_keypairs:
        with pytest.raises(EncryptionError, match="Incompatible key type"):
            wacryptolib.cipher.encrypt_bytestring(
                key_dict=dict(key=incompatible_keypair["public_key"]), plaintext=b"abc", cipher_algo=cipher_algo
            )
        with pytest.raises(DecryptionError, match="Incompatible key type"):
            wacryptolib.cipher.decrypt_bytestring(
                key_dict=dict(key=incompatible_keypair["private_key"]), cipherdict=cipherdict, cipher_algo=cipher_algo
            )


@pytest.mark.parametrize("param_set_name", ["ML_KEM_512", "ML_KEM_1024"])
def test_ml_kem_768_rejects_other_ml_kem_parameter_sets(param_set_name):
    skip_if_fallback_backend("ML-KEM/ML-DSA")
    from Crypto.PublicKey import MLKEM

    private_key = MLKEM.generate(param_set=getattr(MLKEM.ParamSet, param_set_name))
    public_key = private_key.public_key()

    with pytest.raises(EncryptionError, match="Incompatible key type"):
        wacryptolib.cipher.encrypt_bytestring(key_dict=dict(key=public_key), plaintext=b"abc", cipher_algo="ML_KEM_768")
    with pytest.raises(DecryptionError, match="Incompatible key type"):
        wacryptolib.cipher.decrypt_bytestring(
            key_dict=dict(key=private_key), cipherdict=dict(kem_ciphertext=b"", ciphertext=b""), cipher_algo="ML_KEM_768"
        )

    for key in (public_key, private_key):
        with pytest.raises(KeyLoadingError, match="Incompatible key type"):
            load_asymmetric_key_from_pem_bytestring(key_pem=key.export_key(format="PEM"), key_algo="ML_KEM_768")
