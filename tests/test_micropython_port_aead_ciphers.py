# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""Tests of the AEAD symmetric cipher of the MicroPython flightbox port (ports/reimplementations/micropython/), run with
CPython: the port's cryptainers must be able to have an integrity-protected payload (finding MPY2-1), which
AES_CBC can't give without signatures. The test of the chunk types accepted by its payload encryptor runs in a
subprocess, by CPython and by a MicroPython interpreter if any (see _micropython_port_interpreters.py)."""

import base64
import copy
import importlib
import json
import logging
import re
import subprocess
import sys
import types
import uuid
from pathlib import Path

import pytest

from _micropython_port_interpreters import INTERPRETERS, get_interpreter_command

from wacryptolib.cipher import decrypt_bytestring, encrypt_bytestring
from wacryptolib.cryptainer import (
    check_cryptainer_sanity,
    check_cryptoconf_sanity,
    decrypt_payload_from_cryptainer,
    DecryptionErrorType,
)
from wacryptolib.keygen import check_symkey_dict_sanity, load_asymmetric_key_from_pem_bytestring
from wacryptolib.keystore import InMemoryKeystorePool, generate_keypair_for_storage
from wacryptolib.utilities import dump_to_json_bytes, load_from_json_bytes

REPOSITORY_DIR = Path(__file__).resolve().parents[1]
MICROPYTHON_DIR = REPOSITORY_DIR / "ports" / "reimplementations" / "micropython"

KEYSTORE_UID = uuid.UUID("5e840838-7532-4b32-ba72-ccd17f7c923a")
KEYCHAIN_UID = uuid.UUID("acd7f9f7-849b-44af-9765-9d4913b7f8dd")

AEAD_CIPHER_ALGOS = ("AES_EAX", "CHACHA20_POLY1305")


@pytest.fixture(scope="module")
def port():
    """The port's "cryptainer" package, imported like its main.py does on CPython (stdlib modules and installed
    packages take precedence over the stubs and vendored copies of lib/), lib/ staying importable for lazy imports."""
    added_paths = [str(MICROPYTHON_DIR / "src"), str(MICROPYTHON_DIR / "lib")]
    sys.path.extend(added_paths)
    try:
        names = dict(vars(importlib.import_module("cryptainer._flightbox")))
        names.update(vars(importlib.import_module("cryptainer.flightbox_utilities_implementation")))
        names.update(vars(importlib.import_module("cryptainer.payload_encryption")))
        yield types.SimpleNamespace(**names)
    finally:
        for added_path in added_paths:
            sys.path.remove(added_path)


@pytest.fixture(scope="module")
def trustee_keys():
    """A wacryptolib keystore pool holding an RSA and an X25519 keypair, and the keystore data of the port for them."""
    keystore_pool = InMemoryKeystorePool()
    keystore_pool._register_fake_imported_storage_uids([KEYSTORE_UID])
    keystore = keystore_pool.get_foreign_keystore(KEYSTORE_UID)
    public_key_parameters = {}
    for key_algo in ("RSA_OAEP", "ECIES_X25519"):
        generate_keypair_for_storage(key_algo, keystore=keystore, keychain_uid=KEYCHAIN_UID, passphrase=None)
        public_key_pem = keystore.get_public_key(keychain_uid=KEYCHAIN_UID, key_algo=key_algo)
        if key_algo == "RSA_OAEP":
            public_key = load_asymmetric_key_from_pem_bytestring(public_key_pem, key_algo=key_algo)
            public_key_parameters.update(n=int(public_key.n), e=int(public_key.e))
        else:  # The raw key ends the SubjectPublicKeyInfo structure
            base64_lines = [line for line in public_key_pem.decode("ascii").splitlines() if "-----" not in line]
            public_key_parameters.update(x25519=base64.b64decode("".join(base64_lines))[-32:])
    return keystore_pool, {KEYSTORE_UID: {KEYCHAIN_UID: public_key_parameters}}


def _build_utilities(port, keystore_data=None):
    return port.FlightboxUtilitiesImpl(logger=logging.getLogger("micropython_port"), keystore_data=keystore_data or {})


def _asymmetric_layer(key_cipher_algo):
    trustee = dict(trustee_type="authenticator", keystore_uid=KEYSTORE_UID)
    return dict(key_cipher_algo=key_cipher_algo, key_cipher_trustee=trustee)


def _finish_cryptainer(cryptainer, secrets, payload):
    """Perform steps 2 and 3 with wacryptolib's primitives (the port stops after step 1)."""
    payload_current = payload
    for payload_cipher_layer, extract in zip(
        cryptainer["payload_cipher_layers"], secrets["payload_cipher_layer_extracts"]
    ):
        payload_cipherdict = encrypt_bytestring(
            payload_current, cipher_algo=extract["cipher_algo"], key_dict=extract["symkey"]
        )
        payload_current = payload_cipherdict.pop("ciphertext")
        payload_cipher_layer["payload_macs"] = payload_cipherdict
    cryptainer["payload_ciphertext_struct"] = dict(ciphertext_location="inline", ciphertext_value=payload_current)
    cryptainer["cryptainer_state"] = "FINISHED"
    cryptainer = load_from_json_bytes(dump_to_json_bytes(cryptainer))  # As read back from a file
    check_cryptainer_sanity(cryptainer)
    return cryptainer


def test_micropython_chacha20_poly1305_matches_wacryptolib(port):
    utilities = _build_utilities(port)
    assert "CHACHA20_POLY1305" in utilities.SUPPORTED_SYMMETRIC_CIPHER_ALGOS

    symkey = utilities.generate_symkey("CHACHA20_POLY1305")
    assert sorted(symkey) == ["key", "nonce"] and (len(symkey["key"]), len(symkey["nonce"])) == (32, 12)
    check_symkey_dict_sanity(symkey, cipher_algo="CHACHA20_POLY1305")
    assert utilities.generate_symkey("CHACHA20_POLY1305") != symkey

    for plaintext_length in (0, 1, 63, 64, 65, 1000):
        plaintext = bytes(range(256)) * 4
        plaintext = plaintext[:plaintext_length]
        symkey = utilities.generate_symkey("CHACHA20_POLY1305")  # A symkey encrypts only once
        cipherdict = utilities.encrypt_bytestring(plaintext, cipher_algo="CHACHA20_POLY1305", key_dict=symkey)
        assert cipherdict == encrypt_bytestring(plaintext, cipher_algo="CHACHA20_POLY1305", key_dict=symkey)
        assert decrypt_bytestring(cipherdict, cipher_algo="CHACHA20_POLY1305", key_dict=symkey) == plaintext

    # Reusing a symkey and its nonce, e.g. to encrypt a payload chunk by chunk, is refused (MPY3-2)
    with pytest.raises(port.InvalidInputError, match="must encrypt only once.*PayloadEncryptor"):
        utilities.encrypt_bytestring(b"next chunk", cipher_algo="CHACHA20_POLY1305", key_dict=symkey)
    aes_symkey = utilities.generate_symkey("AES_CBC")
    utilities.encrypt_bytestring(b"data", cipher_algo="AES_CBC", key_dict=aes_symkey)
    with pytest.raises(port.InvalidInputError, match="must encrypt only once"):
        utilities.encrypt_bytestring(b"data", cipher_algo="AES_CBC", key_dict=aes_symkey)
    other_utilities = _build_utilities(port)  # Each utilities object keeps its own record
    other_utilities.encrypt_bytestring(b"data", cipher_algo="AES_CBC", key_dict=aes_symkey)

    with pytest.raises(ValueError, match="32 bytes"):
        utilities.encrypt_bytestring(b"data", cipher_algo="CHACHA20_POLY1305", key_dict=dict(key=bytes(16), nonce=bytes(12)))


def test_micropython_rejects_unsupported_symmetric_cipher_algos(port):
    utilities = _build_utilities(port)
    for cipher_algo in ("AES_EAX", "aes_cbc", "RSA_OAEP"):
        assert cipher_algo not in utilities.SUPPORTED_SYMMETRIC_CIPHER_ALGOS
        with pytest.raises(RuntimeError, match="Unsupported"):
            utilities.generate_symkey(cipher_algo)


def test_micropython_aead_cryptainers_are_decrypted_by_wacryptolib_and_tamper_evident(port, trustee_keys):
    keystore_pool, keystore_data = trustee_keys
    flightbox = port.FlightBox(_build_utilities(port, keystore_data))
    cryptoconf = dict(
        keychain_uid=KEYCHAIN_UID,
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo="CHACHA20_POLY1305",
                        key_cipher_layers=[_asymmetric_layer("RSA_OAEP")],
                    ),
                    _asymmetric_layer("ECIES_X25519"),
                ],
                payload_ciphertext_signatures=[],
            ),
            dict(
                payload_cipher_algo="AES_CBC",  # Any AEAD layer of the chain makes the whole payload tamper-evident
                key_cipher_layers=[_asymmetric_layer("ECIES_X25519")],
                payload_ciphertext_signatures=[],
            ),
        ],
    )
    check_cryptoconf_sanity(cryptoconf)
    payload = b"PAY 1000 EUR TO ALICE" * 10

    for payload_cipher_layer_count in (1, 2):
        cryptoconf_variant = dict(
            cryptoconf, payload_cipher_layers=cryptoconf["payload_cipher_layers"][:payload_cipher_layer_count]
        )
        cryptainer, secrets = flightbox.generate_cryptainer_base_and_secrets(
            cryptoconf_variant, cryptainer_metadata={"device": "cam1"}
        )
        extracts = secrets["payload_cipher_layer_extracts"]
        assert extracts[0]["cipher_algo"] == "CHACHA20_POLY1305"
        check_symkey_dict_sanity(extracts[0]["symkey"], cipher_algo="CHACHA20_POLY1305")
        symmetric_key_layer = cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]
        assert isinstance(symmetric_key_layer["key_ciphertext"], bytes)  # The protected sub-symkey

        cryptainer = _finish_cryptainer(cryptainer, secrets, payload=payload)
        decrypted_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
        assert operation_report.get_error_count() == 0, operation_report.get_error_entries()
        assert decrypted_payload == payload

        # A single bit flipped anywhere in the payload ciphertext is detected, unlike with AES_CBC layers only
        payload_ciphertext = cryptainer["payload_ciphertext_struct"]["ciphertext_value"]
        for flipped_byte_index in (0, 16, len(payload_ciphertext) - 1):
            tampered_ciphertext = bytearray(payload_ciphertext)
            tampered_ciphertext[flipped_byte_index] ^= 0x01
            cryptainer["payload_ciphertext_struct"]["ciphertext_value"] = bytes(tampered_ciphertext)
            decrypted_payload, operation_report = decrypt_payload_from_cryptainer(
                cryptainer, keystore_pool=keystore_pool
            )
            assert decrypted_payload is None
            assert operation_report.get_error_entries()[-1]["entry_type"] == (
                DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR
            )
        cryptainer["payload_ciphertext_struct"]["ciphertext_value"] = payload_ciphertext


@pytest.mark.parametrize(
    "payload_cipher_algos",
    [["CHACHA20_POLY1305"], ["AES_CBC"], ["CHACHA20_POLY1305", "AES_CBC"], ["AES_CBC", "CHACHA20_POLY1305"]],
)
def test_micropython_payload_encryptor_streams_like_wacryptolib(port, trustee_keys, payload_cipher_algos):
    keystore_pool, keystore_data = trustee_keys
    flightbox = port.FlightBox(_build_utilities(port, keystore_data))
    cryptoconf = dict(
        keychain_uid=KEYCHAIN_UID,
        payload_cipher_layers=[
            dict(
                payload_cipher_algo=payload_cipher_algo,
                key_cipher_layers=[_asymmetric_layer("ECIES_X25519")],
                payload_ciphertext_signatures=[],
            )
            for payload_cipher_algo in payload_cipher_algos
        ],
    )
    payload = bytes(range(256)) * 9 + b"end"

    for chunk_sizes in ([], [0], [len(payload)], [1, 0, 15, 16, 17, 63, 64, 65, 1000], [7] * 400):
        cryptainer, secrets = flightbox.generate_cryptainer_base_and_secrets(cryptoconf, cryptainer_metadata=None)
        expected_cryptainer = _finish_cryptainer(copy.deepcopy(cryptainer), secrets, payload=payload)  # One-shot

        chunks, offset = [], 0
        for chunk_size in chunk_sizes:
            chunks.append(payload[offset : offset + chunk_size])
            offset += chunk_size
        chunks.append(payload[offset:])  # The rest, possibly empty
        if not chunk_sizes:
            chunks = [payload]

        encryptor = port.PayloadEncryptor(secrets)
        ciphertext = b"".join(encryptor.encrypt(chunk) for chunk in chunks)
        last_bytes, payload_macs_list = encryptor.finalize()
        ciphertext += last_bytes
        assert ciphertext == expected_cryptainer["payload_ciphertext_struct"]["ciphertext_value"]
        assert payload_macs_list == [layer["payload_macs"] for layer in expected_cryptainer["payload_cipher_layers"]]

        port.PayloadEncryptor.apply_payload_macs(cryptainer, payload_macs_list)
        cryptainer["payload_ciphertext_struct"] = dict(ciphertext_location="inline", ciphertext_value=ciphertext)
        cryptainer["cryptainer_state"] = "FINISHED"
        cryptainer = load_from_json_bytes(dump_to_json_bytes(cryptainer))
        decrypted_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
        from conftest import get_error_entries_besides_unauthenticated_payload

        # Some layer chains are AES_CBC-only, and unsigned
        assert not get_error_entries_besides_unauthenticated_payload(operation_report), operation_report.get_error_entries()
        assert decrypted_payload == payload

        # Chunks and finalization are refused once finalized
        with pytest.raises(port.PayloadEncryptionError, match="already finalized"):
            encryptor.encrypt(b"more")
        with pytest.raises(port.PayloadEncryptionError, match="already finalized"):
            encryptor.finalize()


def test_micropython_payload_encryptor_misuses(port, trustee_keys):
    keystore_pool, keystore_data = trustee_keys
    utilities = _build_utilities(port, keystore_data)
    symkey = utilities.generate_symkey("CHACHA20_POLY1305")
    secrets = dict(
        payload_plaintext_hash_algos=[],
        payload_cipher_layer_extracts=[dict(cipher_algo="CHACHA20_POLY1305", symkey=symkey, hash_algos=[])],
    )

    # An empty payload is legal
    encryptor = port.PayloadEncryptor(secrets)
    assert encryptor.encrypt(b"") == b""
    assert encryptor.finalize() == (b"", [{"tag": encrypt_bytestring(b"", cipher_algo="CHACHA20_POLY1305", key_dict=symkey)["tag"]}])

    # After a failure, the encryptor refuses every call
    encryptor = port.PayloadEncryptor(secrets)
    encryptor.encrypt(b"abc")
    with pytest.raises(port.PayloadEncryptionError, match="bytes, bytearray or memoryview, not str"):
        encryptor.encrypt("not bytes")
    for call in (lambda: encryptor.encrypt(b"abc"), encryptor.finalize):
        with pytest.raises(port.PayloadEncryptionError, match="has failed"):
            call()

    # Digests are not supported, nor algos without streaming support in the port, nor malformed symkeys
    for wrong_secrets, exception_class in [
        (dict(secrets, payload_plaintext_hash_algos=["SHA256"]), port.UnsupportedFeatureError),
        (dict(secrets, payload_cipher_layer_extracts=[dict(cipher_algo="CHACHA20_POLY1305", symkey=symkey, hash_algos=["SHA256"])]), port.UnsupportedFeatureError),
        (dict(secrets, payload_cipher_layer_extracts=[dict(cipher_algo="AES_EAX", symkey=symkey, hash_algos=[])]), port.UnsupportedFeatureError),
        (dict(secrets, payload_cipher_layer_extracts=[dict(cipher_algo="AES_CBC", symkey=dict(key=bytes(16), iv=bytes(16)), hash_algos=[])]), port.PayloadEncryptionError),
        (dict(secrets, payload_cipher_layer_extracts=[]), port.PayloadEncryptionError),
    ]:
        with pytest.raises(exception_class):
            port.PayloadEncryptor(wrong_secrets)
    assert issubclass(port.PayloadEncryptionError, port.FlightboxError)

    cryptainer = dict(payload_cipher_layers=[dict(payload_macs=None)])
    with pytest.raises(port.PayloadEncryptionError, match="don't match"):
        port.PayloadEncryptor.apply_payload_macs(cryptainer, [{}, {}])


# Run by CPython or MicroPython, so without f-strings nor star-unpacking; arguments: port dir, keys file, output file
CHUNK_TYPES_DRIVER_SOURCE = r'''
import sys

port_dir, keys_path, output_path = sys.argv[1:4]
sys.path.insert(0, port_dir + "/src")
if sys.implementation.name == "micropython":
    sys.path.insert(1, port_dir + "/lib")
else:  # Like main.py: lib/ after the stdlib but ahead of site-packages
    import os, site
    site_dirs = [os.path.normcase(os.path.abspath(p)) for p in site.getsitepackages() + [site.getusersitepackages()]]
    lib_index = next((i for i, p in enumerate(sys.path) if os.path.normcase(os.path.abspath(p)) in site_dirs),
                     len(sys.path))
    sys.path.insert(lib_index, port_dir + "/lib")

import binascii
import json
import logging
from uuid import UUID

from extjson import dump_to_json_bytes
from cryptainer._flightbox import FlightBox
from cryptainer.flightbox_utilities_implementation import FlightboxUtilitiesImpl
from cryptainer.payload_encryption import PayloadEncryptionError, PayloadEncryptor

PAYLOAD = b"Byte-like chunks of the MicroPython port" * 5
WRONG_CHUNKS = [("int", 5), ("list", [1, 2, 3]), ("none", None), ("str", "abc")]

with open(keys_path) as keys_file:
    keys = json.load(keys_file)
keystore_uid = UUID(bytes=binascii.unhexlify(keys["keystore_uid"]))
keychain_uid = UUID(bytes=binascii.unhexlify(keys["keychain_uid"]))
keystore_data = {keystore_uid: {keychain_uid: dict(n=int(keys["n"]), e=keys["e"],
                                                   x25519=binascii.unhexlify(keys["x25519"]))}}
flightbox = FlightBox(FlightboxUtilitiesImpl(logger=logging.getLogger("port"), keystore_data=keystore_data))


def observe(function, *args):
    try:
        value = function(*args)
    except Exception as exc:
        return dict(error=type(exc).__name__, message=str(exc),
                    payload_encryption_error=isinstance(exc, PayloadEncryptionError))
    if isinstance(value, tuple):  # Of finalize()
        value = value[0]
    return dict(error=None, ciphertext_length=len(value))


results = []
for cipher_algo in ("AES_CBC", "CHACHA20_POLY1305"):
    cryptoconf = dict(keychain_uid=keychain_uid, payload_cipher_layers=[dict(
        payload_cipher_algo=cipher_algo, payload_ciphertext_signatures=[],
        key_cipher_layers=[dict(key_cipher_algo="ECIES_X25519",
                                key_cipher_trustee=dict(trustee_type="authenticator", keystore_uid=keystore_uid))])])
    cryptainer, secrets = flightbox.generate_cryptainer_base_and_secrets(cryptoconf, cryptainer_metadata=None)
    for chunk_name, chunk in WRONG_CHUNKS:
        for later_call in ("encrypt", "finalize"):
            encryptor = PayloadEncryptor(secrets)
            observations = observe(encryptor.encrypt, chunk)
            later = observe(encryptor.encrypt, b"x") if later_call == "encrypt" else observe(encryptor.finalize)
            results.append(dict(kind="refused", cipher_algo=cipher_algo, chunk=chunk_name, later_call=later_call,
                                observations=observations, later=later))
    # The same symkeys for the three encryptors, to compare their ciphertexts: never done outside tests
    for chunk_type in ("bytes", "bytearray", "memoryview"):
        if chunk_type == "bytes":
            payload = PAYLOAD
        elif chunk_type == "bytearray":
            payload = bytearray(PAYLOAD)
        else:
            payload = memoryview(PAYLOAD)
        encryptor = PayloadEncryptor(secrets)
        # Empty chunks, as b"" and of the chunk type, are no-ops
        empty_chunk_ciphertexts = [bytes(encryptor.encrypt(b"")), bytes(encryptor.encrypt(payload[:0]))]
        ciphertext = encryptor.encrypt(payload[:7]) + encryptor.encrypt(payload[7:])
        last_bytes, payload_macs_list = encryptor.finalize()
        results.append(dict(kind="accepted", cipher_algo=cipher_algo, chunk=chunk_type, cryptainer=cryptainer,
                            empty_chunk_ciphertexts=empty_chunk_ciphertexts,
                            payload_ciphertext=ciphertext + last_bytes, payload_macs_list=payload_macs_list,
                            payload=PAYLOAD))
with open(output_path, "wb") as output_file:
    output_file.write(dump_to_json_bytes(results))
'''


@pytest.mark.parametrize("interpreter", INTERPRETERS)
def test_micropython_payload_encryptor_accepts_byte_strings_only(interpreter, trustee_keys, tmp_path):
    """MPY-PAR-1: a chunk which is not a bytes, bytearray or memoryview (e.g. a length given by mistake) is refused
    with PayloadEncryptionError, which puts the encryptor in its failed state, instead of being encrypted as zero
    bytes or as listed bytes."""
    from conftest import get_error_entries_besides_unauthenticated_payload

    command = get_interpreter_command(interpreter)
    keystore_pool, keystore_data = trustee_keys
    public_key_parameters = keystore_data[KEYSTORE_UID][KEYCHAIN_UID]
    keys = dict(keystore_uid=KEYSTORE_UID.hex, keychain_uid=KEYCHAIN_UID.hex, n=str(public_key_parameters["n"]),
                e=public_key_parameters["e"], x25519=public_key_parameters["x25519"].hex())
    driver_path, keys_path, output_path = tmp_path / "driver.py", tmp_path / "keys.json", tmp_path / "output.json"
    driver_path.write_text(CHUNK_TYPES_DRIVER_SOURCE, encoding="utf8")
    keys_path.write_text(json.dumps(keys), encoding="utf8")
    subprocess.run([*command, str(driver_path), str(MICROPYTHON_DIR), str(keys_path), str(output_path)],
                   check=True, timeout=600)
    results = load_from_json_bytes(output_path.read_bytes())

    accepted_results = [result for result in results if result["kind"] == "accepted"]
    assert [(result["cipher_algo"], result["chunk"]) for result in accepted_results] == [
        (cipher_algo, chunk_type)
        for cipher_algo in ("AES_CBC", "CHACHA20_POLY1305")
        for chunk_type in ("bytes", "bytearray", "memoryview")
    ]
    for cipher_algo in ("AES_CBC", "CHACHA20_POLY1305"):  # The same symkeys and payload give the same ciphertext
        ciphertexts = [result["payload_ciphertext"] for result in accepted_results
                       if result["cipher_algo"] == cipher_algo]
        assert ciphertexts[0] and ciphertexts.count(ciphertexts[0]) == 3, cipher_algo
    for result in accepted_results:
        assert result["empty_chunk_ciphertexts"] == [b"", b""]
        cryptainer = result["cryptainer"]
        port_payload_macs_list = result["payload_macs_list"]
        for payload_cipher_layer, payload_macs in zip(cryptainer["payload_cipher_layers"], port_payload_macs_list):
            payload_cipher_layer["payload_macs"] = payload_macs
        cryptainer["payload_ciphertext_struct"] = dict(
            ciphertext_location="inline", ciphertext_value=result["payload_ciphertext"]
        )
        cryptainer["cryptainer_state"] = "FINISHED"
        check_cryptainer_sanity(cryptainer)
        decrypted_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
        assert not get_error_entries_besides_unauthenticated_payload(operation_report), (  # AES_CBC is unsigned
            operation_report.get_error_entries()
        )
        assert decrypted_payload == result["payload"], (result["cipher_algo"], result["chunk"])

    refused_results = [result for result in results if result["kind"] == "refused"]
    assert len(refused_results) == 2 * 4 * 2
    mismatches = []
    for result in refused_results:
        observations, later = result["observations"], result["later"]
        if not (observations["error"] == "PayloadEncryptionError" and "bytes" in observations["message"]):
            mismatches.append("%s(%s): %s" % (result["cipher_algo"], result["chunk"], observations))
        elif not (later["error"] == "PayloadEncryptionError" and "has failed" in later["message"]):
            mismatches.append("%s(%s) then %s(): %s" % (result["cipher_algo"], result["chunk"], result["later_call"],
                                                          later))
    assert not mismatches, "%d wrong chunks not refused under %s:\n%s" % (
        len(mismatches), interpreter, "\n".join(mismatches))


def test_micropython_random_draws_are_conditioned_and_health_tested(port, monkeypatch):
    import hashlib

    utilities_module = importlib.import_module("cryptainer.flightbox_utilities_implementation")
    samples = [bytes([i]) * 64 for i in range(1, 20)]
    drawn_samples = []

    def _fake_urandom(size):
        assert size == 64
        drawn_samples.append(samples[len(drawn_samples)])
        return drawn_samples[-1]

    monkeypatch.setattr(utilities_module, "_last_random_sample_digest", None)
    monkeypatch.setattr(utilities_module, "os", types.SimpleNamespace(urandom=_fake_urandom))

    def _expected_block(sample):
        return hashlib.sha256(b"WA flightbox random block\x00" + sample).digest()

    # The first draw runs the startup test, then each 32-byte block hashes a fresh sample
    assert utilities_module._get_random_bytes(10) == _expected_block(samples[1])[:10]
    assert len(drawn_samples) == 2
    assert utilities_module._get_random_bytes(33) == (_expected_block(samples[2]) + _expected_block(samples[3]))[:33]
    assert utilities_module._get_random_bytes(64) == _expected_block(samples[4]) + _expected_block(samples[5])
    assert utilities_module._get_random_bytes(0) == b""
    assert len(drawn_samples) == 6

    # A stuck generator, or one returning zeros, fails the health tests, at startup as later on
    for stuck_samples in ([b"\x07" * 64] * 2, [bytes(64)], [b"\x01" * 64, b"\x02" * 64, b"\x02" * 64]):
        monkeypatch.setattr(utilities_module, "_last_random_sample_digest", None)
        stuck_samples_iterator = iter(stuck_samples)
        monkeypatch.setattr(
            utilities_module, "os", types.SimpleNamespace(urandom=lambda size: next(stuck_samples_iterator))
        )
        with pytest.raises(port.RandomnessError, match="repeated or all-zero"):
            for _ in range(2):
                utilities_module._get_random_bytes(16)
    assert issubclass(port.RandomnessError, port.FlightboxError)
    monkeypatch.setattr(utilities_module, "os", types.SimpleNamespace(urandom=lambda size: b"short"))
    with pytest.raises(port.RandomnessError, match="returned 5 bytes"):
        utilities_module._get_random_bytes(16)


def test_micropython_every_random_draw_goes_through_the_conditioned_generator(port, trustee_keys, monkeypatch):
    import os

    keystore_pool, keystore_data = trustee_keys
    utilities_module = importlib.import_module("cryptainer.flightbox_utilities_implementation")
    secret_sharing_module = importlib.import_module("cryptainer.pycryptodome_secret_sharing")
    assert secret_sharing_module.rng is utilities_module._get_random_bytes

    real_urandom = os.urandom
    conditioned_draw_count = []

    def _counting_urandom(size):
        conditioned_draw_count.append(size)
        return real_urandom(size)

    def _forbidden_urandom(size):
        raise AssertionError("Unconditioned random draw of %d bytes" % size)

    monkeypatch.setattr(utilities_module, "os", types.SimpleNamespace(urandom=_counting_urandom))
    monkeypatch.setattr(os, "urandom", _forbidden_urandom)  # Used by hpke_x25519_seal by default
    pkcs1_defaults = importlib.import_module("pkcs1.defaults")  # Draws the OAEP seeds by default
    monkeypatch.setattr(pkcs1_defaults.default_crypto_random, "getrandbits", _forbidden_urandom)

    flightbox = port.FlightBox(_build_utilities(port, keystore_data))
    cryptoconf = dict(
        keychain_uid=KEYCHAIN_UID,
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo="[SHARED_SECRET]",
                        key_shared_secret_threshold=1,
                        key_shared_secret_shards=[
                            dict(key_cipher_layers=[_asymmetric_layer("RSA_OAEP")]),
                            dict(key_cipher_layers=[_asymmetric_layer("ECIES_X25519")]),
                        ],
                    ),
                    dict(key_cipher_algo="AES_CBC", key_cipher_layers=[_asymmetric_layer("RSA_OAEP")]),
                ],
                payload_ciphertext_signatures=[],
            )
        ],
    )
    cryptainer, secrets = flightbox.generate_cryptainer_base_and_secrets(cryptoconf, cryptainer_metadata=None)
    assert conditioned_draw_count  # Without any unconditioned draw

    monkeypatch.undo()
    cryptainer = _finish_cryptainer(cryptainer, secrets, payload=b"payload")
    decrypted_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
    assert decrypted_payload == b"payload", operation_report.get_error_entries()


def test_micropython_demo_uses_an_aead_payload_cipher():
    main_source = (MICROPYTHON_DIR / "main.py").read_text(encoding="utf8")
    payload_cipher_algos = re.findall(r"""payload_cipher_algo\s*=\s*["'](\w+)["']""", main_source)
    assert payload_cipher_algos and all(algo in AEAD_CIPHER_ALGOS for algo in payload_cipher_algos)
