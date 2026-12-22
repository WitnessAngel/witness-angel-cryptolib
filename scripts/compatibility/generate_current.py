#!/usr/bin/env python
# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Add a NEW generation of compatibility fixtures, produced by the in-tree wacryptolib (see compatibility/README.md).

    python scripts/compatibility/generate_current.py classic 2026_current
    python scripts/compatibility/generate_current.py post_quantum 2026_post_quantum
    python scripts/compatibility/generate_current.py edge_cases 2026_edge_cases
    python scripts/compatibility/generate_current.py cbor_pairs 2026_cbor_pairs
    python scripts/compatibility/generate_current.py cbor_key_ciphertexts 2026_cbor_key_ciphertexts
    python scripts/compatibility/generate_current.py flightbox_files 2026_flightbox_files

Missing shared plaintexts are added too. All names of the generation are lowercase, and its document assets end with
the extension of their format ("x.cipherdict.json", "x.crypt.cbor"...); profiles with "document_pairs" write each
document both as an Extended JSON asset and as a WA-CBOR asset. The "flightbox_files" profile writes flightbox files
("x.flightbox"): genuine ones written by the library, and synthesized ones assembled from the items of a genuine one
(amended, cut, inconsistent, damaged or refused files), each with the findings its reading must give. The generation is staged, then committed into the corpus, then fully
checked like the test suite does; it is removed again if any check fails. Existing generations are never touched.
"""

import argparse
import contextlib
import copy
import datetime
import filecmp
import shutil
import struct
import sys
import tempfile
from pathlib import Path
from unittest import mock
from uuid import UUID

import _corpus
from _corpus import corpus

from wacryptolib.authenticator import initialize_authenticator
from wacryptolib.cipher import encrypt_bytestring
from wacryptolib.cryptainer import (
    CRYPTAINER_STATES,
    FLIGHTBOX_FILE_LABEL,
    KEY_CIPHERTEXT_FORMAT_CBOR,
    KEY_CIPHERTEXT_FORMAT_JSON,
    LOCAL_KEYFACTORY_TRUSTEE_MARKER,
    SHARED_SECRET_ALGO_MARKER,
    SIGNATURE_POLICIES,
    CryptainerEncryptionPipeline,
    FlightBox,
    dump_cryptainer_to_filesystem,
    dump_flightbox_document,
    encrypt_payload_and_stream_cryptainer_to_filesystem,
    encrypt_payload_into_cryptainer,
    extract_metadata_from_cryptainer,
    read_flightbox_file,
)
from wacryptolib.exceptions import FlightboxFileError
from wacryptolib.keygen import (
    _serialize_key_object_to_pem_bytestring,
    generate_keypair,
    generate_symkey,
    load_asymmetric_key_from_pem_bytestring,
    SUPPORTED_SYMMETRIC_KEY_ALGOS,
)
from wacryptolib.keystore import FilesystemKeystore, FilesystemKeystorePool, generate_keypair_for_storage
from wacryptolib.operations import import_keystore_from_path
from wacryptolib.signature import sign_message
from wacryptolib.utilities import (
    DocumentFormat,
    WaCborDecodingError,
    convert_to_extjson,
    dump_to_cbor_bytes,
    load_from_cbor_bytes,
)
from wacryptolib.utilities.wacbor import _scan_well_formed_item

# Sizes around AES blocks (16), RSA-OAEP chunks (60), and multi-chunk sizes which are multiples of neither
PLAINTEXT_SIZES = (0, 1, 15, 16, 17, 31, 32, 33, 59, 60, 61, 255, 256, 257, 4099, 65539, 1048579)
MAX_ASYMMETRIC_PLAINTEXT_SIZE = 4099  # Asymmetric vectors stay small (RSA-OAEP chunking is slow and bulky)
SIGNED_PLAINTEXT_SIZE = 257

LOCAL_KEYCHAIN_UID1 = UUID("0c0c0c0c-0000-4000-8000-000000000001")  # Default keychain of all cryptoconfs
LOCAL_KEYCHAIN_UID2 = UUID("0c0c0c0c-0000-4000-8000-000000000002")
LOCAL_KEYCHAIN_UID3 = UUID("0c0c0c0c-0000-4000-8000-000000000003")
LOCAL_KEYCHAIN_UIDS = (LOCAL_KEYCHAIN_UID1, LOCAL_KEYCHAIN_UID2, LOCAL_KEYCHAIN_UID3)

KEYSTORE_PASSPHRASE_HINT = "Dummy compatibility passphrase, see the pool sidecar"

# Private key PEM protections of wacryptolib <= 0.12 (i.e. before commit f4992a1), per key algo
LEGACY_PEM_EXPORT_PARAMS = {
    "RSA_OAEP": dict(pkcs=8, protection="PBKDF2WithHMAC-SHA1AndAES256-CBC"),
    "RSA_PSS": dict(pkcs=8, protection="PBKDF2WithHMAC-SHA1AndAES256-CBC"),
    "DSA_DSS": dict(pkcs8=True, protection="PBKDF2WithHMAC-SHA1AndDES-EDE3-CBC"),
    "ECC_DSS": dict(use_pkcs8=True, protection="PBKDF2WithHMAC-SHA1AndAES128-CBC"),
}


def generate_legacy_protected_keypair_for_storage(key_algo: str, *, keystore, keychain_uid: UUID, passphrase: str):
    """Like generate_keypair_for_storage(), but protecting the private key like wacryptolib <= 0.12 did."""
    keypair = generate_keypair(key_algo=key_algo, serialize=False)
    private_key_pem = keypair["private_key"].export_key(
        format="PEM", passphrase=passphrase, **LEGACY_PEM_EXPORT_PARAMS[key_algo]
    )
    if isinstance(private_key_pem, str):
        private_key_pem = private_key_pem.encode("ascii")
    public_key_pem = _serialize_key_object_to_pem_bytestring(keypair["public_key"], key_algo=key_algo)
    keystore.set_keypair(
        keychain_uid=keychain_uid, key_algo=key_algo, public_key=public_key_pem, private_key=private_key_pem
    )


class AuthenticatorSpec:
    """A dummy authenticator, whose keypairs all share a single keychain UID and passphrase."""

    def __init__(self, name: str, keystore_uid: str, key_algos: tuple, legacy_pem_protection=False):
        self.keystore_owner = "compat-%s" % name
        self.passphrase = "compat-%s-passphrase" % name
        self.keystore_uid = UUID(keystore_uid)
        self.keychain_uid = UUID(keystore_uid[:-4] + "00c1")
        self.key_algos = key_algos
        self.legacy_pem_protection = legacy_pem_protection  # Private keys protected like wacryptolib <= 0.12 did

    @property
    def trustee(self) -> dict:
        return dict(trustee_type="authenticator", keystore_uid=self.keystore_uid, keystore_owner=self.keystore_owner)

    @property
    def trustee_id(self) -> str:
        return "authenticator@%s" % self.keystore_uid

    def key_layer(self, key_cipher_algo: str) -> dict:
        assert key_cipher_algo in self.key_algos, key_cipher_algo
        return dict(key_cipher_algo=key_cipher_algo, key_cipher_trustee=self.trustee, keychain_uid=self.keychain_uid)


def local_key_layer(key_cipher_algo: str, keychain_uid: UUID = None) -> dict:
    layer = dict(key_cipher_algo=key_cipher_algo, key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    if keychain_uid:
        layer["keychain_uid"] = keychain_uid
    return layer


def symmetric_key_layer(key_cipher_algo: str, key_cipher_layers: list) -> dict:
    return dict(key_cipher_algo=key_cipher_algo, key_cipher_layers=key_cipher_layers)


def shared_secret_layer(threshold: int, shards: list) -> dict:
    return dict(
        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
        key_shared_secret_threshold=threshold,
        key_shared_secret_shards=[dict(key_cipher_layers=shard_layers) for shard_layers in shards],
    )


def local_signature(signature_algo: str, digest_algo: str, keychain_uid: UUID = None) -> dict:
    signature = dict(
        payload_digest_algo=digest_algo,
        payload_signature_algo=signature_algo,
        payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
    )
    if keychain_uid:
        signature["keychain_uid"] = keychain_uid
    return signature


def payload_layer(payload_cipher_algo: str, key_cipher_layers: list, signatures=()) -> dict:
    return dict(
        payload_cipher_algo=payload_cipher_algo,
        key_cipher_layers=key_cipher_layers,
        payload_ciphertext_signatures=list(signatures),
    )


def cryptoconf(*payload_layers, plaintext_signatures=None) -> dict:
    conf = dict(keychain_uid=LOCAL_KEYCHAIN_UID1, payload_cipher_layers=list(payload_layers))
    if plaintext_signatures:
        conf["payload_plaintext_signatures"] = plaintext_signatures
    return conf


# PROFILES OF GENERATIONS #

ALICE = AuthenticatorSpec("alice", "a11ce000-0000-4000-8000-000000000001", ("RSA_OAEP", "ECIES_X25519"))
BOB = AuthenticatorSpec("bob", "b0b00000-0000-4000-8000-000000000002", ("RSA_OAEP", "ECIES_X25519"))
CAROL = AuthenticatorSpec("carol", "ca201000-0000-4000-8000-000000000003", ("RSA_OAEP", "ECIES_X25519"))

DAVE = AuthenticatorSpec("dave", "da7e0000-0000-4000-8000-000000000004", ("ML_KEM_768", "ECIES_X25519", "ML_DSA_65"))
ERIN = AuthenticatorSpec("erin", "e1210000-0000-4000-8000-000000000005", ("ML_KEM_768", "ECIES_X25519", "ML_DSA_65"))
FRANK = AuthenticatorSpec("frank", "f2a40000-0000-4000-8000-000000000006", ("ML_KEM_768", "ECIES_X25519", "ML_DSA_65"))


def _shamir_scenarios(authenticators, threshold):
    """All passphrases, exactly-threshold subsets (first and last authenticators), and below-threshold subsets.

    Shards are decrypted in order until the threshold is reached, so only a failing shard BEFORE that point gets
    reported (as a non-fatal asymmetric decryption error).
    """
    names = [authenticator.keystore_owner.replace("compat-", "") for authenticator in authenticators]

    def mapper(subset):
        return {authenticator.trustee_id: [authenticator.passphrase] for authenticator in subset}

    scenarios = [
        dict(
            name="all_passphrases",
            description="Every authenticator passphrase is provided",
            passphrase_mapper=mapper(authenticators),
            expected="success",
        ),
        dict(
            name="threshold_exact_%s" % "_".join(names[:threshold]),
            description="Exactly %d authenticator passphrases, of the first shards (the last shards are not needed)"
            % threshold,
            passphrase_mapper=mapper(authenticators[:threshold]),
            expected="success",
        ),
        dict(
            name="threshold_exact_%s" % "_".join(names[-threshold:]),
            description="Exactly %d authenticator passphrases, of the last shards (the first ones fail)" % threshold,
            passphrase_mapper=mapper(authenticators[-threshold:]),
            expected="success",
            expected_warnings=["ASYMMETRIC_DECRYPTION_ERROR"],
        ),
        dict(
            name="below_threshold_%s" % names[0],
            description="Fewer authenticator passphrases than the threshold of %d" % threshold,
            passphrase_mapper=mapper(authenticators[: threshold - 1]),
            expected="failure",
        ),
        dict(
            name="no_passphrase",
            description="No passphrase at all",
            passphrase_mapper={},
            expected="failure",
        ),
    ]
    return scenarios


NO_PASSPHRASE_SCENARIOS = [
    dict(
        name="local_keys_only",
        description="Only unprotected local keyfactory keys are involved",
        passphrase_mapper={},
        expected="success",
    )
]


def build_classic_profile():
    authenticators = [ALICE, BOB, CAROL]
    cryptoconfs = {
        "01_single_layer": dict(
            level=1,
            description="Single AES_EAX payload layer, its key wrapped with a local RSA_OAEP key",
            cryptoconf=cryptoconf(payload_layer("AES_EAX", [local_key_layer("RSA_OAEP")])),
        ),
        "02_ciphertext_signature": dict(
            level=2,
            description="AES_CBC payload layer with a local RSA_OAEP key layer and a DSA_DSS ciphertext signature",
            cryptoconf=cryptoconf(
                payload_layer("AES_CBC", [local_key_layer("RSA_OAEP")], [local_signature("DSA_DSS", "SHA256")])
            ),
        ),
        "03_multiple_payload_layers": dict(
            level=3,
            description="Three payload layers (AES_EAX, AES_CBC, CHACHA20_POLY1305), with RSA_OAEP and ECIES_X25519 "
            "key layers and an ECC_DSS ciphertext signature",
            cryptoconf=cryptoconf(
                payload_layer("AES_EAX", [local_key_layer("RSA_OAEP")]),
                payload_layer("AES_CBC", [local_key_layer("ECIES_X25519")]),
                payload_layer(
                    "CHACHA20_POLY1305",
                    [local_key_layer("RSA_OAEP", LOCAL_KEYCHAIN_UID2)],
                    [local_signature("ECC_DSS", "SHA512")],
                ),
            ),
        ),
        "04_recursive_key_layers": dict(
            level=4,
            description="Symmetric key layers nested in key layers (AES_EAX, CHACHA20_POLY1305 then AES_CBC), "
            "wrapped by RSA_OAEP and ECIES_X25519 keys of several keychains, with an RSA_PSS ciphertext signature",
            cryptoconf=cryptoconf(
                payload_layer(
                    "AES_CBC",
                    [
                        local_key_layer("RSA_OAEP"),
                        symmetric_key_layer(
                            "AES_EAX",
                            [local_key_layer("RSA_OAEP", LOCAL_KEYCHAIN_UID3), local_key_layer("ECIES_X25519")],
                        ),
                    ],
                ),
                payload_layer(
                    "CHACHA20_POLY1305",
                    [
                        symmetric_key_layer(
                            "CHACHA20_POLY1305",
                            [symmetric_key_layer("AES_CBC", [local_key_layer("RSA_OAEP", LOCAL_KEYCHAIN_UID2)])],
                        )
                    ],
                    [local_signature("RSA_PSS", "SHA3_512")],
                ),
            ),
        ),
        "05_shamir_authenticators": dict(
            level=5,
            description="CHACHA20_POLY1305 payload layer whose key is a 2-of-3 Shamir shared secret over three "
            "passphrase-protected authenticators (RSA_OAEP and ECIES_X25519 keys)",
            cryptoconf=cryptoconf(
                payload_layer(
                    "CHACHA20_POLY1305",
                    [
                        shared_secret_layer(
                            2,
                            [
                                [ALICE.key_layer("RSA_OAEP")],
                                [BOB.key_layer("ECIES_X25519")],
                                [CAROL.key_layer("RSA_OAEP")],
                            ],
                        )
                    ],
                )
            ),
            authenticators=authenticators,
        ),
        "06_signed_multi_trustee": dict(
            level=6,
            description="Plaintext signatures (RSA_PSS, ECC_DSS), two payload layers, a local ECIES_X25519 key "
            "layer plus a 2-of-3 Shamir shared secret over authenticators with nested symmetric and local key "
            "layers, and a DSA_DSS ciphertext signature",
            cryptoconf=cryptoconf(
                payload_layer("AES_EAX", [local_key_layer("RSA_OAEP")]),
                payload_layer(
                    "AES_CBC",
                    [
                        local_key_layer("ECIES_X25519", LOCAL_KEYCHAIN_UID2),
                        shared_secret_layer(
                            2,
                            [
                                [ALICE.key_layer("RSA_OAEP")],
                                [BOB.key_layer("ECIES_X25519"), local_key_layer("RSA_OAEP", LOCAL_KEYCHAIN_UID3)],
                                [symmetric_key_layer("AES_EAX", [CAROL.key_layer("RSA_OAEP")])],
                            ],
                        ),
                    ],
                    [local_signature("DSA_DSS", "SHA512")],
                ),
                plaintext_signatures=[
                    local_signature("RSA_PSS", "SHA256"),
                    local_signature("ECC_DSS", "SHA3_256", LOCAL_KEYCHAIN_UID2),
                ],
            ),
            authenticators=authenticators,
        ),
    }
    invalid_cryptoconfs = {
        "no_payload_cipher_layer": dict(
            description="No payload cipher layer at all",
            cryptoconf=dict(payload_cipher_layers=[]),
        ),
        "no_key_cipher_layer": dict(
            description="A payload cipher layer without any key cipher layer",
            cryptoconf=dict(payload_cipher_layers=[payload_layer("AES_CBC", [])]),
        ),
        "shared_secret_threshold_zero": dict(
            description="A shared secret with a threshold of zero",
            cryptoconf=dict(
                payload_cipher_layers=[
                    payload_layer("AES_CBC", [shared_secret_layer(0, [[local_key_layer("RSA_OAEP")]])])
                ]
            ),
        ),
        "shared_secret_threshold_above_shard_count": dict(
            description="A shared secret whose threshold exceeds its number of shards",
            cryptoconf=dict(
                payload_cipher_layers=[
                    payload_layer(
                        "AES_CBC",
                        [shared_secret_layer(3, [[local_key_layer("RSA_OAEP")], [local_key_layer("RSA_OAEP")]])],
                    )
                ]
            ),
        ),
        "unknown_payload_cipher_algo": dict(
            description="An unknown payload cipher algorithm",
            cryptoconf=dict(payload_cipher_layers=[payload_layer("AES_XYZ", [local_key_layer("RSA_OAEP")])]),
        ),
        "asymmetric_payload_cipher_algo": dict(
            description="An asymmetric algorithm used as payload cipher",
            cryptoconf=dict(payload_cipher_layers=[payload_layer("RSA_OAEP", [local_key_layer("RSA_OAEP")])]),
        ),
        "unknown_trustee_type": dict(
            description="A key cipher trustee of unknown type",
            cryptoconf=dict(
                payload_cipher_layers=[
                    payload_layer(
                        "AES_CBC", [dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=dict(trustee_type="oracle"))]
                    )
                ]
            ),
        ),
    }
    cryptainers = {
        "01_single_layer_empty_payload": dict(
            cryptoconf="01_single_layer", plaintext_size=0, scenarios=NO_PASSPHRASE_SCENARIOS,
            description="Empty payload, inline",
        ),
        "02_signed_inline": dict(
            cryptoconf="02_ciphertext_signature", plaintext_size=33, scenarios=NO_PASSPHRASE_SCENARIOS,
            description="Small payload, inline, with a ciphertext signature",
        ),
        "03_multiple_layers_offloaded_with_metadata": dict(
            cryptoconf="03_multiple_payload_layers", plaintext_size=65539, offloaded=True,
            cryptainer_metadata={"compat_device": "compat-camera-1", "compat_index": 3, "compat_tags": ["a", "b"]},
            scenarios=NO_PASSPHRASE_SCENARIOS,
            description="64 KiB payload through three payload layers, offloaded, with cryptainer metadata",
        ),
        "04_recursive_key_layers_streamed": dict(
            cryptoconf="04_recursive_key_layers", plaintext_size=1048579, streamed=True,
            scenarios=NO_PASSPHRASE_SCENARIOS,
            description="1 MiB payload encrypted by the streaming pipeline (offloaded), with nested key layers",
        ),
        "05_shamir_authenticators": dict(
            cryptoconf="05_shamir_authenticators", plaintext_size=4099,
            scenarios=_shamir_scenarios(authenticators, threshold=2),
            description="Payload protected by a 2-of-3 Shamir shared secret over authenticators, inline",
        ),
        "06_signed_multi_trustee_offloaded": dict(
            cryptoconf="06_signed_multi_trustee", plaintext_size=257, offloaded=True,
            cryptainer_metadata={"compat_device": "compat-recorder-2"},
            scenarios=_shamir_scenarios(authenticators, threshold=2),
            description="Payload with plaintext and ciphertext signatures, local and Shamir authenticator key "
            "layers, offloaded, with cryptainer metadata",
        ),
        "07_corrupted_ciphertext_signature": dict(
            cryptoconf="02_ciphertext_signature", plaintext_size=61, corrupt_ciphertext_signature=True,
            scenarios=[
                dict(
                    name="local_keys_only",
                    description="Decryption succeeds, but the corrupted signature is reported",
                    passphrase_mapper={},
                    expected="success",
                    expected_warnings=["SIGNATURE_ERROR"],
                )
            ],
            description="Inline cryptainer whose ciphertext signature value was corrupted after encryption",
        ),
    }
    return dict(
        pool_name="classic_pool",
        pool_description="Local keyfactory (RSA_OAEP, RSA_PSS, DSA_DSS, ECC_DSS, ECIES_X25519 keys of three "
        "keychains, unprotected) and three imported authenticators with passphrase-protected RSA_OAEP and "
        "ECIES_X25519 keys",
        local_key_algos=("RSA_OAEP", "RSA_PSS", "DSA_DSS", "ECC_DSS", "ECIES_X25519"),
        authenticators=authenticators,
        cipher_algos=("AES_CBC", "AES_EAX", "CHACHA20_POLY1305", "RSA_OAEP", "ECIES_X25519"),
        signature_algos=("RSA_PSS", "DSA_DSS", "ECC_DSS"),
        digest_list_vector=True,
        tampered_signature_algo="RSA_PSS",
        cryptoconfs=cryptoconfs,
        invalid_cryptoconfs=invalid_cryptoconfs,
        cryptainers=cryptainers,
    )


def build_post_quantum_profile():
    authenticators = [DAVE, ERIN, FRANK]
    cryptoconfs = {
        "07_pq_hybrid": dict(
            level=7,
            description="Hybrid classical + post-quantum stack: AES_EAX payload layer whose key is wrapped by local "
            "RSA_OAEP and ML_KEM_768 keys, then by a 2-of-3 Shamir shared secret over authenticators (ML_KEM_768, "
            "ECIES_X25519 + ML_KEM_768, ML_KEM_768), with ML_DSA_65 plaintext and ciphertext signatures",
            cryptoconf=cryptoconf(
                payload_layer(
                    "AES_EAX",
                    [
                        local_key_layer("RSA_OAEP"),
                        local_key_layer("ML_KEM_768"),
                        shared_secret_layer(
                            2,
                            [
                                [DAVE.key_layer("ML_KEM_768")],
                                [ERIN.key_layer("ECIES_X25519"), ERIN.key_layer("ML_KEM_768")],
                                [FRANK.key_layer("ML_KEM_768")],
                            ],
                        ),
                    ],
                    [local_signature("ML_DSA_65", "SHA512")],
                ),
                plaintext_signatures=[local_signature("ML_DSA_65", "SHA3_512", LOCAL_KEYCHAIN_UID2)],
            ),
            authenticators=authenticators,
        ),
    }
    cryptainers = {
        "07_pq_hybrid_shamir_authenticators": dict(
            cryptoconf="07_pq_hybrid", plaintext_size=4099,
            cryptainer_metadata={"compat_device": "compat-pq-camera"},
            scenarios=_shamir_scenarios(authenticators, threshold=2),
            description="Hybrid RSA_OAEP + ML_KEM_768 cryptainer with a Shamir shared secret over post-quantum "
            "authenticators, ML_DSA_65 signatures, inline",
        ),
        "07_pq_hybrid_offloaded": dict(
            cryptoconf="07_pq_hybrid", plaintext_size=65539, offloaded=True,
            scenarios=_shamir_scenarios(authenticators, threshold=2)[:1],
            description="Same hybrid stack with a 64 KiB offloaded payload",
        ),
    }
    return dict(
        pool_name="pq_pool",
        pool_description="Local keyfactory (RSA_OAEP, ECIES_X25519, ML_KEM_768, ML_DSA_65 keys of three keychains, "
        "unprotected) and three imported authenticators with passphrase-protected ML_KEM_768, ECIES_X25519 and "
        "ML_DSA_65 keys",
        local_key_algos=("RSA_OAEP", "ECIES_X25519", "ML_KEM_768", "ML_DSA_65"),
        authenticators=authenticators,
        cipher_algos=("ML_KEM_768",),
        signature_algos=("ML_DSA_65",),
        digest_list_vector=False,
        tampered_signature_algo="ML_DSA_65",
        cryptoconfs=cryptoconfs,
        invalid_cryptoconfs={},
        cryptainers=cryptainers,
    )


GRACE = AuthenticatorSpec(
    "grace", "62ace000-0000-4000-8000-000000000007", ("RSA_OAEP", "RSA_PSS", "DSA_DSS", "ECC_DSS"),
    legacy_pem_protection=True,
)


def build_edge_cases_profile():
    authenticators = [GRACE]
    success_scenario = dict(
        name="all_passphrases",
        description="The authenticator passphrase is provided",
        passphrase_mapper={GRACE.trustee_id: [GRACE.passphrase]},
        expected="success",
    )
    no_passphrase_scenario = dict(
        name="no_passphrase",
        description="The authenticator passphrase is missing",
        passphrase_mapper={},
        expected="failure",
        expected_errors=["ASYMMETRIC_DECRYPTION_ERROR"],
    )
    cryptoconfs = {
        "08_legacy_protected_authenticator": dict(
            level=6,
            description="AES_EAX payload layer whose key is wrapped by a local RSA_OAEP key, then by the RSA_OAEP "
            "key of an authenticator with legacy-protected private keys, with a DSA_DSS ciphertext signature and "
            "an ECC_DSS plaintext signature",
            cryptoconf=cryptoconf(
                payload_layer(
                    "AES_EAX",
                    [local_key_layer("RSA_OAEP"), GRACE.key_layer("RSA_OAEP")],
                    [local_signature("DSA_DSS", "SHA256")],
                ),
                plaintext_signatures=[local_signature("ECC_DSS", "SHA512")],
            ),
            authenticators=authenticators,
        ),
    }
    cryptainers = {
        "08_canonical_extjson": dict(
            cryptoconf="08_legacy_protected_authenticator", plaintext_size=257, canonical=True,
            cryptainer_metadata={"compat_device": "compat-edge-camera"},
            scenarios=[success_scenario, no_passphrase_scenario],
            description="CANONICAL extended JSON combined with the current 'payload_ciphertext_signatures' naming, "
            "inline, with cryptainer metadata",
        ),
        "08_legacy_signature_field_corrupted": dict(
            cryptoconf="08_legacy_protected_authenticator", plaintext_size=61, canonical=True,
            legacy_signature_field=True, corrupt_ciphertext_signature=True,
            scenarios=[
                dict(
                    success_scenario,
                    description="Decryption succeeds, but the corrupted signature of the legacy field is reported",
                    expected_warnings=["SIGNATURE_ERROR"],
                )
            ],
            description="Inline cryptainer using the legacy 'payload_signatures' field, whose ciphertext signature "
            "value was corrupted after encryption",
        ),
        "08_corrupted_payload_tag": dict(
            cryptoconf="08_legacy_protected_authenticator", plaintext_size=61, corrupt_payload_tag=True,
            scenarios=[
                dict(
                    success_scenario,
                    description="All keys are available, but the payload MAC tag check fails",
                    expected="failure",
                    expected_errors=["SYMMETRIC_DECRYPTION_ERROR"],
                )
            ],
            description="Inline cryptainer whose AES_EAX payload MAC tag was corrupted after encryption",
        ),
        "08_digest_list_key_ciphertexts_offloaded": dict(
            cryptoconf="08_legacy_protected_authenticator", plaintext_size=4099, offloaded=True,
            digest_list_key_ciphertexts=True,
            scenarios=[success_scenario, no_passphrase_scenario],
            description="Offloaded cryptainer whose RSA_OAEP key ciphertexts (nested ones included) use the legacy "
            "'digest_list' field name",
        ),
    }
    return dict(
        pool_name="edge_cases_pool",
        pool_description="Local keyfactory (RSA_OAEP, DSA_DSS, ECC_DSS, ECIES_X25519 keys of three keychains, "
        "unprotected) and one imported authenticator whose RSA_OAEP, RSA_PSS, DSA_DSS and ECC_DSS private keys are "
        "protected like wacryptolib <= 0.12 did (DES3 for DSA_DSS)",
        local_key_algos=("RSA_OAEP", "DSA_DSS", "ECC_DSS", "ECIES_X25519"),
        authenticators=authenticators,
        cipher_algos=(),
        signature_algos=(),
        digest_list_vector=False,
        tampered_signature_algo=None,
        tampered_cipherdicts=(("AES_EAX", 61), ("CHACHA20_POLY1305", 61), ("RSA_OAEP", 61), ("ECIES_X25519", 61)),
        cryptoconfs=cryptoconfs,
        invalid_cryptoconfs={},
        cryptainers=cryptainers,
    )


HEIDI = AuthenticatorSpec("heidi", "4e1d1000-0000-4000-8000-000000000008", ("RSA_OAEP", "ECIES_X25519"))


def _cbor_text(text: str) -> bytes:
    """Encoding of a short CBOR text string, for hand-crafted invalid items."""
    encoded_text = text.encode("utf8")
    assert len(encoded_text) < 24, text
    return bytes([0x60 + len(encoded_text)]) + encoded_text


# Hand-crafted items breaking one rule of the WA-CBOR dialect each: rule -> (description, item bytes, decoder message)
INVALID_CBOR_ITEMS = {
    "unsupported_tag": (
        "an epoch-based datetime (tag 1), as written by generic CBOR tools",
        b"\xc1\x1a\x6a\x8f\x3c\x00",
        "Unsupported tag 1",
    ),
    "non_text_key": ("a map with an integer key", b"\xa1\x01" + _cbor_text("one"), "Map key is not a text string"),
    "duplicate_key": (
        "a map with a duplicate key",
        b"\xa2" + _cbor_text("a") + b"\x01" + _cbor_text("a") + b"\x02",
        "Duplicate map key",
    ),
    "extjson_keyword_map": (
        "a single-key map whose key is an Extended JSON keyword ($date)",
        b"\xa1" + _cbor_text("$date") + _cbor_text("2026-01-01T00:00:00Z"),
        "Extended JSON keyword map",
    ),
    "malformed_datetime": (
        "a datetime text (tag 0) with an impossible month",
        b"\xc0" + _cbor_text("2026-13-01T00:00:00Z"),
        "Invalid datetime text",
    ),
}
INVALID_CBOR_PLACEHOLDER = b"WA-CBOR-INJECTED"  # Byte string whose encoding gets replaced by an invalid item


def build_cbor_pairs_profile():
    authenticators = [HEIDI]
    success_scenario = dict(
        name="all_passphrases",
        description="The authenticator passphrase is provided",
        passphrase_mapper={HEIDI.trustee_id: [HEIDI.passphrase]},
        expected="success",
    )
    no_passphrase_scenario = dict(
        name="no_passphrase",
        description="The authenticator passphrase is missing",
        passphrase_mapper={},
        expected="failure",
        expected_errors=["ASYMMETRIC_DECRYPTION_ERROR"],
    )
    cryptoconfs = {
        "01_single_layer": dict(
            level=1,
            description="Single AES_EAX payload layer, its key wrapped with a local RSA_OAEP key",
            cryptoconf=cryptoconf(payload_layer("AES_EAX", [local_key_layer("RSA_OAEP")])),
        ),
        "02_signed_authenticator": dict(
            level=5,
            description="CHACHA20_POLY1305 payload layer whose key is wrapped by a local ECIES_X25519 key, then by "
            "an AES_CBC key layer wrapped by the RSA_OAEP key of an authenticator, with an ECC_DSS ciphertext "
            "signature and an RSA_PSS plaintext signature",
            cryptoconf=cryptoconf(
                payload_layer(
                    "CHACHA20_POLY1305",
                    [local_key_layer("ECIES_X25519"), symmetric_key_layer("AES_CBC", [HEIDI.key_layer("RSA_OAEP")])],
                    [local_signature("ECC_DSS", "SHA256")],
                ),
                plaintext_signatures=[local_signature("RSA_PSS", "SHA3_256", LOCAL_KEYCHAIN_UID2)],
            ),
            authenticators=authenticators,
        ),
    }
    cryptainers = {
        "01_single_layer_inline_with_metadata": dict(
            cryptoconf="01_single_layer", plaintext_size=61, scenarios=NO_PASSPHRASE_SCENARIOS,
            cryptainer_metadata={
                "compat_device": "compat-cbor-camera", "compat_index": 7, "compat_ratio": 0.5, "compat_tags": ["x", "y"]
            },
            description="Small payload, inline, with cryptainer metadata",
        ),
        "02_signed_authenticator_offloaded": dict(
            cryptoconf="02_signed_authenticator", plaintext_size=4099, offloaded=True,
            scenarios=[success_scenario, no_passphrase_scenario],
            description="Payload with plaintext and ciphertext signatures and an authenticator key layer, offloaded",
        ),
    }
    return dict(
        pool_name="cbor_pairs_pool",
        pool_description="Local keyfactory (RSA_OAEP, RSA_PSS, ECC_DSS, ECIES_X25519 keys of three keychains, "
        "unprotected) and one imported authenticator with passphrase-protected RSA_OAEP and ECIES_X25519 keys, "
        "with lowercase key file names",
        local_key_algos=("RSA_OAEP", "RSA_PSS", "ECC_DSS", "ECIES_X25519"),
        authenticators=authenticators,
        document_pairs=True,
        cipher_algos=("AES_EAX", "CHACHA20_POLY1305", "RSA_OAEP"),
        cipherdict_plaintext_sizes=(0, 61, 4099),
        signature_algos=("ECC_DSS", "RSA_PSS"),
        digest_list_vector=False,
        tampered_signature_algo="ECC_DSS",
        tampered_cipherdicts=(("AES_EAX", 61),),
        cryptoconfs=cryptoconfs,
        invalid_cryptoconfs={},
        invalid_cbor_documents=INVALID_CBOR_ITEMS,
        cryptainers=cryptainers,
    )


IVAN = AuthenticatorSpec("ivan", "1fa40000-0000-4000-8000-000000000009", ("RSA_OAEP", "ECIES_X25519"))
JUDY = AuthenticatorSpec("judy", "10d10000-0000-4000-8000-00000000000a", ("RSA_OAEP", "ECIES_X25519"))
KEVIN = AuthenticatorSpec("kevin", "4e710000-0000-4000-8000-00000000000b", ("RSA_OAEP", "ECIES_X25519"))

# Value of the "key_ciphertext_format" option of cryptainer specs, for cryptainers mixing both formats
MIXED_KEY_CIPHERTEXT_FORMATS = "mixed"


class MixedKeyCiphertextFormatsFlightBox(FlightBox):
    """Flightbox core writing the key ciphertexts of the FIRST payload layer in Extended JSON, but those of its
    symmetric key layers and of the other payload layers in WA-CBOR (the library uses one format per cryptainer)."""

    def generate_cryptainer_base_and_secrets(self, *args, **kwargs):
        self._payload_layer_count = 0
        return super().generate_cryptainer_base_and_secrets(*args, **kwargs)

    def _encrypt_payload_symkey(self, *, key_ciphertext_format, **kwargs):
        self._payload_layer_count += 1
        key_ciphertext_format = KEY_CIPHERTEXT_FORMAT_JSON if self._payload_layer_count == 1 else KEY_CIPHERTEXT_FORMAT_CBOR
        super()._encrypt_payload_symkey(key_ciphertext_format=key_ciphertext_format, **kwargs)

    def _encrypt_key_through_single_layer(self, *, key_cipher_layer, key_ciphertext_format, **kwargs):
        if key_cipher_layer["key_cipher_algo"] in SUPPORTED_SYMMETRIC_KEY_ALGOS:
            # Only the chain of the sub-symkey, stored in this layer, is affected
            key_ciphertext_format = KEY_CIPHERTEXT_FORMAT_CBOR
        return super()._encrypt_key_through_single_layer(
            key_cipher_layer=key_cipher_layer, key_ciphertext_format=key_ciphertext_format, **kwargs
        )


def build_cbor_key_ciphertexts_profile():
    authenticators = [IVAN, JUDY, KEVIN]
    metadata_with_datetime_and_float = {
        "compat_device": "compat-cbor-keys-camera",
        "compat_recorded_at": datetime.datetime(2026, 11, 17, 8, 30, 15, 250000, tzinfo=datetime.timezone.utc),
        "compat_exposure": 0.125,
    }
    cryptoconfs = {
        "01_single_layer": dict(
            level=1,
            description="Single AES_CBC payload layer, its key wrapped with a local RSA_OAEP key",
            cryptoconf=cryptoconf(payload_layer("AES_CBC", [local_key_layer("RSA_OAEP")])),
        ),
        "02_shared_secret": dict(
            level=4,
            description="AES_EAX payload layer whose key is wrapped by a local ECIES_X25519 key, then by a 2-of-3 "
            "Shamir shared secret over authenticators (RSA_OAEP, ECIES_X25519, RSA_OAEP)",
            cryptoconf=cryptoconf(
                payload_layer(
                    "AES_EAX",
                    [
                        local_key_layer("ECIES_X25519"),
                        shared_secret_layer(
                            2,
                            [[IVAN.key_layer("RSA_OAEP")], [JUDY.key_layer("ECIES_X25519")], [KEVIN.key_layer("RSA_OAEP")]],
                        ),
                    ],
                )
            ),
            authenticators=authenticators,
        ),
        "03_nested_symmetric": dict(
            level=4,
            description="AES_CBC payload layer whose key is wrapped by an AES_EAX key layer, itself wrapped by a "
            "nested CHACHA20_POLY1305 key layer wrapped by a local ECIES_X25519 key, then a CHACHA20_POLY1305 "
            "payload layer wrapped by a local RSA_OAEP key",
            cryptoconf=cryptoconf(
                payload_layer(
                    "AES_CBC",
                    [
                        symmetric_key_layer(
                            "AES_EAX",
                            [symmetric_key_layer("CHACHA20_POLY1305", [local_key_layer("ECIES_X25519")])],
                        )
                    ],
                ),
                payload_layer("CHACHA20_POLY1305", [local_key_layer("RSA_OAEP", LOCAL_KEYCHAIN_UID2)]),
            ),
        ),
        "04_post_quantum": dict(
            level=3,
            description="AES_EAX payload layer whose key is wrapped by a local ML_KEM_768 key, then by a local "
            "ECIES_X25519 key",
            cryptoconf=cryptoconf(
                payload_layer("AES_EAX", [local_key_layer("ML_KEM_768"), local_key_layer("ECIES_X25519")])
            ),
        ),
        "05_mixable": dict(
            level=4,
            description="AES_CBC payload layer whose key is wrapped by an AES_EAX key layer wrapped by a local "
            "RSA_OAEP key, then by a local ECIES_X25519 key, and a CHACHA20_POLY1305 payload layer wrapped by a "
            "local RSA_OAEP key",
            cryptoconf=cryptoconf(
                payload_layer(
                    "AES_CBC",
                    [symmetric_key_layer("AES_EAX", [local_key_layer("RSA_OAEP")]), local_key_layer("ECIES_X25519")],
                ),
                payload_layer("CHACHA20_POLY1305", [local_key_layer("RSA_OAEP")]),
            ),
        ),
    }
    cryptainers = {
        "01_single_layer_cbor_keys_inline": dict(
            cryptoconf="01_single_layer", plaintext_size=61, key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
            scenarios=NO_PASSPHRASE_SCENARIOS,
            description="WA-CBOR key ciphertexts, small inline payload, without metadata",
        ),
        "01_single_layer_json_keys_inline": dict(
            cryptoconf="01_single_layer", plaintext_size=61, key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_JSON,
            scenarios=NO_PASSPHRASE_SCENARIOS,
            description="Extended JSON key ciphertexts, as a size reference for the previous fixture: same cryptoconf "
            "and payload",
        ),
        "02_shared_secret_cbor_keys_offloaded": dict(
            cryptoconf="02_shared_secret", plaintext_size=4099, offloaded=True,
            key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
            scenarios=_shamir_scenarios(authenticators, threshold=2),
            description="WA-CBOR key ciphertexts with a 2-of-3 Shamir shared secret over authenticators, offloaded",
        ),
        "03_nested_symmetric_cbor_keys_inline": dict(
            cryptoconf="03_nested_symmetric", plaintext_size=257, key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
            scenarios=NO_PASSPHRASE_SCENARIOS, cryptainer_metadata=metadata_with_datetime_and_float,
            description="WA-CBOR key ciphertexts, in two payload layers and nested symmetric key layers, inline, with "
            "cryptainer metadata holding a datetime and a float",
        ),
        "04_post_quantum_cbor_keys_offloaded": dict(
            cryptoconf="04_post_quantum", plaintext_size=65539, offloaded=True,
            key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR, scenarios=NO_PASSPHRASE_SCENARIOS,
            description="WA-CBOR key ciphertexts wrapped by ML_KEM_768 then ECIES_X25519 keys, offloaded",
        ),
        "05_mixed_keys_inline": dict(
            cryptoconf="05_mixable", plaintext_size=33, key_ciphertext_format=MIXED_KEY_CIPHERTEXT_FORMATS,
            scenarios=NO_PASSPHRASE_SCENARIOS,
            description="Key ciphertexts mixing formats: Extended JSON for the first payload layer, WA-CBOR for its "
            "symmetric key layer and for the second payload layer, inline",
        ),
    }
    return dict(
        pool_name="cbor_key_ciphertexts_pool",
        pool_description="Local keyfactory (RSA_OAEP, ECIES_X25519, ML_KEM_768 keys of three keychains, "
        "unprotected) and three imported authenticators with passphrase-protected RSA_OAEP and ECIES_X25519 keys",
        local_key_algos=("RSA_OAEP", "ECIES_X25519", "ML_KEM_768"),
        authenticators=authenticators,
        document_pairs=True,
        cipher_algos=(),
        signature_algos=(),
        digest_list_vector=False,
        tampered_signature_algo=None,
        cryptoconfs=cryptoconfs,
        invalid_cryptoconfs={},
        cryptainers=cryptainers,
    )


LUCY = AuthenticatorSpec("lucy", "1c1c0000-0000-4000-8000-00000000000c", ("RSA_OAEP", "ECIES_X25519"))

FLIGHTBOX_PLAINTEXT_SIZE = 4099
FLIGHTBOX_WRITE_SIZE = 1000  # Size of the plaintext pieces given to the encryption pipeline, hence several chunks


def build_flightbox_files_profile():
    authenticators = [LUCY]
    success_scenario = dict(
        name="all_passphrases",
        description="The authenticator passphrase is provided",
        passphrase_mapper={LUCY.trustee_id: [LUCY.passphrase]},
        expected="success",
    )
    no_passphrase_scenario = dict(
        name="no_passphrase",
        description="The authenticator passphrase is missing",
        passphrase_mapper={},
        expected="failure",
        expected_errors=["ASYMMETRIC_DECRYPTION_ERROR"],
    )
    cryptoconfs = {
        "01_streamed_signed": dict(
            level=5,
            description="AES_CBC payload layer whose key is wrapped by a local RSA_OAEP key, then a "
            "CHACHA20_POLY1305 payload layer whose key is wrapped by a local ECIES_X25519 key, then by the RSA_OAEP "
            "key of an authenticator, with an ECC_DSS ciphertext signature and an RSA_PSS plaintext signature",
            cryptoconf=cryptoconf(
                payload_layer("AES_CBC", [local_key_layer("RSA_OAEP")]),
                payload_layer(
                    "CHACHA20_POLY1305",
                    [local_key_layer("ECIES_X25519"), LUCY.key_layer("RSA_OAEP")],
                    [local_signature("ECC_DSS", "SHA256")],
                ),
                plaintext_signatures=[local_signature("RSA_PSS", "SHA3_256", LOCAL_KEYCHAIN_UID2)],
            ),
            authenticators=authenticators,
        ),
        "02_single_layer": dict(
            level=1,
            description="Single AES_EAX payload layer, its key wrapped with a local RSA_OAEP key",
            cryptoconf=cryptoconf(payload_layer("AES_EAX", [local_key_layer("RSA_OAEP")])),
        ),
        "03_stream_cipher": dict(
            level=1,
            description="Single CHACHA20_POLY1305 payload layer, its key wrapped with a local ECIES_X25519 key",
            cryptoconf=cryptoconf(payload_layer("CHACHA20_POLY1305", [local_key_layer("ECIES_X25519")])),
        ),
    }
    return dict(
        pool_name="flightbox_files_pool",
        pool_description="Local keyfactory (RSA_OAEP, RSA_PSS, ECC_DSS, ECIES_X25519 keys of three keychains, "
        "unprotected) and one imported authenticator with passphrase-protected RSA_OAEP and ECIES_X25519 keys",
        local_key_algos=("RSA_OAEP", "RSA_PSS", "ECC_DSS", "ECIES_X25519"),
        authenticators=authenticators,
        cipher_algos=(),
        signature_algos=(),
        digest_list_vector=False,
        tampered_signature_algo=None,
        cryptoconfs=cryptoconfs,
        invalid_cryptoconfs={},
        cryptainers={},
        flightbox_files=dict(
            recording_metadata={
                "compat_device": "compat-flightbox-camera",
                "compat_index": 12,
                "compat_recorded_at": datetime.datetime(2026, 12, 21, 18, 45, 30, tzinfo=datetime.timezone.utc),
            },
            recording_scenarios=[success_scenario, no_passphrase_scenario],
        ),
    )


PROFILES = dict(
    classic=build_classic_profile,
    post_quantum=build_post_quantum_profile,
    edge_cases=build_edge_cases_profile,
    cbor_pairs=build_cbor_pairs_profile,
    cbor_key_ciphertexts=build_cbor_key_ciphertexts_profile,
    flightbox_files=build_flightbox_files_profile,
)

DOCUMENT_FORMAT_LABELS = {DocumentFormat.JSON: "Extended JSON", DocumentFormat.CBOR: "WA-CBOR"}


def _corrupt_bytes(value: bytes) -> bytes:
    corrupted = bytearray(value)
    corrupted[len(corrupted) // 2] ^= 0xFF
    return bytes(corrupted)


@contextlib.contextmanager
def _legacy_digest_list_rsa_oaep():
    """Make RSA_OAEP encryption output the legacy 'digest_list' field name, like old wacryptolib versions did."""
    from wacryptolib.cipher import CIPHER_ALGOS_REGISTRY

    registry_entry = CIPHER_ALGOS_REGISTRY["RSA_OAEP"]
    encryption_function = registry_entry["encryption_function"]

    def _encrypt_with_digest_list(*args, **kwargs):
        cipherdict = encryption_function(*args, **kwargs)
        return {("digest_list" if key == "ciphertext_chunks" else key): value for key, value in cipherdict.items()}

    with mock.patch.dict(registry_entry, encryption_function=_encrypt_with_digest_list):
        yield


# GENERATION #


class CurrentGenerationBuilder:
    def __init__(self, writer: _corpus.GenerationWriter, profile: dict, work_dir: Path):
        self.writer = writer
        self.profile = profile
        self.work_dir = work_dir
        self.plaintext_writer = _corpus.PlaintextWriter(writer.generation, corpus_dir=writer.corpus_dir)
        self.provenance = _corpus.build_provenance("genuine")
        self.pool_path = writer.get_final_path("keystores", profile["pool_name"])
        self.pool_staging_dir = None
        self.pool_keypairs = {}  # (keystore, keychain_uid, key_algo) -> keypair identifier dict

    def build(self):
        for size in PLAINTEXT_SIZES:
            self.plaintext_writer.ensure_plaintext(size)
        self.build_keystore_pool()
        self.build_cipherdicts()
        self.build_signatures()
        cryptoconf_paths = self.build_cryptoconfs()
        self.build_invalid_cbor_documents()
        self.build_cryptainers(cryptoconf_paths)
        if self.profile.get("flightbox_files"):
            FlightboxFilesBuilder(self, cryptoconf_paths).build()
        self.check_pool_untouched()

    # Keystore pool

    def build_keystore_pool(self):
        profile = self.profile
        self.pool_staging_dir = self.writer.get_staging_dir(self.pool_path)
        keystore_pool = FilesystemKeystorePool(self.pool_staging_dir)

        local_keystore = keystore_pool.get_local_keyfactory()
        for keychain_uid in LOCAL_KEYCHAIN_UIDS:
            for key_algo in profile["local_key_algos"]:
                generate_keypair_for_storage(key_algo, keystore=local_keystore, keychain_uid=keychain_uid)

        authenticators_dir = Path(tempfile.mkdtemp(dir=self.work_dir, prefix="authenticators-"))
        for authenticator in profile["authenticators"]:
            authenticator_dir = authenticators_dir / authenticator.keystore_owner
            with mock.patch("wacryptolib.authenticator.generate_uuid0", return_value=authenticator.keystore_uid):
                initialize_authenticator(
                    authenticator_dir,
                    keystore_owner=authenticator.keystore_owner,
                    keystore_passphrase_hint=KEYSTORE_PASSPHRASE_HINT,
                )
            authenticator_keystore = FilesystemKeystore(authenticator_dir)
            keypair_generator = (
                generate_legacy_protected_keypair_for_storage
                if authenticator.legacy_pem_protection
                else generate_keypair_for_storage
            )
            for key_algo in authenticator.key_algos:
                keypair_generator(
                    key_algo,
                    keystore=authenticator_keystore,
                    keychain_uid=authenticator.keychain_uid,
                    passphrase=authenticator.passphrase,
                )
            import_keystore_from_path(keystore_pool, authenticator_dir, include_private_keys=True)

        local_keypairs = corpus.list_keystore_keypairs(self.pool_staging_dir / "local_keyfactory")
        authenticator_entries = []
        for authenticator in profile["authenticators"]:
            keystore_dir = corpus.get_pool_keystore_dir(self.pool_staging_dir, str(authenticator.keystore_uid))
            authenticator_entries.append(
                dict(
                    keystore_uid=str(authenticator.keystore_uid),
                    keystore_owner=authenticator.keystore_owner,
                    keystore_passphrase_hint=KEYSTORE_PASSPHRASE_HINT,
                    passphrase=authenticator.passphrase,
                    keypairs=corpus.list_keystore_keypairs(keystore_dir),
                )
            )
        all_keypairs = local_keypairs + [kp for entry in authenticator_entries for kp in entry["keypairs"]]
        self.pool_requirements = _corpus.build_requirements(
            [kp["key_algo"] for kp in all_keypairs], [kp["pem_protection"] for kp in all_keypairs]
        )
        self.authenticator_pem_protections = {
            (entry["keystore_uid"], kp["keychain_uid"], kp["key_algo"]): kp["pem_protection"]
            for entry in authenticator_entries
            for kp in entry["keypairs"]
        }
        pool_provenance = self.provenance
        if any(authenticator.legacy_pem_protection for authenticator in profile["authenticators"]):
            pool_provenance = _corpus.build_provenance(
                "synthesized",
                legacy_forms=["des3_protected_private_key"],
                notes="Authenticator private keys exported with the PEM protections of wacryptolib <= 0.12 "
                "(PBKDF2-HMAC-SHA1, with AES-CBC, or DES-EDE3-CBC for DSA_DSS keys)",
            )
        self.writer.write_sidecar(
            self.pool_path,
            fixture_kind="keystore_pool",
            description=profile["pool_description"],
            provenance=pool_provenance,
            requirements=self.pool_requirements,
            local_keyfactory=dict(keypairs=local_keypairs),
            authenticators=authenticator_entries,
        )

    def _load_local_key(self, key_algo: str, private: bool, keychain_uid=LOCAL_KEYCHAIN_UID1):
        keystore = FilesystemKeystore(self.pool_staging_dir / "local_keyfactory")
        getter = keystore.get_private_key if private else keystore.get_public_key
        return load_asymmetric_key_from_pem_bytestring(
            getter(keychain_uid=keychain_uid, key_algo=key_algo), key_algo=key_algo
        )

    def _local_key_ref(self, sidecar_path: Path, key_algo: str, private: bool) -> dict:
        key_ref = dict(
            keystore_pool=_corpus.to_relpath(self.pool_path, sidecar_path),
            keystore="local_keyfactory",
            keychain_uid=str(LOCAL_KEYCHAIN_UID1),
            key_algo=key_algo,
        )
        if private:
            key_ref["passphrase"] = None
        return key_ref

    # Document assets

    def _get_document_asset_paths(self, kind_dirname: str, *parts: str) -> dict:
        """Return the {document format: final path} of the asset(s) of a document, whose name (e.g. "x.cipherdict")
        gets the extension of each format: Extended JSON only, or both formats in profiles with "document_pairs"."""
        final_path = self.writer.get_final_path(kind_dirname, *parts)
        document_formats = [DocumentFormat.JSON]
        if self.profile.get("document_pairs"):
            document_formats.append(DocumentFormat.CBOR)
        return {
            document_format: final_path.with_name(final_path.name + "." + document_format)
            for document_format in document_formats
        }

    def _write_document_sidecars(self, asset_paths: dict, *, description: str, **fields):
        """Write the sidecar of each staged asset of a document; the sidecars of a pair reference each other."""
        for document_format, asset_path in asset_paths.items():
            format_fields = dict(fields, document_format=document_format)
            if document_format != DocumentFormat.JSON:
                format_fields.pop("extjson_flavor", None)  # Only meaningful for Extended JSON assets
            format_description = description
            if len(asset_paths) > 1:
                (equivalent_asset_path,) = [path for path in asset_paths.values() if path != asset_path]
                format_fields["equivalent_asset"] = _corpus.to_relpath(
                    equivalent_asset_path, corpus.get_sidecar_path(asset_path)
                )
                format_description += " (%s asset of an Extended JSON / WA-CBOR pair)" % (
                    DOCUMENT_FORMAT_LABELS[document_format]
                )
            self.writer.write_sidecar(asset_path, description=format_description, **format_fields)

    def _write_document_fixture(self, asset_paths: dict, document, *, canonical=False, **sidecar_fields):
        """Write the asset(s) of a document, in their formats, and their sidecars."""
        for document_format, asset_path in asset_paths.items():
            if document_format == DocumentFormat.CBOR:
                self.writer.write_bytes(asset_path, dump_to_cbor_bytes(document))
            else:
                self.writer.write_extjson_asset(asset_path, document, canonical=canonical)
        self._write_document_sidecars(asset_paths, **sidecar_fields)

    # Cipherdicts and signatures

    def _plaintext_path(self, size: int) -> Path:
        return self.plaintext_writer.get_plaintext_path(size)

    def build_cipherdicts(self):
        from wacryptolib.cipher import SUPPORTED_SYMMETRIC_CIPHER_ALGOS

        plaintext_sizes = self.profile.get("cipherdict_plaintext_sizes", PLAINTEXT_SIZES)
        for cipher_algo in self.profile["cipher_algos"]:
            is_symmetric = cipher_algo in SUPPORTED_SYMMETRIC_CIPHER_ALGOS
            sizes = [size for size in plaintext_sizes if is_symmetric or size <= MAX_ASYMMETRIC_PLAINTEXT_SIZE]
            for size in sizes:
                plaintext_path = self._plaintext_path(size)
                plaintext = plaintext_path.read_bytes()
                asset_paths = self._get_document_asset_paths(
                    "cipherdicts", cipher_algo.lower(), plaintext_path.stem + ".cipherdict"
                )
                asset_path = asset_paths[DocumentFormat.JSON]  # Sidecar relpaths are the same for both formats
                fields = dict(cipher_algo=cipher_algo, plaintext=_corpus.to_relpath(plaintext_path, asset_path))
                if is_symmetric:
                    symkey = generate_symkey(cipher_algo)
                    cipherdict = encrypt_bytestring(plaintext, cipher_algo=cipher_algo, key_dict=symkey)
                    fields.update(direction="bidirectional", symkey={k: v.hex() for k, v in symkey.items()})
                    description = "%s encryption of a %d-byte plaintext, with its symmetric key" % (cipher_algo, size)
                else:
                    public_key = self._load_local_key(cipher_algo, private=False)
                    cipherdict = encrypt_bytestring(plaintext, cipher_algo=cipher_algo, key_dict={"key": public_key})
                    fields.update(
                        direction="decrypt_only",
                        private_key=self._local_key_ref(corpus.get_sidecar_path(asset_path), cipher_algo, True),
                    )
                    description = "%s encryption of a %d-byte plaintext, decryptable with a pool key" % (
                        cipher_algo,
                        size,
                    )
                self._write_document_fixture(
                    asset_paths,
                    cipherdict,
                    fixture_kind="cipherdict",
                    description=description,
                    provenance=self.provenance,
                    requirements=_corpus.build_requirements([cipher_algo]),
                    **fields
                )

        if self.profile["digest_list_vector"]:
            self._build_digest_list_cipherdict(size=257)
        for cipher_algo, size in self.profile.get("tampered_cipherdicts", ()):
            self._build_tampered_cipherdict(cipher_algo, size)

    def _build_tampered_cipherdict(self, cipher_algo: str, size: int):
        from wacryptolib.cipher import SUPPORTED_SYMMETRIC_CIPHER_ALGOS

        plaintext_path = self._plaintext_path(size)
        plaintext = plaintext_path.read_bytes()
        asset_paths = self._get_document_asset_paths(
            "cipherdicts", cipher_algo.lower(), plaintext_path.stem + "_tampered.cipherdict"
        )
        asset_path = asset_paths[DocumentFormat.JSON]
        fields = dict(cipher_algo=cipher_algo, plaintext=_corpus.to_relpath(plaintext_path, asset_path))
        if cipher_algo in SUPPORTED_SYMMETRIC_CIPHER_ALGOS:
            symkey = generate_symkey(cipher_algo)
            cipherdict = encrypt_bytestring(plaintext, cipher_algo=cipher_algo, key_dict=symkey)
            fields.update(symkey={k: v.hex() for k, v in symkey.items()})
        else:
            public_key = self._load_local_key(cipher_algo, private=False)
            cipherdict = encrypt_bytestring(plaintext, cipher_algo=cipher_algo, key_dict={"key": public_key})
            fields.update(private_key=self._local_key_ref(corpus.get_sidecar_path(asset_path), cipher_algo, True))
        if "tag" in cipherdict:
            corrupted_field = "MAC tag"
            cipherdict["tag"] = _corrupt_bytes(cipherdict["tag"])
        elif "ciphertext_chunks" in cipherdict:
            corrupted_field = "first ciphertext chunk"
            cipherdict["ciphertext_chunks"][0] = _corrupt_bytes(cipherdict["ciphertext_chunks"][0])
        else:
            corrupted_field = "ciphertext"
            cipherdict["ciphertext"] = _corrupt_bytes(cipherdict["ciphertext"])
        self._write_document_fixture(
            asset_paths,
            cipherdict,
            fixture_kind="cipherdict",
            description="%s encryption of a %d-byte plaintext, whose %s was corrupted (decryption must be rejected)"
            % (cipher_algo, size, corrupted_field),
            provenance=dict(self.provenance, notes="Cipherdict deliberately corrupted after encryption"),
            requirements=_corpus.build_requirements([cipher_algo]),
            direction="decrypt_only",
            expected_valid=False,
            **fields
        )

    def _build_digest_list_cipherdict(self, size: int):
        cipher_algo = "RSA_OAEP"
        plaintext_path = self._plaintext_path(size)
        public_key = self._load_local_key(cipher_algo, private=False)
        cipherdict = encrypt_bytestring(plaintext_path.read_bytes(), cipher_algo=cipher_algo, key_dict={"key": public_key})
        cipherdict = {("digest_list" if key == "ciphertext_chunks" else key): value for key, value in cipherdict.items()}
        assert "digest_list" in cipherdict, cipherdict.keys()
        asset_paths = self._get_document_asset_paths(
            "cipherdicts", cipher_algo.lower(), plaintext_path.stem + "_digest_list.cipherdict"
        )
        asset_path = asset_paths[DocumentFormat.JSON]
        self._write_document_fixture(
            asset_paths,
            cipherdict,
            fixture_kind="cipherdict",
            description="RSA_OAEP encryption of a %d-byte plaintext, using the legacy 'digest_list' field name" % size,
            provenance=_corpus.build_provenance(
                "synthesized",
                legacy_forms=["rsa_oaep_digest_list_field"],
                notes="RSA_OAEP cipherdict of the in-tree library, with 'ciphertext_chunks' renamed to 'digest_list'",
            ),
            requirements=_corpus.build_requirements([cipher_algo]),
            cipher_algo=cipher_algo,
            plaintext=_corpus.to_relpath(plaintext_path, asset_path),
            direction="decrypt_only",
            private_key=self._local_key_ref(corpus.get_sidecar_path(asset_path), cipher_algo, True),
        )

    def build_signatures(self):
        plaintext_path = self._plaintext_path(SIGNED_PLAINTEXT_SIZE)
        inline_message = b"Witness Angel compatibility message"
        for signature_algo in self.profile["signature_algos"]:
            private_key = self._load_local_key(signature_algo, private=True)
            cases = [
                (plaintext_path.stem, plaintext_path.read_bytes(), dict(message=plaintext_path), True),
                ("inline_message", inline_message, dict(message_hex=inline_message.hex()), True),
            ]
            if signature_algo == self.profile["tampered_signature_algo"]:
                tampered_message = b"Witness Angel compatibility messagE"
                cases.append(("tampered_message", inline_message, dict(message_hex=tampered_message.hex()), False))
            for name, signed_message, message_fields, expected_valid in cases:
                asset_paths = self._get_document_asset_paths("signatures", signature_algo.lower(), name + ".signature")
                asset_path = asset_paths[DocumentFormat.JSON]
                if "message" in message_fields:
                    message_fields = dict(message=_corpus.to_relpath(message_fields["message"], asset_path))
                signature = sign_message(signed_message, signature_algo=signature_algo, private_key=private_key)
                self._write_document_fixture(
                    asset_paths,
                    signature,
                    fixture_kind="signature",
                    description="%s signature of %s%s"
                    % (
                        signature_algo,
                        "a %d-byte plaintext" % SIGNED_PLAINTEXT_SIZE if "message" in message_fields else "a short message",
                        "" if expected_valid else ", checked against an altered message (must NOT verify)",
                    ),
                    provenance=self.provenance,
                    requirements=_corpus.build_requirements([signature_algo]),
                    signature_algo=signature_algo,
                    public_key=self._local_key_ref(corpus.get_sidecar_path(asset_path), signature_algo, False),
                    expected_valid=expected_valid,
                    **message_fields
                )

    # Cryptoconfs and cryptainers

    def _structure_requirements(self, structure, authenticators) -> dict:
        """Requirements of a cryptoconf or cryptainer, with the PEM protections of the private keys it involves."""
        pem_protections = set()
        authenticator_uids = {str(authenticator.keystore_uid) for authenticator in authenticators or ()}
        for node in corpus._walk_data_tree(structure):
            if node.get("trustee_type") == "authenticator":
                assert str(node["keystore_uid"]) in authenticator_uids, node
            trustee = node.get("key_cipher_trustee")
            if isinstance(trustee, dict) and trustee.get("trustee_type") == "authenticator":
                keypair_key = (str(trustee["keystore_uid"]), str(node["keychain_uid"]), node["key_cipher_algo"])
                pem_protections.add(self.authenticator_pem_protections[keypair_key])
        return _corpus.build_requirements(corpus.collect_structure_algorithms(structure), pem_protections)

    @staticmethod
    def _full_passphrase_mapper(authenticators) -> dict:
        return {authenticator.trustee_id: [authenticator.passphrase] for authenticator in authenticators or ()}

    def build_cryptoconfs(self) -> dict:
        from wacryptolib.cryptainer import check_cryptoconf_sanity

        cryptoconf_paths = {}
        for name, spec in self.profile["cryptoconfs"].items():
            check_cryptoconf_sanity(spec["cryptoconf"])
            asset_paths = self._get_document_asset_paths("cryptoconfs", name + ".cryptoconf")
            asset_path = asset_paths[DocumentFormat.JSON]
            self._write_document_fixture(
                asset_paths,
                spec["cryptoconf"],
                fixture_kind="cryptoconf",
                description=spec["description"],
                provenance=self.provenance,
                requirements=self._structure_requirements(spec["cryptoconf"], spec.get("authenticators")),
                expected_valid=True,
                sophistication_level=spec["level"],
                keystore_pool=_corpus.to_relpath(self.pool_path, corpus.get_sidecar_path(asset_path)),
                passphrase_mapper=self._full_passphrase_mapper(spec.get("authenticators")),
                min_library_version="0.12",
            )
            cryptoconf_paths[name] = asset_path

        for name, spec in self.profile["invalid_cryptoconfs"].items():
            asset_paths = self._get_document_asset_paths("cryptoconfs", "invalid", name + ".cryptoconf")
            self._write_document_fixture(
                asset_paths,
                spec["cryptoconf"],
                fixture_kind="cryptoconf",
                description=spec["description"] + " (must be rejected)",
                provenance=self.provenance,
                requirements=_corpus.build_requirements(),
                expected_valid=False,
                sophistication_level=0,
                min_library_version="0.12",
            )
        return cryptoconf_paths

    def build_invalid_cbor_documents(self):
        """Write cryptoconfs whose WA-CBOR encoding breaks one rule of the dialect: the encoding of a placeholder
        value is replaced by a hand-crafted invalid item, which the strict decoder must reject."""
        invalid_cbor_documents = self.profile.get("invalid_cbor_documents")
        if not invalid_cbor_documents:
            return
        base_cryptoconf = next(iter(self.profile["cryptoconfs"].values()))["cryptoconf"]
        valid_bytes = dump_to_cbor_bytes(dict(base_cryptoconf, compat_injected_item=INVALID_CBOR_PLACEHOLDER))
        load_from_cbor_bytes(valid_bytes)  # Only the injected item will be invalid
        placeholder_encoding = bytes([0x40 + len(INVALID_CBOR_PLACEHOLDER)]) + INVALID_CBOR_PLACEHOLDER
        assert valid_bytes.count(placeholder_encoding) == 1, valid_bytes

        for rule, (item_description, invalid_item, expected_message) in invalid_cbor_documents.items():
            invalid_bytes = valid_bytes.replace(placeholder_encoding, invalid_item)
            try:
                load_from_cbor_bytes(invalid_bytes)
            except WaCborDecodingError as exc:
                assert expected_message in str(exc), (rule, exc)
            else:
                raise AssertionError("Invalid WA-CBOR document %r was decoded" % rule)
            asset_path = self.writer.get_final_path("cryptoconfs", "invalid", rule + ".cryptoconf.cbor")
            self.writer.write_bytes(asset_path, invalid_bytes)
            self.writer.write_sidecar(
                asset_path,
                fixture_kind="cryptoconf",
                description="Cryptoconf whose WA-CBOR encoding contains %s (must be rejected by the decoder)"
                % item_description,
                provenance=dict(
                    self.provenance, notes="Hand-crafted invalid WA-CBOR item, in place of the encoding of a value"
                ),
                requirements=_corpus.build_requirements(),
                expected_valid=False,
                sophistication_level=0,
                min_library_version="0.12",
                document_format=DocumentFormat.CBOR,
                expected_decoding_error=rule,
            )

    def _get_pool_copy(self) -> FilesystemKeystorePool:
        copy_dir = Path(tempfile.mkdtemp(dir=self.work_dir, prefix="pool-"))
        shutil.rmtree(copy_dir)
        shutil.copytree(self.pool_staging_dir, copy_dir)
        self._pool_copies = getattr(self, "_pool_copies", []) + [copy_dir]
        return FilesystemKeystorePool(copy_dir)

    def check_pool_untouched(self):
        """Encryptions must not have auto-generated keys, else committed cryptainers would need missing keys."""
        for copy_dir in getattr(self, "_pool_copies", []):
            comparison = filecmp.dircmp(self.pool_staging_dir, copy_dir)
            pending = [comparison]
            while pending:
                current = pending.pop()
                assert not (current.left_only or current.right_only or current.diff_files), (
                    "Keystore pool modified by an encryption: %s %s %s"
                    % (current.left_only, current.right_only, current.diff_files)
                )
                pending.extend(current.subdirs.values())

    def build_cryptainers(self, cryptoconf_paths: dict):
        from wacryptolib.cryptainer import load_cryptainer_from_filesystem

        for name, spec in self.profile["cryptainers"].items():
            cryptoconf_spec = self.profile["cryptoconfs"][spec["cryptoconf"]]
            conf = cryptoconf_spec["cryptoconf"]
            plaintext_path = self._plaintext_path(spec["plaintext_size"])
            plaintext = plaintext_path.read_bytes()
            cryptainer_metadata = spec.get("cryptainer_metadata")
            asset_paths = self._get_document_asset_paths("cryptainers", name + ".crypt")  # E.g. "x.crypt.json"
            asset_path = asset_paths[DocumentFormat.JSON]
            staging_paths = [self.writer.get_staging_path(path) for path in asset_paths.values()]
            staging_path = staging_paths[0]
            staging_path.parent.mkdir(parents=True, exist_ok=True)
            offloaded = spec.get("offloaded", False) or spec.get("streamed", False)
            key_ciphertext_format = spec.get("key_ciphertext_format")  # Recorded in sidecars, if given

            if spec.get("streamed"):
                assert len(staging_paths) == 1, "Streamed cryptainers are written in Extended JSON only"
                assert key_ciphertext_format != MIXED_KEY_CIPHERTEXT_FORMATS, "Mixed cryptainers are not streamed"
                encrypt_payload_and_stream_cryptainer_to_filesystem(
                    plaintext,
                    cryptainer_filepath=staging_path,
                    cryptoconf=conf,
                    cryptainer_metadata=cryptainer_metadata,
                    keystore_pool=self._get_pool_copy(),
                    key_ciphertext_format=key_ciphertext_format or KEY_CIPHERTEXT_FORMAT_JSON,
                )
                leftovers = sorted(
                    p.name for p in staging_path.parent.iterdir() if p.name.startswith(staging_path.name)
                )
                assert leftovers == [staging_path.name, staging_path.name + ".payload"], leftovers
            else:
                digest_list_context = (
                    _legacy_digest_list_rsa_oaep() if spec.get("digest_list_key_ciphertexts") else contextlib.nullcontext()
                )
                encryption_kwargs = {}
                if key_ciphertext_format == MIXED_KEY_CIPHERTEXT_FORMATS:
                    flightbox_context = mock.patch(
                        "wacryptolib.cryptainer._encryptor.FlightBox", MixedKeyCiphertextFormatsFlightBox
                    )
                else:
                    flightbox_context = contextlib.nullcontext()
                    if key_ciphertext_format:
                        encryption_kwargs["key_ciphertext_format"] = key_ciphertext_format
                with digest_list_context, flightbox_context:
                    cryptainer = encrypt_payload_into_cryptainer(
                        plaintext,
                        cryptoconf=conf,
                        cryptainer_metadata=cryptainer_metadata,
                        keystore_pool=self._get_pool_copy(),
                        **encryption_kwargs
                    )
                cryptainer = copy.deepcopy(cryptainer)
                if spec.get("digest_list_key_ciphertexts"):
                    assert b'"digest_list"' in cryptainer["payload_cipher_layers"][0]["key_ciphertext"]
                if spec.get("corrupt_ciphertext_signature"):
                    signature_struct = cryptainer["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0][
                        "payload_signature_struct"
                    ]
                    signature_struct["signature_value"] = _corrupt_bytes(signature_struct["signature_value"])
                if spec.get("corrupt_payload_tag"):
                    payload_macs = cryptainer["payload_cipher_layers"][0]["payload_macs"]
                    payload_macs["tag"] = _corrupt_bytes(payload_macs["tag"])
                if spec.get("legacy_signature_field"):
                    for payload_cipher_layer in cryptainer["payload_cipher_layers"]:
                        payload_cipher_layer["payload_signatures"] = payload_cipher_layer.pop(
                            "payload_ciphertext_signatures"
                        )
                if spec.get("canonical"):
                    assert not offloaded and len(staging_paths) == 1, "Canonical cryptainers are written inline, alone"
                    self.writer.write_extjson_asset(asset_path, cryptainer, canonical=True)
                else:
                    for format_staging_path in staging_paths:  # The library picks the format from the extension
                        dump_cryptainer_to_filesystem(
                            format_staging_path, copy.deepcopy(cryptainer), offload_payload_ciphertext=offloaded
                        )

            for format_staging_path in staging_paths:
                load_cryptainer_from_filesystem(format_staging_path)  # Sanity check of the dumped files
            legacy_forms = [
                legacy_form
                for option, legacy_form in [
                    ("canonical", "canonical_extjson"),
                    ("legacy_signature_field", "payload_signatures_field"),
                    ("digest_list_key_ciphertexts", "rsa_oaep_digest_list_field"),
                ]
                if spec.get(option)
            ]
            if key_ciphertext_format == MIXED_KEY_CIPHERTEXT_FORMATS:
                legacy_forms.append("mixed_key_ciphertext_formats")  # The library writes one format per cryptainer
            corruptions = [
                corruption
                for option, corruption in [
                    ("corrupt_ciphertext_signature", "Ciphertext signature value"),
                    ("corrupt_payload_tag", "Payload MAC tag"),
                ]
                if spec.get(option)
            ]
            notes = ("%s deliberately corrupted after encryption" % " and ".join(corruptions)) if corruptions else None
            if legacy_forms:
                provenance = _corpus.build_provenance("synthesized", legacy_forms=legacy_forms, notes=notes)
            else:
                provenance = dict(self.provenance, notes=notes) if notes else self.provenance
            fields = dict(
                plaintext=_corpus.to_relpath(plaintext_path, asset_path),
                keystore_pool=_corpus.to_relpath(self.pool_path, asset_path),
                cryptoconf=_corpus.to_relpath(cryptoconf_paths[spec["cryptoconf"]], asset_path),
                # Plain JSON sidecars record metadata in its relaxed Extended JSON form (e.g. {"$date": ...})
                cryptainer_metadata=convert_to_extjson(cryptainer_metadata),
                extjson_flavor="canonical" if spec.get("canonical") else "relaxed",
                payload_offloaded=offloaded,
                decryption_scenarios=spec["scenarios"],
            )
            if key_ciphertext_format:
                fields["key_ciphertext_format"] = key_ciphertext_format
            self._write_document_sidecars(
                asset_paths,
                fixture_kind="cryptainer",
                description=spec["description"],
                provenance=provenance,
                requirements=self._structure_requirements(conf, cryptoconf_spec.get("authenticators")),
                **fields
            )


# FLIGHTBOX FILES #

FLIGHTBOX_UNFINISHED_MESSAGE = "is unfinished, although its file has a final name"  # Fragment of the reader finding


def split_flightbox_file_items(file_bytes: bytes) -> list:
    """Return the items (documents and chunks) following the label of a well-formed flightbox file, as bytes."""
    assert file_bytes.startswith(FLIGHTBOX_FILE_LABEL), file_bytes[: len(FLIGHTBOX_FILE_LABEL)]
    items = []
    offset = len(FLIGHTBOX_FILE_LABEL)
    while offset < len(file_bytes):
        end = _scan_well_formed_item(file_bytes, offset)
        items.append(file_bytes[offset:end])
        offset = end
    return items


def is_flightbox_chunk(item: bytes) -> bool:
    return item[0] >> 5 == 2  # CBOR byte string, whereas documents are CBOR maps


def get_flightbox_chunk_content(chunk: bytes) -> bytes:
    """Content of a chunk of a flightbox file (a definite-length CBOR byte string), without its header."""
    additional_info = chunk[0] & 0x1F
    header_size = 1 if additional_info < 24 else 1 + (1 << (additional_info - 24))
    return chunk[header_size:]


class FlightboxFilesBuilder:
    """Write the flightbox files of a generation, with their sidecars.

    Genuine files are written by the library: a recording streamed by the encryption pipeline in several chunks,
    with signatures and metadata; a file written in one call, with its two-file WA-CBOR equivalent; a streamed
    empty payload. Synthesized files are assembled from the items (head, chunks, tail) of the recording: amended,
    cut, inconsistent, damaged and refused files. The findings, state and ciphertext size which their reading must
    give are computed here from their items, independently of the reader, and then checked against it."""

    def __init__(self, generation_builder: CurrentGenerationBuilder, cryptoconf_paths: dict):
        self.generation_builder = generation_builder
        self.writer = generation_builder.writer
        self.profile = generation_builder.profile
        self.settings = self.profile["flightbox_files"]
        self.cryptoconf_paths = cryptoconf_paths
        self.work_dir = generation_builder.work_dir

    def build(self):
        recording_items = self.build_streamed_recording()
        self.build_one_call_pair()
        self.build_streamed_empty_payload()
        self.build_synthesized_files(recording_items)

    def _get_plaintext(self, size: int) -> bytes:
        return self.generation_builder._plaintext_path(size).read_bytes()

    def _stream_into_flightbox_file(self, cryptoconf_name: str, plaintext: bytes, cryptainer_metadata) -> bytes:
        """Encrypt a plaintext with the encryption pipeline into a flightbox file, in pieces of FLIGHTBOX_WRITE_SIZE
        bytes like a recording does, and return the bytes of this file."""
        output_dir = Path(tempfile.mkdtemp(dir=self.work_dir, prefix="flightbox-"))
        output_path = output_dir / "recording.flightbox"
        pipeline = CryptainerEncryptionPipeline(
            output_path,
            cryptoconf=self.profile["cryptoconfs"][cryptoconf_name]["cryptoconf"],
            cryptainer_metadata=cryptainer_metadata,
            signature_policy=SIGNATURE_POLICIES.REQUIRE_SIGNING,
            keystore_pool=self.generation_builder._get_pool_copy(),
            key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
        )
        for start in range(0, len(plaintext), FLIGHTBOX_WRITE_SIZE):
            pipeline.encrypt_chunk(plaintext[start : start + FLIGHTBOX_WRITE_SIZE])
        pipeline.finalize_cryptainer()
        assert [path.name for path in output_dir.iterdir()] == [output_path.name]  # No payload file
        return output_path.read_bytes()

    def _write_fixture(
        self,
        name: str,
        file_bytes: bytes,
        *,
        cryptoconf_name: str,
        plaintext_size: int,
        description: str,
        provenance: dict,
        expected_state=CRYPTAINER_STATES.FINISHED,
        expected_findings=(),
        expected_ciphertext_size=None,
        expected_rejection=None,
        scenarios=None,
        equivalent_asset_path=None,
    ):
        """Write a flightbox file and its sidecar, after checking that the reader of the library gives the expected
        findings (criticity, offset, message fragment), state and ciphertext size, or refuses the file."""
        asset_path = self.writer.get_final_path("cryptainers", name + corpus.FLIGHTBOX_FILE_SUFFIX)
        self.writer.write_bytes(asset_path, file_bytes)
        staging_path = self.writer.get_staging_path(asset_path)
        cryptoconf_spec = self.profile["cryptoconfs"][cryptoconf_name]
        fields = dict(
            plaintext=_corpus.to_relpath(self.generation_builder._plaintext_path(plaintext_size), asset_path),
            keystore_pool=_corpus.to_relpath(self.generation_builder.pool_path, asset_path),
            cryptoconf=_corpus.to_relpath(self.cryptoconf_paths[cryptoconf_name], asset_path),
        )
        if expected_rejection:
            try:
                read_flightbox_file(staging_path)
            except FlightboxFileError as exc:
                assert expected_rejection in str(exc), (name, str(exc))
            else:
                raise AssertionError("Flightbox file %s was not refused" % name)
            fields.update(
                document_format=corpus.FLIGHTBOX_DOCUMENT_FORMAT,
                payload_offloaded=False,
                expected_rejection=expected_rejection,
            )
        else:
            expected_load_findings = [
                dict(criticity=criticity, offset=offset, message=message)
                for criticity, offset, message in expected_findings
            ]
            content = read_flightbox_file(staging_path)
            corpus.check_flightbox_findings(content.findings, expected_load_findings, name)
            assert content.cryptainer["cryptainer_state"] == expected_state, name
            assert content.ciphertext_size == expected_ciphertext_size, (name, content.ciphertext_size)
            fields.update(
                # Plain JSON sidecars record metadata in its relaxed Extended JSON form (e.g. {"$date": ...})
                cryptainer_metadata=convert_to_extjson(extract_metadata_from_cryptainer(content.cryptainer)),
                key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
                document_format=corpus.FLIGHTBOX_DOCUMENT_FORMAT,
                payload_offloaded=False,
                expected_state=expected_state,
                expected_load_findings=expected_load_findings,
                expected_ciphertext_size=expected_ciphertext_size,
            )
            if scenarios:  # None for unfinished files, which can't be decrypted
                fields["decryption_scenarios"] = scenarios
        if equivalent_asset_path:
            fields["equivalent_asset"] = _corpus.to_relpath(equivalent_asset_path, asset_path)
        self.writer.write_sidecar(
            asset_path,
            fixture_kind="cryptainer",
            description=description,
            provenance=provenance,
            requirements=self.generation_builder._structure_requirements(
                cryptoconf_spec["cryptoconf"], cryptoconf_spec.get("authenticators")
            ),
            **fields
        )
        return asset_path

    # Genuine files

    def build_streamed_recording(self) -> list:
        """Write the recording, and return its items: head, chunks (several), tail."""
        file_bytes = self._stream_into_flightbox_file(
            "01_streamed_signed",
            self._get_plaintext(FLIGHTBOX_PLAINTEXT_SIZE),
            cryptainer_metadata=self.settings["recording_metadata"],
        )
        items = split_flightbox_file_items(file_bytes)
        head, *chunks, tail = items
        assert not is_flightbox_chunk(head) and not is_flightbox_chunk(tail), "Documents expected around chunks"
        assert len(chunks) >= 3 and all(is_flightbox_chunk(chunk) for chunk in chunks), len(chunks)
        self._write_fixture(
            "01_streamed_signed_with_metadata",
            file_bytes,
            cryptoconf_name="01_streamed_signed",
            plaintext_size=FLIGHTBOX_PLAINTEXT_SIZE,
            description="Recording streamed by the encryption pipeline in pieces of %d bytes, hence %d chunks, "
            "through two payload layers, with ciphertext and plaintext signatures, an authenticator key layer and "
            "cryptainer metadata" % (FLIGHTBOX_WRITE_SIZE, len(chunks)),
            provenance=self.generation_builder.provenance,
            expected_ciphertext_size=sum(len(get_flightbox_chunk_content(chunk)) for chunk in chunks),
            scenarios=self.settings["recording_scenarios"],
        )
        return items

    def build_one_call_pair(self):
        """Write a cryptainer encrypted in one call both as a flightbox file and as a two-file WA-CBOR cryptainer,
        with the filesystem writer of the library."""
        name, cryptoconf_name = "02_one_call", "02_single_layer"
        cryptoconf_spec = self.profile["cryptoconfs"][cryptoconf_name]
        cryptainer = encrypt_payload_into_cryptainer(
            self._get_plaintext(FLIGHTBOX_PLAINTEXT_SIZE),
            cryptoconf=cryptoconf_spec["cryptoconf"],
            cryptainer_metadata=None,
            keystore_pool=self.generation_builder._get_pool_copy(),
            key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
        )
        flightbox_path = self.writer.get_final_path("cryptainers", name + corpus.FLIGHTBOX_FILE_SUFFIX)
        pair_path = self.writer.get_final_path("cryptainers", name + ".crypt.cbor")

        output_path = Path(tempfile.mkdtemp(dir=self.work_dir, prefix="flightbox-")) / flightbox_path.name
        dump_cryptainer_to_filesystem(output_path, copy.deepcopy(cryptainer))
        self._write_fixture(
            name,
            output_path.read_bytes(),
            cryptoconf_name=cryptoconf_name,
            plaintext_size=FLIGHTBOX_PLAINTEXT_SIZE,
            description="Cryptainer encrypted in one call, written by the filesystem writer of the library (head, "
            "one chunk, tail) (flightbox asset of a flightbox / two-file WA-CBOR pair)",
            provenance=self.generation_builder.provenance,
            expected_ciphertext_size=len(cryptainer["payload_ciphertext_struct"]["ciphertext_value"]),
            scenarios=NO_PASSPHRASE_SCENARIOS,
            equivalent_asset_path=pair_path,
        )

        pair_staging_path = self.writer.get_staging_path(pair_path)
        dump_cryptainer_to_filesystem(pair_staging_path, copy.deepcopy(cryptainer), offload_payload_ciphertext=True)
        self.writer.write_sidecar(
            pair_path,
            fixture_kind="cryptainer",
            description="Same cryptainer, written by the filesystem writer of the library as a WA-CBOR cryptainer "
            "with its offloaded payload (two-file WA-CBOR asset of a flightbox / two-file WA-CBOR pair)",
            provenance=self.generation_builder.provenance,
            requirements=self.generation_builder._structure_requirements(cryptoconf_spec["cryptoconf"], None),
            plaintext=_corpus.to_relpath(self.generation_builder._plaintext_path(FLIGHTBOX_PLAINTEXT_SIZE), pair_path),
            keystore_pool=_corpus.to_relpath(self.generation_builder.pool_path, pair_path),
            cryptoconf=_corpus.to_relpath(self.cryptoconf_paths[cryptoconf_name], pair_path),
            cryptainer_metadata=None,
            key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
            document_format=DocumentFormat.CBOR,
            payload_offloaded=True,
            equivalent_asset=_corpus.to_relpath(flightbox_path, pair_path),
            decryption_scenarios=NO_PASSPHRASE_SCENARIOS,
        )

    def build_streamed_empty_payload(self):
        file_bytes = self._stream_into_flightbox_file("03_stream_cipher", b"", cryptainer_metadata=None)
        items = split_flightbox_file_items(file_bytes)
        assert len(items) == 2 and not any(is_flightbox_chunk(item) for item in items), "Chunks of an empty payload"
        self._write_fixture(
            "03_empty_payload_stream_cipher",
            file_bytes,
            cryptoconf_name="03_stream_cipher",
            plaintext_size=0,
            description="Empty payload streamed by the encryption pipeline through a stream cipher, hence a head "
            "and a tail without any chunk",
            provenance=self.generation_builder.provenance,
            expected_ciphertext_size=0,
            scenarios=NO_PASSPHRASE_SCENARIOS,
        )

    # Synthesized files

    def build_synthesized_files(self, recording_items: list):
        warning, error = "WARNING", "ERROR"
        label = FLIGHTBOX_FILE_LABEL
        head, *chunks, tail = recording_items
        head_offset = len(label)
        chunks_bytes = b"".join(chunks)
        tail_offset = head_offset + len(head) + len(chunks_bytes)
        recording_prefix = label + head + chunks_bytes  # Up to the tail
        recording = recording_prefix + tail
        chunk_contents = [get_flightbox_chunk_content(chunk) for chunk in chunks]
        ciphertext_size = sum(len(content) for content in chunk_contents)
        tail_document = load_from_cbor_bytes(tail)
        assert dump_flightbox_document(tail_document) == tail  # Synthesized documents are encoded like genuine ones
        assert tail_document["cryptainer_state"] == CRYPTAINER_STATES.FINISHED

        recording_scenarios = self.settings["recording_scenarios"]
        success_scenario = recording_scenarios[0]
        assert success_scenario["expected"] == "success", success_scenario

        def _unfinished(offset):
            return (warning, offset, FLIGHTBOX_UNFINISHED_MESSAGE)

        def _write(name, file_bytes, legacy_forms, notes, **kwargs):
            kwargs.setdefault("expected_ciphertext_size", None if kwargs.get("expected_rejection") else ciphertext_size)
            self._write_fixture(
                name,
                file_bytes,
                cryptoconf_name="01_streamed_signed",
                plaintext_size=FLIGHTBOX_PLAINTEXT_SIZE,
                provenance=_corpus.build_provenance("synthesized", legacy_forms=legacy_forms, notes=notes),
                **kwargs
            )

        # Amended file: an earlier tail without the plaintext signature, then the tail adding it
        earlier_tail_document = copy.deepcopy(tail_document)
        del earlier_tail_document["payload_plaintext_signatures"][0]["payload_signature_struct"]
        _write(
            "04_amended_signature_added",
            recording_prefix + dump_flightbox_document(earlier_tail_document) + tail,
            ["flightbox_amendment"],
            "Items of the 01 recording, whose tail is preceded by a copy without the signature struct of its plaintext "
            "signature, so that the tail is an amendment adding this signature",
            description="Amended recording: a first tail without the plaintext signature, then an amendment adding "
            "it, so the amendment is the cryptainer loaded, without any finding",
            scenarios=recording_scenarios,
        )

        # Unfinished files, cut in a chunk and in the tail
        cut_chunk, cut_content = chunks[1], chunk_contents[1]
        cut_chunk_offset = head_offset + len(head) + len(chunks[0])
        kept_size = len(cut_content) // 2
        _write(
            "05_unfinished_cut_in_chunk",
            label + head + chunks[0] + cut_chunk[: len(cut_chunk) - len(cut_content) + kept_size],
            ["flightbox_cut_item"],
            "Items of the 01 recording, up to the middle of the content of its second chunk",
            description="Interrupted recording, cut in the content of its second chunk: unfinished cryptainer of the "
            "head, with the ciphertext present (not decryptable)",
            expected_state=CRYPTAINER_STATES.STARTED,
            expected_findings=[
                _unfinished(head_offset),
                (
                    warning,
                    cut_chunk_offset,
                    "Incomplete chunk at offset %d, %d of its %d bytes present"
                    % (cut_chunk_offset, kept_size, len(cut_content)),
                ),
            ],
            expected_ciphertext_size=len(chunk_contents[0]) + kept_size,
        )
        _write(
            "06_unfinished_cut_in_tail",
            recording_prefix + tail[: len(tail) // 2],
            ["flightbox_cut_item"],
            "Items of the 01 recording, up to the middle of its tail",
            description="Interrupted recording, cut in its tail: unfinished cryptainer of the head, with all the "
            "ciphertext (not decryptable)",
            expected_state=CRYPTAINER_STATES.STARTED,
            expected_findings=[
                _unfinished(head_offset),
                (warning, tail_offset, "Incomplete document at offset %d" % tail_offset),
            ],
        )

        # Inconsistent files
        renamed_device_document = copy.deepcopy(tail_document)
        renamed_device_document["cryptainer_metadata"]["compat_device"] = "compat-flightbox-camera-renamed"
        _write(
            "07_inconsistent_tail_metadata",
            recording_prefix + dump_flightbox_document(renamed_device_document),
            ["flightbox_inconsistent_documents"],
            "Items of the 01 recording, whose tail has another value of the compat_device metadata than the head",
            description="Recording whose tail has other cryptainer metadata than its head: the tail is loaded, with "
            "an error finding, and decrypted, its metadata differing from the copy protected by the key layers",
            expected_findings=[
                (
                    error,
                    tail_offset,
                    "Document at offset %d differs from the document at offset %d, at "
                    "cryptainer_metadata.compat_device" % (tail_offset, head_offset),
                )
            ],
            scenarios=[
                dict(
                    success_scenario,
                    description="Decryption succeeds, with the inconsistency and the metadata mismatch reported",
                    expected_warnings=["FLIGHTBOX_FILE_ERROR", "METADATA_INTEGRITY_ERROR"],
                )
            ],
        )

        other_cryptainer = encrypt_payload_into_cryptainer(
            self._get_plaintext(FLIGHTBOX_PLAINTEXT_SIZE),
            cryptoconf=self.profile["cryptoconfs"]["01_streamed_signed"]["cryptoconf"],
            cryptainer_metadata=self.settings["recording_metadata"],
            keystore_pool=self.generation_builder._get_pool_copy(),
            key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_CBOR,
        )
        other_key_document = copy.deepcopy(tail_document)
        other_key_ciphertext = other_cryptainer["payload_cipher_layers"][1]["key_ciphertext"]
        assert other_key_ciphertext != other_key_document["payload_cipher_layers"][1]["key_ciphertext"]
        other_key_document["payload_cipher_layers"][1]["key_ciphertext"] = other_key_ciphertext
        _write(
            "08_inconsistent_tail_key_ciphertext",
            recording_prefix + dump_flightbox_document(other_key_document),
            ["flightbox_inconsistent_documents"],
            "Items of the 01 recording, whose tail has, in its second payload layer, the key ciphertext of another "
            "encryption with the same cryptoconf",
            description="Recording whose tail has another key ciphertext than its head: the tail is loaded, with an "
            "error finding, and its decryption fails at the MAC tag check of the payload layer of this key",
            expected_findings=[
                (
                    error,
                    tail_offset,
                    "Document at offset %d differs from the document at offset %d, at "
                    "payload_cipher_layers[1].key_ciphertext" % (tail_offset, head_offset),
                )
            ],
            scenarios=[
                dict(
                    success_scenario,
                    description="All keys are available, but the key of the tail doesn't decrypt the ciphertext",
                    expected="failure",
                    expected_errors=["FLIGHTBOX_FILE_ERROR", "SYMMETRIC_DECRYPTION_ERROR"],
                )
            ],
        )

        replacing_document = copy.deepcopy(tail_document)
        signature_struct = replacing_document["payload_cipher_layers"][1]["payload_ciphertext_signatures"][0][
            "payload_signature_struct"
        ]
        signature_struct["signature_value"] = _corrupt_bytes(signature_struct["signature_value"])
        amendment_offset = tail_offset + len(tail)
        _write(
            "09_inconsistent_amendment_replacing_signature",
            recording + dump_flightbox_document(replacing_document),
            ["flightbox_amendment", "flightbox_inconsistent_documents"],
            "Items of the 01 recording, followed by an amendment copying its tail, but with a corrupted signature "
            "value of its ciphertext signature",
            description="Recording with an amendment replacing a ciphertext signature (by a corrupted one): the "
            "amendment is loaded, with an error finding, and decrypted, its signature failing",
            expected_findings=[
                (
                    error,
                    amendment_offset,
                    "Document at offset %d replaces payload_cipher_layers[1].payload_ciphertext_signatures[0]."
                    "payload_signature_struct, present in the document at offset %d" % (amendment_offset, tail_offset),
                )
            ],
            scenarios=[
                dict(
                    success_scenario,
                    description="Decryption succeeds, with the inconsistency and the corrupted signature reported",
                    expected_warnings=["FLIGHTBOX_FILE_ERROR", "SIGNATURE_ERROR"],
                )
            ],
        )

        _write(
            "10_inconsistent_two_started_documents",
            recording_prefix + head,
            ["flightbox_inconsistent_documents"],
            "Items of the 01 recording, whose tail is replaced by a copy of its head",
            description="Recording whose second document is a STARTED one, a copy of the head: this second document "
            "is loaded, unfinished, with an error finding (not decryptable)",
            expected_state=CRYPTAINER_STATES.STARTED,
            expected_findings=[
                (
                    error,
                    tail_offset,
                    "Document at offset %d has cryptainer_state 'STARTED' instead of 'FINISHED'" % tail_offset,
                ),
                _unfinished(tail_offset),
            ],
        )

        # Damaged files
        garbage = bytes(16)
        _write(
            "11_damaged_garbage_after_chunks",
            recording_prefix + garbage + tail,
            ["flightbox_invalid_item"],
            "Items of the 01 recording, with %d zero bytes inserted between its chunks and its tail" % len(garbage),
            description="Recording with garbage after its chunks: reading stops there, with an error finding, so "
            "the head is loaded, unfinished, with all the ciphertext (not decryptable)",
            expected_state=CRYPTAINER_STATES.STARTED,
            expected_findings=[
                _unfinished(head_offset),
                (
                    error,
                    tail_offset,
                    "Invalid item at offset %d: neither a byte string nor a map (initial byte 0x00)" % tail_offset,
                ),
            ],
        )
        after_tail_offset = tail_offset + len(tail)
        _write(
            "12_damaged_chunk_after_tail",
            recording + chunks[0],
            ["flightbox_invalid_item"],
            "Items of the 01 recording, followed by a copy of its first chunk",
            description="Recording with a chunk after its tail: reading stops there, with an error finding, and the "
            "tail is loaded and decrypted, with the ciphertext of the chunks before it",
            expected_findings=[
                (error, after_tail_offset, "Invalid item at offset %d: chunk after the tail of the file" % after_tail_offset)
            ],
            scenarios=[
                dict(
                    success_scenario,
                    description="Decryption succeeds, with the damaged item reported",
                    expected_warnings=["FLIGHTBOX_FILE_ERROR"],
                )
            ],
        )

        # Refused files
        other_label = label[:4] + struct.pack(">I", 0x57414354) + label[8:]  # Tag "WACT" instead of "WACS"
        assert len(other_label) == len(label) and other_label != label
        _write(
            "13_refused_other_label_tag",
            other_label + recording[len(label) :],
            ["flightbox_other_label_tag"],
            "The 01 recording, whose label has the tag 0x57414354 (\"WACT\") instead of 0x57414353 (\"WACS\")",
            description="Recording whose label has another tag: it is not a flightbox file, and is refused",
            expected_rejection="is not a flightbox file: it doesn't start with the flightbox label",
        )
        _write(
            "14_refused_cut_in_head",
            label + head[: len(head) // 2],
            ["flightbox_cut_item"],
            "The label and the first half of the head of the 01 recording",
            description="Recording cut in its head: it holds no complete cryptainer, and is refused",
            expected_rejection="holds no complete cryptainer: Incomplete document at offset %d" % head_offset,
        )
        _write(
            "15_refused_chunk_before_head",
            label + chunks[0] + head,
            ["flightbox_invalid_item"],
            "The label, the first chunk and the head of the 01 recording, in this order",
            description="File whose first item is a chunk: it holds no complete cryptainer, and is refused",
            expected_rejection="holds no complete cryptainer: Chunk at offset %d before any document" % head_offset,
        )


def generate_current_generation(profile_name: str, generation: str, corpus_dir: Path = _corpus.CORPUS_DIR) -> list:
    """Generate, commit and check a new generation; return the list of its directories."""
    profile = PROFILES[profile_name]()
    with tempfile.TemporaryDirectory(prefix="wacryptolib-compat-") as work_dir:
        work_dir = Path(work_dir)
        with _corpus.GenerationWriter(generation, corpus_dir=corpus_dir) as writer:
            CurrentGenerationBuilder(writer, profile, work_dir=work_dir).build()
            committed_dirs = writer.commit()
            try:
                sidecar_paths = list(writer.iter_committed_sidecar_paths())
                plaintext_sidecar_paths = sorted((Path(corpus_dir) / _corpus.PLAINTEXTS_DIRNAME).glob("*.json"))
                skipped = _corpus.check_generation_fixtures(plaintext_sidecar_paths + sidecar_paths, work_dir)
            except BaseException:
                writer.discard()
                raise
    for sidecar_path, reason in skipped.items():
        print("WARNING: fixture %s could not be checked: %s" % (sidecar_path, reason))
    print("Generation %s written and checked (%d sidecars) in:" % (generation, len(sidecar_paths)))
    for committed_dir in committed_dirs:
        print("   ", committed_dir)
    return committed_dirs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("profile", choices=sorted(PROFILES))
    parser.add_argument("generation", help="Name of the NEW generation, e.g. 2026_current")
    args = parser.parse_args(argv)
    try:
        generate_current_generation(args.profile, args.generation)
    except _corpus.GenerationAlreadyExists as exc:
        sys.exit("ABORTED: %s" % exc)


if __name__ == "__main__":
    main()
