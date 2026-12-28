# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import copy
import functools
import io
import logging
import os
import random
import re
import shutil
import sys
import tempfile
import textwrap
import time
import unicodedata
import uuid
from datetime import datetime, timedelta
from itertools import product
from pathlib import Path
from pprint import pprint
from unittest import mock
from unittest.mock import patch
from uuid import UUID

import pytest
import requests
import responses
from jsonrpc_requests import TransportError

from _test_mockups import FakeTestCryptainerStorage, random_bool, skip_if_fallback_backend
from wacryptolib import _crypto_backend
from wacryptolib._crypto_backend import get_random_bytes
from wacryptolib.cipher import SUPPORTED_CIPHER_ALGOS, encrypt_bytestring
from wacryptolib.cryptainer._validation import _check_text_strings_are_unicode_scalar_values, ensure_validated_cryptoconf
from wacryptolib.cryptainer import (
    UNFINISHED_CRYPTAINER_ENTRY_MESSAGE,
    UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE,
    ensure_validated_cryptainer,
    DUMMY_KEYSTORE_POOL,
    LOCAL_KEYFACTORY_TRUSTEE_MARKER,
    encrypt_payload_into_cryptainer,
    decrypt_payload_from_cryptainer,
    CRYPTAINER_FORMAT,
    CRYPTAINER_STATES,
    CryptainerDecryptor,
    OperationReport,
    CryptainerStorage,
    extract_metadata_from_cryptainer,
    CryptainerBase,
    get_cryptoconf_summary,
    get_payload_ciphertext_signatures,
    dump_cryptainer_to_filesystem,
    load_cryptainer_from_filesystem,
    SHARED_SECRET_ALGO_MARKER,
    get_trustee_id,
    gather_trustee_dependencies,
    get_trustee_proxy,
    request_decryption_authorizations,
    delete_cryptainer_from_filesystem,
    CRYPTAINER_DATETIME_FORMAT,
    get_cryptainer_size_on_filesystem,
    CryptainerEncryptor,
    encrypt_payload_and_stream_cryptainer_to_filesystem,
    is_cryptainer_cryptoconf_streamable,
    check_cryptoconf_sanity,
    check_cryptainer_sanity,
    check_sigainer_sanity,
    check_sigconf_sanity,
    check_key_cipherdict_sanity,
    CRYPTAINER_TEMP_SUFFIX,
    OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER,
    ReadonlyCryptainerStorage,
    CryptainerEncryptionPipeline,
    gather_decryptable_symkeys,
    DecryptionErrorType,
    DecryptionErrorCriticity,
    CRYPTAINER_SUFFIX,
    CRYPTAINER_JSON_SUFFIX,
    CRYPTAINER_CBOR_SUFFIX,
    CRYPTAINER_SUFFIXES,
    get_cryptainer_suffix,
    split_cryptainer_suffix,
    get_cryptainer_file_format_from_filename,
    SIGNATURE_POLICIES,
    CRYPTAINER_TRUSTEE_TYPES,
    _do_get_message_signature,
)
from wacryptolib.exceptions import (
    DecryptionError,
    DecryptionIntegrityError,
    EncryptionError,
    ValidationError,
    SchemaValidationError,
    SignatureCreationError,
    SignatureVerificationError,
    KeyDoesNotExist,
    KeystoreDoesNotExist,
    KeyLoadingError,
    AlgorithmNotSupported,
    AuthorizationError,
    AmbiguousCryptainerNameError,
)
from wacryptolib.jsonrpc_client import JsonRpcProxy, status_slugs_response_error_handler
from wacryptolib.keygen import generate_keypair, load_asymmetric_key_from_pem_bytestring
from wacryptolib.keystore import (
    InMemoryKeystore,
    FilesystemKeystore,
    FilesystemKeystorePool,
    InMemoryKeystorePool,
    generate_keypair_for_storage,
)
from wacryptolib.cryptainer._encryptor import FlightboxUtilitiesImpl
from wacryptolib.cryptainer import FLIGHTBOX_FILE_FORMAT
from wacryptolib.trustee import TrusteeApi
from wacryptolib.utilities import (
    MAX_SHARED_SECRET_SHARD_COUNT,
    load_from_json_bytes,
    dump_to_json_bytes,
    generate_uuid0,
    get_utc_now_date,
    convert_to_extjson,
    DocumentFormat,
    DOCUMENT_FORMATS,
    DocumentFormatError,
    WaCborEncodingError,
    load_from_cbor_bytes,
)
from wacryptolib.utilities import load_from_json_file


def _get_enriched_cryptoconf(cryptoconf, keychain_uid):
    cryptoconf = cryptoconf.copy()
    if keychain_uid:
        cryptoconf["keychain_uid"] = keychain_uid
    return cryptoconf


ENFORCED_UID1 = UUID("0e8e861e-f0f7-e54b-18ea-34798d5daaaa")
ENFORCED_UID2 = UUID("65dbbe4f-0bd5-4083-a274-3c76efeebbbb")
ENFORCED_UID3 = UUID("65dbbe4f-0bd5-4083-a274-3c76efeecccc")

DUMMY_GATEWAY_URLS = ["http://unexisting.example.com:9898/jsonrpc"]

VOID_CRYPTOCONF_REGARDING_PAYLOAD_CIPHER_LAYERS = dict(payload_cipher_layers=[])  # Forbidden

VOID_CRYPTOCONF_REGARDING_KEY_CIPHER_LAYERS = dict(  # Forbidden
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA256",
                    payload_signature_algo="DSA_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                )
            ],
        )
    ]
)


MISCONFIGURED_SHAMIR_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[
                dict(
                    key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                    key_shared_secret_threshold=random.choice([0, 2]),  # WRONG THERSHOLD
                    key_shared_secret_shards=[
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                    ],
                ),
            ],
            payload_ciphertext_signatures=[],
        )
    ]
)


SIGNATURELESS_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_EAX",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        )
    ]
)

SIGNATURELESS_CRYPTAINER_TRUSTEE_DEPENDENCIES = lambda keychain_uid: {
    "encryption": {
        "local_keyfactory": (
            {"trustee_type": "local_keyfactory"},
            [{"key_algo": "RSA_OAEP", "keychain_uid": keychain_uid}],
        )
    },
    "signature": {},
}

SIMPLE_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA256",
                    payload_signature_algo="DSA_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                )
            ],
        )
    ]
)

# Generating signing keys can be loooong, so we need this cryptoconf too for some tests
SIMPLE_CRYPTOCONF_NO_SIGNING = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        )
    ]
)

SIMPLE_CRYPTAINER_TRUSTEE_DEPENDENCIES = lambda keychain_uid: {
    "encryption": {
        "local_keyfactory": (
            {"trustee_type": "local_keyfactory"},
            [{"key_algo": "RSA_OAEP", "keychain_uid": keychain_uid}],
        )
    },
    "signature": {
        "local_keyfactory": (
            {"trustee_type": "local_keyfactory"},
            [{"key_algo": "DSA_DSS", "keychain_uid": keychain_uid}],
        )
    },
}

COMPLEX_CRYPTOCONF = dict(
    payload_plaintext_signatures=[
        dict(
            payload_digest_algo="SHA256",
            payload_signature_algo="RSA_PSS",
            payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
        )
    ],
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_EAX",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        ),
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[
                dict(
                    key_cipher_algo="RSA_OAEP",
                    key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                    keychain_uid=ENFORCED_UID1,
                ),
                dict(
                    key_cipher_algo="AES_EAX",
                    key_cipher_layers=[
                        dict(
                            key_cipher_algo="RSA_OAEP",
                            key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                            keychain_uid=ENFORCED_UID3,
                        ),
                        dict(
                            key_cipher_algo="RSA_OAEP",
                            key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                            # Default keychain_uid
                        ),
                    ],
                ),
            ],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA3_512",
                    payload_signature_algo="DSA_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                )
            ],
        ),
        dict(
            payload_cipher_algo="CHACHA20_POLY1305",
            key_cipher_layers=[
                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
            ],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA3_256",
                    payload_signature_algo="RSA_PSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                ),
                dict(
                    payload_digest_algo="SHA512",
                    payload_signature_algo="ECC_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                    keychain_uid=ENFORCED_UID2,
                ),
            ],
        ),
    ],
)

COMPLEX_CRYPTAINER_TRUSTEE_DEPENDENCIES = lambda keychain_uid: {
    "encryption": {
        "local_keyfactory": (
            {"trustee_type": "local_keyfactory"},
            [
                {"key_algo": "RSA_OAEP", "keychain_uid": keychain_uid},  # Trustee used as several places
                {"key_algo": "RSA_OAEP", "keychain_uid": ENFORCED_UID1},
                {"key_algo": "RSA_OAEP", "keychain_uid": ENFORCED_UID3},
            ],
        )
    },
    "signature": {
        "local_keyfactory": (
            {"trustee_type": "local_keyfactory"},
            [
                {"key_algo": "DSA_DSS", "keychain_uid": keychain_uid},
                {"key_algo": "RSA_PSS", "keychain_uid": keychain_uid},
                {"key_algo": "ECC_DSS", "keychain_uid": ENFORCED_UID2},
            ],
        )
    },
}

SIMPLE_SHAMIR_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[
                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                dict(
                    key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                    key_shared_secret_threshold=3,
                    key_shared_secret_shards=[
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(
                                    key_cipher_algo="RSA_OAEP",
                                    key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                                    keychain_uid=ENFORCED_UID1,
                                )
                            ]
                        ),
                    ],
                ),
            ],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA256",
                    payload_signature_algo="DSA_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                )
            ],
        )
    ]
)


def SIMPLE_SHAMIR_CRYPTAINER_TRUSTEE_DEPENDENCIES(keychain_uid):
    return {
        "encryption": {
            "local_keyfactory": (
                {"trustee_type": "local_keyfactory"},
                [
                    {"key_algo": "RSA_OAEP", "keychain_uid": keychain_uid},
                    {"key_algo": "RSA_OAEP", "keychain_uid": ENFORCED_UID1},
                ],
            )
        },
        "signature": {
            "local_keyfactory": (
                {"trustee_type": "local_keyfactory"},
                [{"key_algo": "DSA_DSS", "keychain_uid": keychain_uid}],
            )
        },
    }


ECIES_SHAMIR_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="CHACHA20_POLY1305",
            key_cipher_layers=[
                dict(key_cipher_algo="ECIES_X25519", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                dict(
                    key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                    key_shared_secret_threshold=2,
                    key_shared_secret_shards=[
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="ECIES_X25519", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(
                                    key_cipher_algo="ECIES_X25519",
                                    key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                                    keychain_uid=ENFORCED_UID1,
                                )
                            ]
                        ),
                    ],
                ),
            ],
            payload_ciphertext_signatures=[],
        )
    ]
)


def ECIES_SHAMIR_CRYPTAINER_TRUSTEE_DEPENDENCIES(keychain_uid):
    return {
        "encryption": {
            "local_keyfactory": (
                {"trustee_type": "local_keyfactory"},
                [
                    {"key_algo": "ECIES_X25519", "keychain_uid": keychain_uid},
                    {"key_algo": "RSA_OAEP", "keychain_uid": keychain_uid},
                    {"key_algo": "ECIES_X25519", "keychain_uid": ENFORCED_UID1},
                ],
            )
        },
        "signature": {},
    }


# Hybrid classical + post-quantum protection: both ML-KEM-768 and RSA-OAEP keys are needed to decrypt
# (RSA_OAEP layer first, since RSA-OAEP chunking of the bigger ML-KEM cipherdict would be ~3x larger and slower)
PQ_HYBRID_CRYPTOCONF = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_EAX",
            key_cipher_layers=[
                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                dict(key_cipher_algo="ML_KEM_768", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                dict(
                    key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                    key_shared_secret_threshold=1,
                    key_shared_secret_shards=[
                        dict(
                            key_cipher_layers=[
                                dict(
                                    key_cipher_algo="ML_KEM_768",
                                    key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                                    keychain_uid=ENFORCED_UID1,
                                )
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                    ],
                ),
            ],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA512",
                    payload_signature_algo="ML_DSA_65",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                )
            ],
        )
    ]
)

PQ_HYBRID_CRYPTAINER_TRUSTEE_DEPENDENCIES = lambda keychain_uid: {
    "encryption": {
        "local_keyfactory": (
            {"trustee_type": "local_keyfactory"},
            [
                {"key_algo": "RSA_OAEP", "keychain_uid": keychain_uid},
                {"key_algo": "ML_KEM_768", "keychain_uid": keychain_uid},
                {"key_algo": "ML_KEM_768", "keychain_uid": ENFORCED_UID1},
            ],
        )
    },
    "signature": {
        "local_keyfactory": (
            {"trustee_type": "local_keyfactory"},
            [{"key_algo": "ML_DSA_65", "keychain_uid": keychain_uid}],
        )
    },
}


COMPLEX_SHAMIR_CRYPTOCONF = dict(
    payload_plaintext_signatures=[
        dict(
            payload_digest_algo="SHA512",
            payload_signature_algo="DSA_DSS",
            payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
        )
    ],
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_EAX",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        ),
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA3_512",
                    payload_signature_algo="DSA_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                )
            ],
        ),
        dict(
            payload_cipher_algo="CHACHA20_POLY1305",
            key_cipher_layers=[
                dict(
                    key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                    key_shared_secret_threshold=2,
                    key_shared_secret_shards=[
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(
                                    key_cipher_algo="AES_CBC",
                                    key_cipher_layers=[
                                        dict(
                                            key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                                            key_shared_secret_threshold=1,
                                            key_shared_secret_shards=[
                                                dict(
                                                    key_cipher_layers=[
                                                        dict(
                                                            key_cipher_algo="RSA_OAEP",
                                                            key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                                                            keychain_uid=ENFORCED_UID3,
                                                        )
                                                    ]
                                                )
                                            ],
                                        ),
                                        dict(
                                            key_cipher_algo="RSA_OAEP",
                                            key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                                            # Default keychain_uid
                                        ),
                                    ],
                                )
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                            ]
                        ),
                        dict(
                            key_cipher_layers=[
                                dict(
                                    key_cipher_algo="RSA_OAEP",
                                    key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                                    keychain_uid=ENFORCED_UID2,
                                )
                            ]
                        ),
                    ],
                )
            ],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA3_256",
                    payload_signature_algo="RSA_PSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                    keychain_uid=ENFORCED_UID1,
                ),
                dict(
                    payload_digest_algo="SHA512",
                    payload_signature_algo="ECC_DSS",
                    payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                ),
            ],
        ),
    ],
)


def COMPLEX_SHAMIR_CRYPTAINER_TRUSTEE_DEPENDENCIES(keychain_uid):
    return {
        "encryption": {
            "local_keyfactory": (
                {"trustee_type": "local_keyfactory"},
                [
                    {"key_algo": "RSA_OAEP", "keychain_uid": keychain_uid},
                    {"key_algo": "RSA_OAEP", "keychain_uid": ENFORCED_UID3},
                    {"key_algo": "RSA_OAEP", "keychain_uid": ENFORCED_UID2},
                ],
            )
        },
        "signature": {
            "local_keyfactory": (
                {"trustee_type": "local_keyfactory"},
                [
                    {"key_algo": "DSA_DSS", "keychain_uid": keychain_uid},
                    {"key_algo": "RSA_PSS", "keychain_uid": ENFORCED_UID1},
                    {"key_algo": "ECC_DSS", "keychain_uid": keychain_uid},
                ],
            )
        },
    }


SIMPLE_CRYPTOCONF_WITH_BAD_PLAINTEXT_SIGNING = dict(
    payload_plaintext_signatures=[
        dict(
            payload_digest_algo="SHA256",
            payload_signature_algo="DSA_DSS",
            payload_signature_trustee=dict(
                trustee_type=CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE,
                keystore_uid=ENFORCED_UID1,
            ),
        )
    ],
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_CBC",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        )
    ],
)


SIMPLE_CRYPTOCONF_WITH_BAD_CIPHERTEXT_SIGNING = dict(
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="AES_EAX",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[
                dict(
                    payload_digest_algo="SHA512",
                    payload_signature_algo="RSA_PSS",
                    payload_signature_trustee=dict(
                        trustee_type=CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE,
                        keystore_uid=ENFORCED_UID1,
                    ),
                )
            ],
        )
    ]
)


def _get_binary_or_empty_content():
    if random_bool():
        bytes_length = random.randint(1, 1000)
        return get_random_bytes(bytes_length)
    return b""


def _get_random_cryptainer_storage_class():
    return random.choice([CryptainerStorage, ReadonlyCryptainerStorage])


def _intialize_real_cryptainer_with_single_file(tmp_path, allow_readonly_storage=False):
    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=COMPLEX_CRYPTOCONF, cryptainer_dir=tmp_path)

    storage.enqueue_file_for_encryption("animals.dat", b"dogs\ncats\n", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    (cryptainer_name,) = storage.list_cryptainer_names()

    if allow_readonly_storage:
        StorageClass = _get_random_cryptainer_storage_class()
        storage = StorageClass(cryptainer_dir=tmp_path)  # We assume no default cryptoconf, then

    return storage, cryptainer_name


def _add_unfinished_cryptainer_to_folder(folder_path):
    cryptainer_filepath = folder_path / ("unfinished_cryptainer.dat" + CRYPTAINER_SUFFIX)

    pipeline = CryptainerEncryptionPipeline(keystore_pool=DUMMY_KEYSTORE_POOL,
        cryptainer_filepath=cryptainer_filepath,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING,
        dump_initial_cryptainer=True,
    )
    del pipeline

    cryptainer_filepath_pending = cryptainer_filepath.with_suffix(cryptainer_filepath.suffix + CRYPTAINER_TEMP_SUFFIX)
    assert cryptainer_filepath_pending.exists()

    return cryptainer_filepath_pending


def _corrupt_cryptainer_tree(storage, cryptainer_name, corruptor_callback):
    cryptainer = storage.load_cryptainer_from_storage(cryptainer_name)
    corruptor_callback(cryptainer)  # Modifies the cryptainer in-place
    cryptainer_filepath = storage._make_absolute(cryptainer_name)
    dump_cryptainer_to_filesystem(
        cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=False, overwrite=True
    )  # Don't touch existing offloaded payload


def test_get_trustee_id():
    assert get_trustee_id(LOCAL_KEYFACTORY_TRUSTEE_MARKER) == "local_keyfactory"
    assert (
        get_trustee_id({"trustee_type": "authenticator", "keystore_uid": UUID("b6c576e1-ae1e-4154-ad71-4d564b4673de")})
        == "authenticator@b6c576e1-ae1e-4154-ad71-4d564b4673de"
    )
    assert (
        get_trustee_id({"trustee_type": "jsonrpc_api", "jsonrpc_url": "https://my.api.com/jsonrpc/"})
        == "jsonrpc_api@https://my.api.com/jsonrpc/"
    )
    with pytest.raises(ValueError):
        get_trustee_id({"trustee_type": "whatever"})
    with pytest.raises(ValueError):
        get_trustee_id({"aaa": "bbb"})


@pytest.mark.parametrize(
    "cryptoconf",
    [
        VOID_CRYPTOCONF_REGARDING_PAYLOAD_CIPHER_LAYERS,
        VOID_CRYPTOCONF_REGARDING_KEY_CIPHER_LAYERS,
        MISCONFIGURED_SHAMIR_CRYPTOCONF,
    ],
)
def test_misconfigured_cryptoconfs(cryptoconf):
    keystore_pool = InMemoryKeystorePool()

    with pytest.raises(SchemaValidationError, match="should evaluate to True|Empty .* list|threshold"):
        encrypt_payload_into_cryptainer(
            payload=b"stuffs",
            cryptoconf=cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=keystore_pool,
        )


def test_encryption_rejects_cryptoconfs_that_decryption_would_refuse(tmp_path):
    cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"][0]["comment"] = "unexpected"

    with pytest.raises(SchemaValidationError):
        encrypt_payload_into_cryptainer(
            payload=b"stuffs", cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=InMemoryKeystorePool()
        )
    with pytest.raises(SchemaValidationError):
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=b"stuffs",
            cryptainer_filepath=tmp_path / "my.crypt",
            cryptoconf=cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=InMemoryKeystorePool(),
        )
    assert not list(tmp_path.iterdir())  # No orphan offloaded payload file

    signature_cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)  # Signing used to replace it by the default keychain_uid
    signature_cryptoconf["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0]["keychain_uid"] = None
    with pytest.raises(SchemaValidationError):
        encrypt_payload_into_cryptainer(
            payload=b"stuffs",
            cryptoconf=signature_cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=InMemoryKeystorePool(),
        )

    with patch.object(Path, "unlink", side_effect=PermissionError("locked")):  # Cleanup failure is ignored
        with pytest.raises(SchemaValidationError):
            encrypt_payload_and_stream_cryptainer_to_filesystem(
                payload=b"stuffs",
                cryptainer_filepath=tmp_path / "my.crypt",
                cryptoconf=cryptoconf,
                cryptainer_metadata=None,
                keystore_pool=InMemoryKeystorePool(),
            )


def test_encrypt_payload_into_cryptainer_from_file_object(tmp_path):
    source = tmp_path / "source.media"
    source.write_bytes(b"12345")
    assert source.exists()

    file_handle = open(source, "rb")

    cryptainer = encrypt_payload_into_cryptainer(
        payload=file_handle,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        keystore_pool=InMemoryKeystorePool(),
    )
    assert cryptainer

    assert not file_handle.closed
    assert source.exists()  # Source is NOT autodeleted!


@pytest.mark.parametrize("cryptainer_filename", ["destination.crypt", "destination.crypt.cbor", "destination.flightbox"])
def test_cryptainer_encryption_pipeline_autocleanup(tmp_path, cryptainer_filename):
    pipeline = CryptainerEncryptionPipeline(keystore_pool=DUMMY_KEYSTORE_POOL,
        cryptainer_filepath=tmp_path.joinpath(cryptainer_filename),
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        signature_policy=SIGNATURE_POLICIES.REQUIRE_SIGNING,
    )
    assert not pipeline._output_data_stream.closed
    pipeline.encrypt_chunk(b"abc")
    pipeline.encrypt_chunk(b"123")
    pipeline.finalize_cryptainer()
    assert pipeline._output_data_stream.closed

    pipeline2 = CryptainerEncryptionPipeline(keystore_pool=DUMMY_KEYSTORE_POOL,
        cryptainer_filepath=tmp_path.joinpath(cryptainer_filename),
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING,
        overwrite=True,
    )
    output_data_stream2 = pipeline2._output_data_stream
    assert not output_data_stream2.closed
    del pipeline2
    assert output_data_stream2.closed  # Autoclosed in __del__()


def test_cryptainer_encryption_pipeline_removed_finalize(tmp_path):
    payload = b"recorded" * 50
    cryptainer_filepath = tmp_path.joinpath("cryptainer.crypt.json")
    pipeline = CryptainerEncryptionPipeline(keystore_pool=DUMMY_KEYSTORE_POOL,
        cryptainer_filepath=cryptainer_filepath,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata={"recorder": "front"},
        signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING,
    )
    pipeline.encrypt_chunk(payload[:7])

    # The old name fails, naming its replacement, and leaves the pipeline usable
    with pytest.raises(RuntimeError, match=r"finalize\(\) was renamed, call finalize_cryptainer\(\)"):
        pipeline.finalize()
    assert not pipeline._output_data_stream.closed

    pipeline.encrypt_chunk(payload[7:])
    pipeline.finalize_cryptainer()
    assert pipeline._output_data_stream.closed
    cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
    result_payload, _operation_report = decrypt_payload_from_cryptainer(
        cryptainer=cryptainer, keystore_pool=DUMMY_KEYSTORE_POOL
    )
    assert result_payload == payload

    # A subclass overriding the old name would never be called by the library, so it is refused when defined
    with pytest.raises(TypeError, match=r"OldStylePipeline overrides finalize\(\), .* override finalize_cryptainer\(\)"):

        class OldStylePipeline(CryptainerEncryptionPipeline):
            def finalize(self):
                pass

    class NewStylePipeline(CryptainerEncryptionPipeline):
        def finalize_cryptainer(self):
            return super().finalize_cryptainer()


def _create_streamed_cryptainer_with_savegame(cryptainer_filepath):
    """Returns the paths and contents of an existing offloaded cryptainer, and of an unrelated leftover savegame"""
    encrypt_payload_and_stream_cryptainer_to_filesystem(
        payload=b"precious" * 100,
        cryptainer_filepath=cryptainer_filepath,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        keystore_pool=InMemoryKeystorePool(),
    )
    savegame_filepath = cryptainer_filepath.with_name(cryptainer_filepath.name + CRYPTAINER_TEMP_SUFFIX)
    savegame_filepath.write_bytes(b"savegame of an earlier interrupted recording")
    payload_filepath = cryptainer_filepath.with_name(cryptainer_filepath.name + ".payload")
    existing_filepaths = [cryptainer_filepath, savegame_filepath]
    if payload_filepath.exists():  # Not for flightbox files, which hold their payload
        existing_filepaths.append(payload_filepath)
    file_contents = {filepath: filepath.read_bytes() for filepath in existing_filepaths}
    assert all(file_contents.values())
    return file_contents


@pytest.mark.parametrize("cryptainer_filename", ["existing.crypt.json", "existing.crypt.cbor", "existing.flightbox"])
def test_cryptainer_encryption_pipeline_rejected_inputs_leave_existing_files_untouched(tmp_path, cryptainer_filename):
    from wacryptolib.cryptainer._encryptor import FlightboxUtilitiesImpl

    cryptainer_filepath = tmp_path / cryptainer_filename
    file_contents = _create_streamed_cryptainer_with_savegame(cryptainer_filepath)

    def _check_files_are_untouched():
        assert {filepath: filepath.read_bytes() for filepath in tmp_path.iterdir()} == file_contents

    invalid_cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    invalid_cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"][0]["comment"] = "unexpected"

    missing_keystore_cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    missing_keystore_cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"] = [
        dict(
            key_cipher_algo="RSA_OAEP",
            key_cipher_trustee=dict(trustee_type="authenticator", keystore_uid=generate_uuid0()),
        )
    ]

    # By default, the existing files are refused first of all, even with otherwise invalid inputs
    for cryptoconf in (SIMPLE_CRYPTOCONF, invalid_cryptoconf):
        with pytest.raises(FileExistsError) as exc_info:
            CryptainerEncryptionPipeline(
                cryptainer_filepath,
                cryptoconf=cryptoconf,
                cryptainer_metadata=None,
                signature_policy=None,
                keystore_pool=InMemoryKeystorePool(),
            )
        assert exc_info.value.filename == str(cryptainer_filepath)
        _check_files_are_untouched()

    for dump_initial_cryptainer in (True, False):
        common_kwargs = dict(
            cryptainer_metadata=None,
            signature_policy=None,
            keystore_pool=InMemoryKeystorePool(),
            dump_initial_cryptainer=dump_initial_cryptainer,
            overwrite=True,  # Else refused before these checks
        )

        with pytest.raises(SchemaValidationError):
            CryptainerEncryptionPipeline(cryptainer_filepath, cryptoconf=invalid_cryptoconf, **common_kwargs)
        _check_files_are_untouched()

        with pytest.raises(ValueError, match="Unknown signature policy"):
            CryptainerEncryptionPipeline(
                cryptainer_filepath, cryptoconf=SIMPLE_CRYPTOCONF, **{**common_kwargs, "signature_policy": "BOGUS"}
            )
        _check_files_are_untouched()

        with pytest.raises(KeystoreDoesNotExist):  # Failure when building the cryptainer base
            CryptainerEncryptionPipeline(cryptainer_filepath, cryptoconf=missing_keystore_cryptoconf, **common_kwargs)
        _check_files_are_untouched()

        with patch.object(FlightboxUtilitiesImpl, "generate_symkey", side_effect=RuntimeError("No entropy")):
            with pytest.raises(RuntimeError, match="No entropy"):
                CryptainerEncryptionPipeline(cryptainer_filepath, cryptoconf=SIMPLE_CRYPTOCONF, **common_kwargs)
        _check_files_are_untouched()

    with pytest.raises(SchemaValidationError):
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=b"stuffs",
            cryptainer_filepath=cryptainer_filepath,
            cryptoconf=invalid_cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=InMemoryKeystorePool(),
            overwrite=True,
        )
    _check_files_are_untouched()

    # Metadata which can't be serialized in both document formats is refused upfront by the encryptor

    with pytest.raises(SchemaValidationError, match="non-text map key"):
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=b"stuffs",
            cryptainer_filepath=tmp_path / "fresh.crypt.cbor",
            cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_metadata={1: "integer key"},
            keystore_pool=InMemoryKeystorePool(),
        )
    _check_files_are_untouched()

    # A cryptoconf too deep for the file format is refused before any random draw or file creation too

    with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=b"stuffs",
            cryptainer_filepath=tmp_path / "fresh.crypt.cbor",
            cryptoconf=_get_cryptoconf_with_nested_key_cipher_layers(31),
            cryptainer_metadata=None,
            keystore_pool=InMemoryKeystorePool(),
            max_key_cipher_nesting_depth=None,  # Else refused by the nesting cap
        )
    _check_files_are_untouched()

    # Valid inputs refuse the existing cryptainer by default, and replace it, with the leftover savegame, on request

    with pytest.raises(FileExistsError):
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=b"new content",
            cryptainer_filepath=cryptainer_filepath,
            cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_metadata=None,
            keystore_pool=InMemoryKeystorePool(),
        )
    _check_files_are_untouched()

    encrypt_payload_and_stream_cryptainer_to_filesystem(
        payload=b"new content",
        cryptainer_filepath=cryptainer_filepath,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        keystore_pool=InMemoryKeystorePool(),
        overwrite=True,
    )
    expected_filenames = [cryptainer_filename]
    if not cryptainer_filename.endswith(".flightbox"):
        expected_filenames.append(cryptainer_filename + ".payload")
    assert sorted(filepath.name for filepath in tmp_path.iterdir()) == expected_filenames
    assert cryptainer_filepath.read_bytes() != file_contents[cryptainer_filepath]


def test_encryption_without_keystore_pool_refuses_local_keyfactory_trustees(tmp_path):
    from wacryptolib.cryptainer._encryptor import _uses_local_keyfactory_trustee

    no_pool_error = "No keystore pool was given"

    # Keys generated in the process-wide in-memory pool would be lost, so nothing is drawn nor written
    with patch("wacryptolib.cryptainer._encryptor.generate_symkey", side_effect=AssertionError("Drawn")):
        for cryptoconf in (SIMPLE_CRYPTOCONF, SIMPLE_SHAMIR_CRYPTOCONF):
            with pytest.raises(ValueError, match=no_pool_error):
                encrypt_payload_into_cryptainer(payload=b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None)

        for cryptainer_name in ("streamed.crypt.json", "streamed.flightbox"):
            with pytest.raises(ValueError, match=no_pool_error):
                encrypt_payload_and_stream_cryptainer_to_filesystem(
                    payload=b"abc",
                    cryptainer_filepath=tmp_path / cryptainer_name,
                    cryptoconf=SIMPLE_CRYPTOCONF,
                    cryptainer_metadata=None,
                )

        storage = CryptainerStorage(default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path)
        with pytest.raises(ValueError, match=no_pool_error):
            storage.encrypt_file("video.mp4", payload=b"abc", cryptainer_metadata=None)
    assert not list(tmp_path.iterdir())

    # An explicit in-memory pool is accepted (here the common one, which decryption falls back to)
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=DUMMY_KEYSTORE_POOL
    )
    assert decrypt_payload_from_cryptainer(cryptainer)[0] == b"abc"
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=InMemoryKeystorePool()
    )
    assert cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED

    # Signatures by the local keyfactory count too, unless signing is skipped
    signed_by_local_keyfactory_cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo="RSA_OAEP",
                        key_cipher_trustee=dict(trustee_type="authenticator", keystore_uid=generate_uuid0()),
                    )
                ],
                payload_ciphertext_signatures=[
                    dict(
                        payload_digest_algo="SHA256",
                        payload_signature_algo="DSA_DSS",
                        payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                    )
                ],
            )
        ]
    )
    assert _uses_local_keyfactory_trustee(signed_by_local_keyfactory_cryptoconf, include_signatures=True)
    assert not _uses_local_keyfactory_trustee(signed_by_local_keyfactory_cryptoconf, include_signatures=False)
    with pytest.raises(ValueError, match=no_pool_error):
        encrypt_payload_into_cryptainer(
            payload=b"abc", cryptoconf=signed_by_local_keyfactory_cryptoconf, cryptainer_metadata=None
        )
    with pytest.raises(KeystoreDoesNotExist):  # Not refused for its signature, but the authenticator is unknown
        encrypt_payload_into_cryptainer(
            payload=b"abc",
            cryptoconf=signed_by_local_keyfactory_cryptoconf,
            cryptainer_metadata=None,
            signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING,
        )


def test_cryptainer_encryption_pipeline_early_failures(tmp_path):
    cryptainer_filepath = tmp_path / "early.crypt.json"
    common_kwargs = dict(
        cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, signature_policy=None, keystore_pool=DUMMY_KEYSTORE_POOL
    )

    # No AttributeError in __del__() when creation failed before the payload file was opened
    pipeline = CryptainerEncryptionPipeline.__new__(CryptainerEncryptionPipeline)
    pipeline.__del__()
    with pytest.raises(ValueError, match="Unknown key ciphertext format"):
        pipeline.__init__(cryptainer_filepath, key_ciphertext_format="yaml", **common_kwargs)
    pipeline.__del__()

    # A final cryptainer filename looking like a temporary one would share the payload file of another cryptainer
    with pytest.raises(ValueError, match="must not end with the temporary suffix"):
        CryptainerEncryptionPipeline(tmp_path / "early.crypt.json~", **common_kwargs)
    assert not list(tmp_path.iterdir())

    # An existing payload file is refused by default; and when overwriting it, if it can't be opened, it is neither
    # deleted nor truncated
    payload_filepath = tmp_path / "early.crypt.json.payload"
    payload_filepath.write_bytes(b"existing payload")
    with pytest.raises(FileExistsError) as exc_info:
        CryptainerEncryptionPipeline(cryptainer_filepath, **common_kwargs)
    assert exc_info.value.filename == str(payload_filepath)
    with patch("wacryptolib.cryptainer._encryption_pipeline.open", side_effect=PermissionError("locked"), create=True):
        with pytest.raises(PermissionError, match="locked"):
            CryptainerEncryptionPipeline(cryptainer_filepath, overwrite=True, **common_kwargs)
    assert [filepath.name for filepath in tmp_path.iterdir()] == ["early.crypt.json.payload"]
    assert payload_filepath.read_bytes() == b"existing payload"

    # A failed dump of the initial cryptainer leaves no file, not even on a KeyboardInterrupt
    payload_filepath.unlink()
    for exception_class in (OSError, KeyboardInterrupt):
        pipeline = CryptainerEncryptionPipeline.__new__(CryptainerEncryptionPipeline)
        with patch(
            "wacryptolib.cryptainer._encryption_pipeline.dump_cryptainer_to_filesystem", side_effect=exception_class()
        ):
            with pytest.raises(exception_class):
                pipeline.__init__(cryptainer_filepath, **common_kwargs)
        assert pipeline._output_data_stream.closed
        assert not list(tmp_path.iterdir())
        with pytest.raises(EncryptionError, match="has failed"):
            pipeline.encrypt_chunk(b"abc")


@pytest.mark.parametrize("cryptainer_filename", ["failing.crypt.json", "failing.crypt.cbor", "failing.flightbox"])
@pytest.mark.parametrize("dump_initial_cryptainer", [True, False])
def test_cryptainer_encryption_pipeline_failed_state(tmp_path, dump_initial_cryptainer, cryptainer_filename):
    cryptainer_filepath = tmp_path / cryptainer_filename
    payload_filepath = tmp_path / (cryptainer_filename + ".payload")
    savegame_filepath = tmp_path / (cryptainer_filename + "~")
    is_flightbox_file = cryptainer_filename.endswith(".flightbox")  # Single file, holding its payload

    def _build_pipeline():
        return CryptainerEncryptionPipeline(
            cryptainer_filepath,
            cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_metadata=None,
            signature_policy=None,
            keystore_pool=InMemoryKeystorePool(),
            dump_initial_cryptainer=dump_initial_cryptainer,
        )

    def _check_failed_pipeline(pipeline, savegame_state=CRYPTAINER_STATES.STARTED):
        for _ in range(2):  # No finished cryptainer can be obtained anymore
            with pytest.raises(EncryptionError, match="has failed"):
                pipeline.encrypt_chunk(b"abc")
            with pytest.raises(EncryptionError, match="has failed"):
                pipeline.finalize_cryptainer()
            pipeline.abort()  # No-op
        assert pipeline._output_data_stream.closed
        assert not cryptainer_filepath.exists()
        if dump_initial_cryptainer:  # Savegame and partial payload are kept for recovery, like after a crash
            if is_flightbox_file:
                assert sorted(tmp_path.iterdir()) == [savegame_filepath]
            else:
                assert sorted(tmp_path.iterdir()) == [payload_filepath, savegame_filepath]
                payload_filepath.unlink()
            cryptainer = load_cryptainer_from_filesystem(savegame_filepath, include_payload_ciphertext=False)
            assert cryptainer["cryptainer_state"] == savegame_state
            savegame_filepath.unlink()
        else:
            assert not list(tmp_path.iterdir())  # No orphan payload file

    # Failure of a chunk

    pipeline = _build_pipeline()
    pipeline.encrypt_chunk(b"a" * 100)
    with patch.object(pipeline._encryption_pipeline, "_output_stream") as output_stream_mock:
        output_stream_mock.write.side_effect = OSError(28, "No space left on device")
        with pytest.raises(OSError, match="No space left"):
            pipeline.encrypt_chunk(b"b" * 100)
    _check_failed_pipeline(pipeline)

    # Failure of the finalization, here when signing

    pipeline = _build_pipeline()
    pipeline.encrypt_chunk(b"a" * 100)
    with patch.object(
        CryptainerEncryptor, "add_authentication_data_to_cryptainer", side_effect=SignatureCreationError("No signer")
    ):
        with pytest.raises(SignatureCreationError, match="No signer"):
            pipeline.finalize_cryptainer()
    _check_failed_pipeline(pipeline)

    # Failure of the dump of the final cryptainer

    pipeline = _build_pipeline()
    cryptainer_filepath.mkdir()
    with pytest.raises(OSError):
        pipeline.finalize_cryptainer()
    cryptainer_filepath.rmdir()
    # A flightbox file only fails at its rename, once complete under its temporary name
    _check_failed_pipeline(
        pipeline, savegame_state=CRYPTAINER_STATES.FINISHED if is_flightbox_file else CRYPTAINER_STATES.STARTED
    )

    # Explicit abort

    pipeline = _build_pipeline()
    pipeline.encrypt_chunk(b"a" * 100)
    pipeline.abort()
    _check_failed_pipeline(pipeline)

    # Read error of the payload source, in the shortcut function (which dumps no initial cryptainer)

    class _BrokenPayloadStream:
        read_count = 0

        def read(self, size):
            self.read_count += 1
            if self.read_count >= 2:
                raise OSError(5, "Input/output error")
            return b"a" * 100

    with pytest.raises(OSError, match="Input/output error"):
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=_BrokenPayloadStream(),
            cryptainer_filepath=cryptainer_filepath,
            cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_metadata=None,
            keystore_pool=InMemoryKeystorePool(),
        )
    assert not list(tmp_path.iterdir())

    # A successful pipeline refuses further calls without becoming failed, and without touching its files

    pipeline = _build_pipeline()
    pipeline.encrypt_chunk(b"a" * 100)
    pipeline.finalize_cryptainer()
    file_contents = {filepath: filepath.read_bytes() for filepath in tmp_path.iterdir()}
    assert sorted(file_contents) == ([cryptainer_filepath] if is_flightbox_file else [cryptainer_filepath, payload_filepath])
    for _ in range(2):
        with pytest.raises(EncryptionError, match="already finalized"):
            pipeline.encrypt_chunk(b"b" * 100)
        with pytest.raises(EncryptionError, match="already finalized"):
            pipeline.finalize_cryptainer()
        pipeline.abort()  # No-op
    assert {filepath: filepath.read_bytes() for filepath in tmp_path.iterdir()} == file_contents
    cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath)
    assert cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED


STREAM_CIPHER_CRYPTOCONF_NO_SIGNING = dict(  # Its cipher outputs each chunk at once, without block buffering
    payload_cipher_layers=[
        dict(
            payload_cipher_algo="CHACHA20_POLY1305",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        )
    ]
)


@pytest.mark.parametrize("failure_mode", ["chunk_failure", "abort"])
@pytest.mark.parametrize("cryptainer_filename", ["rec.crypt.json", "rec.crypt.cbor", "rec.flightbox"])
def test_failed_recording_is_kept_for_recovery(tmp_path, cryptainer_filename, failure_mode):
    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / cryptainer_filename
    savegame_filepath = tmp_path / (cryptainer_filename + "~")
    is_flightbox_file = cryptainer_filename.endswith(".flightbox")
    chunks = [b"A" * 300, b"B" * 300, b"C" * 300]

    def _build_pipeline(dump_initial_cryptainer):
        return CryptainerEncryptionPipeline(
            cryptainer_filepath,
            cryptoconf=SIMPLE_CRYPTOCONF_NO_SIGNING,
            cryptainer_metadata=None,
            signature_policy=None,
            keystore_pool=keystore_pool,
            dump_initial_cryptainer=dump_initial_cryptainer,
        )

    def _break_recording(pipeline):
        if failure_mode == "abort":
            pipeline.abort()
            return
        with patch.object(pipeline._encryption_pipeline, "encrypt_chunk", side_effect=OSError(5, "Input/output error")):
            with pytest.raises(OSError, match="Input/output error"):
                pipeline.encrypt_chunk(b"D" * 300)

    # With its savegame, a broken recording keeps it and its ciphertext, decryptable as an unfinished cryptainer

    pipeline = _build_pipeline(dump_initial_cryptainer=True)
    for chunk in chunks:
        pipeline.encrypt_chunk(chunk)
    _break_recording(pipeline)
    expected_filepaths = [savegame_filepath] if is_flightbox_file else [tmp_path / (cryptainer_filename + ".payload"), savegame_filepath]
    assert sorted(tmp_path.iterdir()) == sorted(expected_filepaths)
    assert not cryptainer_filepath.exists()

    unfinished_cryptainer = load_cryptainer_from_filesystem(savegame_filepath, include_payload_ciphertext=True)
    assert unfinished_cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    result, operation_report = decrypt_payload_from_cryptainer(
        unfinished_cryptainer, keystore_pool=keystore_pool, allow_unfinished=True
    )
    plaintext = b"".join(chunks)
    assert result and plaintext.startswith(result)
    assert len(result) == 896  # AES_CBC kept back the last incomplete block of the chunks received
    assert operation_report.get_error_entries()[0]["entry_message"] == UNFINISHED_CRYPTAINER_ENTRY_MESSAGE

    for filepath in tmp_path.iterdir():
        filepath.unlink()

    # Without savegame, nothing remains

    pipeline = _build_pipeline(dump_initial_cryptainer=False)
    for chunk in chunks:
        pipeline.encrypt_chunk(chunk)
    _break_recording(pipeline)
    assert not list(tmp_path.iterdir())


def _get_monotonic_clock_mock(start=1000.0):
    clock = mock.Mock()
    clock.now = start
    clock.monotonic = lambda: clock.now
    return clock


@pytest.mark.parametrize("cryptainer_filename", ["rec.crypt.json", "rec.crypt.cbor", "rec.flightbox"])
def test_cryptainer_encryption_pipeline_commits_recordings(tmp_path, cryptainer_filename):
    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / cryptainer_filename
    is_flightbox_file = cryptainer_filename.endswith(".flightbox")
    ciphertext_filepath = tmp_path / (cryptainer_filename + ("~" if is_flightbox_file else ".payload"))
    real_fsync = os.fsync
    fsync_listings = []  # Names of the files present at each commit, and the name of the file committed

    def _fake_fsync(fd):
        fd_stat = os.fstat(fd)
        listing = sorted(filepath.name for filepath in tmp_path.iterdir())
        committed_names = [
            filepath.name
            for filepath in tmp_path.iterdir()
            if os.path.samestat(os.stat(filepath), fd_stat)
        ]
        fsync_listings.append((committed_names[0] if committed_names else None, listing))
        real_fsync(fd)

    def _build_pipeline(**extra_kwargs):
        return CryptainerEncryptionPipeline(
            cryptainer_filepath,
            cryptoconf=STREAM_CIPHER_CRYPTOCONF_NO_SIGNING,
            cryptainer_metadata=None,
            signature_policy=None,
            keystore_pool=keystore_pool,
            dump_initial_cryptainer=True,
            **extra_kwargs,
        )

    for sync_interval in (-1, float("nan"), float("-inf")):
        with pytest.raises(ValueError, match="Sync interval"):
            _build_pipeline(sync_interval=sync_interval)
    assert not list(tmp_path.iterdir())

    clock = _get_monotonic_clock_mock()
    with patch("wacryptolib.cryptainer._flightbox_file.time", clock), patch("os.fsync", _fake_fsync):

        # Ciphertext visible to other file handles after each chunk, and periodic commits

        pipeline = _build_pipeline(sync_interval=1)
        initial_commit_count = len(fsync_listings)  # The head of a flightbox file
        assert initial_commit_count == (1 if is_flightbox_file else 0)
        previous_size = ciphertext_filepath.stat().st_size
        for _ in range(6):  # 3 seconds of recording
            pipeline.encrypt_chunk(b"x" * 100)
            clock.now += 0.5
            size = ciphertext_filepath.stat().st_size
            assert size >= previous_size + 100  # Not buffered in the process
            previous_size = size
        # Not on every chunk, but every second
        assert [name for name, _ in fsync_listings[initial_commit_count:]] == [ciphertext_filepath.name] * 2
        del fsync_listings[:]

        pipeline.finalize_cryptainer()
        if is_flightbox_file:  # Its tail, then the rename
            assert fsync_listings == [(ciphertext_filepath.name, [ciphertext_filepath.name])]
        else:  # The payload file before the final cryptainer exists, the final cryptainer before the savegame deletion
            savegame_name = cryptainer_filename + "~"
            assert fsync_listings == [
                (ciphertext_filepath.name, sorted([ciphertext_filepath.name, savegame_name])),
                (cryptainer_filename, sorted([ciphertext_filepath.name, savegame_name, cryptainer_filename])),
            ]
        assert not (tmp_path / (cryptainer_filename + "~")).exists()
        result, _ = decrypt_payload_from_cryptainer(
            load_cryptainer_from_filesystem(cryptainer_filepath), keystore_pool=keystore_pool
        )
        assert result == b"x" * 600
        for filepath in tmp_path.iterdir():
            filepath.unlink()
        del fsync_listings[:]

        # Without interval, only the finalization commits (and the head of a flightbox file)

        pipeline = _build_pipeline(sync_interval=None)
        for _ in range(6):
            pipeline.encrypt_chunk(b"x" * 100)
            clock.now += 100
        assert len(fsync_listings) == (1 if is_flightbox_file else 0)
        pipeline.finalize_cryptainer()
        assert len(fsync_listings) == 2
        for filepath in tmp_path.iterdir():
            filepath.unlink()
        del fsync_listings[:]

        # The default interval is 10 seconds

        pipeline = _build_pipeline()
        for _ in range(4):
            pipeline.encrypt_chunk(b"x" * 100)
            clock.now += 4
        assert [name for name, _ in fsync_listings[1 if is_flightbox_file else 0:]] == [ciphertext_filepath.name]
        pipeline.abort()
        for filepath in tmp_path.iterdir():
            filepath.unlink()
        del fsync_listings[:]

        # The one-call shortcut, which dumps no savegame, only commits at finalization

        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=io.BytesIO(b"y" * (3 * 1024**2)),  # Several chunks
            cryptainer_filepath=cryptainer_filepath,
            cryptoconf=STREAM_CIPHER_CRYPTOCONF_NO_SIGNING,
            cryptainer_metadata=None,
            keystore_pool=keystore_pool,
        )
        assert len(fsync_listings) == 2


def test_cryptainer_encryptor_rejects_unknown_signature_policies_and_payload_types():
    for signature_policy in ("BOGUS", "skip_signing", "__module__", "__doc__", "", 33):
        with pytest.raises(ValueError, match="Unknown signature policy"):
            CryptainerEncryptor(keystore_pool=DUMMY_KEYSTORE_POOL, signature_policy=signature_policy)
        with pytest.raises(ValueError, match="Unknown signature policy"):
            encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
                payload=b"stuffs",
                cryptoconf=SIMPLE_CRYPTOCONF,
                cryptainer_metadata=None,
                signature_policy=signature_policy,
            )
    for signature_policy in (
        None,
        SIGNATURE_POLICIES.SKIP_SIGNING,
        SIGNATURE_POLICIES.ATTEMPT_SIGNING,
        SIGNATURE_POLICIES.REQUIRE_SIGNING,
    ):
        CryptainerEncryptor(keystore_pool=DUMMY_KEYSTORE_POOL, signature_policy=signature_policy)

    for payload in (bytearray(b"stuffs"), memoryview(b"stuffs"), "stuffs", None):
        with pytest.raises(TypeError, match="Payload must be bytes"):
            encrypt_payload_into_cryptainer(
                payload=payload,
                cryptoconf=SIMPLE_CRYPTOCONF,
                cryptainer_metadata=None,
                keystore_pool=InMemoryKeystorePool(),
            )


def test_dump_cryptainer_to_filesystem_leaves_no_partial_files(tmp_path):
    from wacryptolib.cryptainer._filesystem import _write_bytes_or_delete_file

    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"stuffs", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=InMemoryKeystorePool()
    )
    cryptainer_filepath = tmp_path / "broken.crypt.json"
    payload_filepath = tmp_path / "broken.crypt.json.payload"

    # A cryptainer file which can't be opened for writing gets no orphan payload file

    cryptainer_filepath.mkdir()
    with pytest.raises(OSError):
        dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=True)
    assert list(tmp_path.iterdir()) == [cryptainer_filepath]  # The blocking entry itself is left as is
    cryptainer_filepath.rmdir()

    # A partially written file is deleted, but not an existing file which couldn't be opened for writing

    for filepath in (cryptainer_filepath, payload_filepath):
        with pytest.raises(TypeError):
            _write_bytes_or_delete_file(filepath, "not bytes")  # Fails once the file is created
        assert not list(tmp_path.iterdir())

    cryptainer_filepath.write_bytes(b"existing content")
    with patch("wacryptolib.cryptainer._filesystem.open", side_effect=PermissionError("read-only"), create=True):
        with pytest.raises(PermissionError, match="read-only"):
            _write_bytes_or_delete_file(cryptainer_filepath, b"new content")
        with pytest.raises(PermissionError, match="read-only"):
            dump_cryptainer_to_filesystem(
                cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=False, overwrite=True
            )
    with pytest.raises(FileExistsError):  # Without overwrite, refused before opening anything
        dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=False)
    assert cryptainer_filepath.read_bytes() == b"existing content"
    assert list(tmp_path.iterdir()) == [cryptainer_filepath]

    # Nothing is written when the cryptainer can't be serialized

    with pytest.raises(ValueError):
        dump_cryptainer_to_filesystem(
            tmp_path / "broken.crypt.cbor", cryptainer={**cryptainer, "cryptainer_metadata": {1: "integer key"}}
        )
    assert list(tmp_path.iterdir()) == [cryptainer_filepath]


def test_final_cryptainer_filename_strips_a_single_temporary_suffix(tmp_path):
    from wacryptolib.cryptainer._filesystem import _get_final_cryptainer_filename, _get_offloaded_file_path

    assert _get_final_cryptainer_filename(tmp_path / "g.crypt.json") == "g.crypt.json"
    assert _get_final_cryptainer_filename(tmp_path / "g.crypt.json~") == "g.crypt.json"
    assert _get_final_cryptainer_filename("g.crypt.json~~") == "g.crypt.json~"
    assert _get_final_cryptainer_filename("g~.crypt.json") == "g~.crypt.json"
    assert _get_offloaded_file_path(tmp_path / "g.crypt.json~") == tmp_path / "g.crypt.json.payload"
    assert _get_offloaded_file_path(tmp_path / "g.crypt.json~~") == tmp_path / "g.crypt.json~.payload"


def test_is_cryptainer_cryptoconf_streamable():
    assert is_cryptainer_cryptoconf_streamable(SIMPLE_CRYPTOCONF)
    assert is_cryptainer_cryptoconf_streamable(COMPLEX_SHAMIR_CRYPTOCONF)

    WRONG_CRYPTOCONF = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="RSA_OAEP",
                key_cipher_layers=[
                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                ],
            )
        ]
    )
    assert not is_cryptainer_cryptoconf_streamable(WRONG_CRYPTOCONF)


@pytest.mark.parametrize(
    "cryptoconf,trustee_dependencies_builder",
    [
        (SIGNATURELESS_CRYPTOCONF, SIGNATURELESS_CRYPTAINER_TRUSTEE_DEPENDENCIES),
        (SIMPLE_CRYPTOCONF, SIMPLE_CRYPTAINER_TRUSTEE_DEPENDENCIES),
        (COMPLEX_CRYPTOCONF, COMPLEX_CRYPTAINER_TRUSTEE_DEPENDENCIES),
        (ECIES_SHAMIR_CRYPTOCONF, ECIES_SHAMIR_CRYPTAINER_TRUSTEE_DEPENDENCIES),
        (PQ_HYBRID_CRYPTOCONF, PQ_HYBRID_CRYPTAINER_TRUSTEE_DEPENDENCIES),
    ],
)
# with local keyfactory
def test_standard_cryptainer_encryption_and_decryption(tmp_path, cryptoconf, trustee_dependencies_builder):
    if "ML_" in str(cryptoconf):
        skip_if_fallback_backend("ML-KEM/ML-DSA")
    payload = _get_binary_or_empty_content()

    keychain_uid = random.choice([None, uuid.UUID("450fc293-b702-42d3-ae65-e9cc58e5a62a")])
    cryptoconf = _get_enriched_cryptoconf(cryptoconf, keychain_uid=keychain_uid)

    use_streaming_encryption = random_bool()

    keystore_pool = InMemoryKeystorePool()
    metadata = random.choice([None, dict(a=[123])])

    if use_streaming_encryption and is_cryptainer_cryptoconf_streamable(cryptoconf):
        cryptainer_filepath = tmp_path / "mygoodcryptainer.crypt"
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=payload,
            cryptainer_filepath=cryptainer_filepath,
            cryptoconf=cryptoconf,
            cryptainer_metadata=metadata,
            keystore_pool=keystore_pool,
        )
        cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
    else:
        cryptainer = encrypt_payload_into_cryptainer(
            payload=payload,
            cryptoconf=cryptoconf,
            cryptainer_metadata=metadata,
            keystore_pool=keystore_pool,
        )

    assert cryptainer["keychain_uid"]
    if keychain_uid:
        assert cryptainer["keychain_uid"] == keychain_uid

    local_keypair_identifiers = keystore_pool.get_local_keyfactory()._cached_keypairs
    print(">>> Test local_keypair_identifiers ->", list(local_keypair_identifiers.keys()))

    trustee_dependencies = gather_trustee_dependencies(cryptainers=[cryptainer])
    print("GOTTEN DEPENDENCIES:")
    pprint(trustee_dependencies)
    print("THEORETICAL DEPENDENCIES:")
    pprint(trustee_dependencies_builder(cryptainer["keychain_uid"]))

    assert trustee_dependencies == trustee_dependencies_builder(cryptainer["keychain_uid"])

    # Check that all referenced keys were really created during encryption (so keychain_uid overriding works fine)
    for trustee_dependency_structs in trustee_dependencies.values():
        for trustee_dependency_struct in trustee_dependency_structs.values():
            trustee_conf, keypairs_identifiers = trustee_dependency_struct
            trustee = get_trustee_proxy(trustee_conf, keystore_pool=keystore_pool)
            for keypairs_identifier in keypairs_identifiers:
                assert trustee.fetch_public_key(**keypairs_identifier, must_exist=True)

    all_authorization_results = request_decryption_authorizations(
        trustee_dependencies=trustee_dependencies, request_message="Decryption needed", keystore_pool=keystore_pool
    )

    # Generic check of data structure
    for authorization_results in all_authorization_results.values():
        assert not authorization_results["has_errors"]
        assert "accepted" in authorization_results["response_message"]
        keypair_statuses = authorization_results["keypair_statuses"]
        assert keypair_statuses["accepted"]
        for keypair_identifiers in keypair_statuses["accepted"]:
            assert keypair_identifiers["key_algo"] in SUPPORTED_CIPHER_ALGOS
            assert isinstance(keypair_identifiers["keychain_uid"], UUID)
        assert not keypair_statuses["authorization_missing"]
        assert not keypair_statuses["missing_passphrase"]
        assert not keypair_statuses["missing_private_key"]

    verify_integrity_tags = random_bool()
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer=cryptainer, keystore_pool=keystore_pool, verify_integrity_tags=verify_integrity_tags
    )
    is_payload_authenticated = (
        verify_integrity_tags
        and any(layer["payload_cipher_algo"] != "AES_CBC" for layer in cryptoconf["payload_cipher_layers"])
    ) or bool(
        cryptoconf.get("payload_plaintext_signatures")
        or any(get_payload_ciphertext_signatures(layer) for layer in cryptoconf["payload_cipher_layers"])
    )
    if is_payload_authenticated:
        assert not operation_report.get_error_entries()
        assert not operation_report.get_error_count()
        assert not operation_report.has_errors()
    else:
        assert [entry["entry_message"] for entry in operation_report.get_error_entries()] == [
            UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE
        ]
    # pprint.pprint(result, width=120)
    assert result_payload == payload

    result_metadata = extract_metadata_from_cryptainer(cryptainer=cryptainer)
    assert result_metadata == metadata

    # Invalid Cryptainer Format
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    cryptainer["cryptainer_format"] = "OAJKB"
    with pytest.raises(SchemaValidationError, match="Unknown cryptainer format"):
        decrypt_payload_from_cryptainer(cryptainer=cryptainer)


def _decrypt_cipherdict_with_trustee_then_encryt_with_response_key(
    foreign_keystore, cipherdict, keychain_uid, cipher_algo, response_key_algo, response_public_key, passphrases
):
    trustee_api = TrusteeApi(keystore=foreign_keystore)

    key_struct_bytes = trustee_api.decrypt_with_private_key(
        keychain_uid=keychain_uid, cipher_algo=cipher_algo, cipherdict=cipherdict, passphrases=passphrases
    )

    public_key = load_asymmetric_key_from_pem_bytestring(key_pem=response_public_key, key_algo=cipher_algo)

    response_data_dict = encrypt_bytestring(
        plaintext=key_struct_bytes, cipher_algo=response_key_algo, key_dict=dict(key=public_key)
    )
    response_data = dump_to_json_bytes(response_data_dict)

    return response_data


def _build_fake_gateway_revelation_request_list(revelation_requests_info):
    revelation_requests_successful = []

    for revelation_request_info in revelation_requests_info:
        cipherdict = load_from_json_bytes(revelation_request_info["symkey_ciphertext"])
        foreign_keystore = revelation_request_info["foreign_keystore"]

        # Authenticator has a single key pair that was used for data encryption
        keychain_uid = revelation_request_info["public_keys"][0]["keychain_uid"]
        cipher_algo = revelation_request_info["public_keys"][0]["key_algo"]
        key_value = revelation_request_info["public_keys"][0]["key_value"]

        response_key_algo = revelation_request_info["response_key_algo"]
        response_public_key = revelation_request_info["response_public_key"]

        passphrase = revelation_request_info["passphrase"]

        symkey_decryption_response_data = _decrypt_cipherdict_with_trustee_then_encryt_with_response_key(
            foreign_keystore, cipherdict, keychain_uid, cipher_algo, response_key_algo, response_public_key, passphrase
        )

        revelation_request_successful = {
            "target_public_authenticator": [
                {
                    "keystore_owner": revelation_request_info["keystore_owner"],
                    "keystore_uid": revelation_request_info["keystore_uid"],
                    "public_keys": revelation_request_info["public_keys"],
                }
            ],
            "revelation_request_uid": generate_uuid0(),
            "revelation_requestor_uid": revelation_request_info["revelation_requestor_uid"],
            "revelation_request_description": "Description",
            "revelation_response_public_key": revelation_request_info["response_public_key"],
            "revelation_response_keychain_uid": revelation_request_info["response_keychain_uid"],
            "revelation_response_key_algo": revelation_request_info["response_key_algo"],
            "revelation_request_status": "ACCEPTED",
            "symkey_decryption_requests": [
                {
                    "target_public_authenticator_key": [
                        {"keychain_uid": keychain_uid, "key_algo": cipher_algo, "key_value": key_value}
                    ],
                    "cryptainer_uid": revelation_request_info["cryptainer_uid"],
                    "cryptainer_metadata": revelation_request_info["cryptainer_metadata"],
                    "symkey_decryption_request_data": revelation_request_info["symkey_ciphertext"],
                    "symkey_decryption_response_data": symkey_decryption_response_data,
                    "symkey_decryption_status": "DECRYPTED",
                }
            ],
        }

        revelation_requests_successful.append(revelation_request_successful)

    return revelation_requests_successful


def _patched_gateway_revelation_request_list(return_value=None):
    return mock.patch(
        "wacryptolib.jsonrpc_client.JsonRpcProxy.list_requestor_revelation_requests",
        create=True,
        return_value=return_value,
    )


def _create_keystore_and_keypair_protected_by_passphrase_in_foreign_keystore(keystore_uid, keychain_uid, passphrase):
    # Create fake keystore in foreign key
    keystore_pool = InMemoryKeystorePool()
    keystore_pool._register_fake_imported_storage_uids(storage_uids=[keystore_uid])

    foreign_keystore = keystore_pool.get_foreign_keystore(keystore_uid)
    generate_keypair_for_storage(
        key_algo="RSA_OAEP", keystore=foreign_keystore, keychain_uid=keychain_uid, passphrase=passphrase
    )

    # Get Trustee id
    key_cipher_trustee = dict(trustee_type="authenticator", keystore_uid=keystore_uid, keystore_owner="owner")

    return keystore_pool, foreign_keystore, key_cipher_trustee


# Create a response keypair in localkeyfactory to encrypt the decrypted symkeys and for each crypatiner trustee create
# the information needed to generate a successful decryption request
def _create_response_keyair_in_local_keyfactory_and_build_fake_revelation_request_info(
    revelation_requestor_uid, cryptainers_with_names, keystore_pool, list_shard_trustee_id
):
    # Create response key pair in local key factory
    local_keystore = keystore_pool.get_local_keyfactory()
    response_keychain_uid = generate_uuid0()
    generate_keypair_for_storage(key_algo="RSA_OAEP", keystore=local_keystore, keychain_uid=response_keychain_uid)
    response_public_key = local_keystore.get_public_key(keychain_uid=response_keychain_uid, key_algo="RSA_OAEP")

    decryptable_symkeys_per_trustee = gather_decryptable_symkeys(cryptainers_with_names=cryptainers_with_names)

    revelation_requests_info = []
    for shard_trustee_id, passphrase in list_shard_trustee_id:
        trustee_data, symkey_revelation_requests = decryptable_symkeys_per_trustee[shard_trustee_id]
        keystore_uid = trustee_data["keystore_uid"]
        keychain_uid = symkey_revelation_requests[0]["keychain_uid"]

        foreign_keystore = keystore_pool.get_foreign_keystore(keystore_uid)

        # Get a key value of trustee public key
        key_value = foreign_keystore.get_public_key(keychain_uid=keychain_uid, key_algo="RSA_OAEP")

        revelation_request_info = {
            "revelation_requestor_uid": revelation_requestor_uid,
            "keystore_uid": keystore_uid,
            "keystore_owner": trustee_data["keystore_uid"],
            "public_keys": [
                {
                    "keychain_uid": symkey_revelation_requests[0]["keychain_uid"],
                    "key_algo": symkey_revelation_requests[0]["key_algo"],
                    "key_value": key_value,
                }
            ],
            "response_public_key": response_public_key,
            "response_keychain_uid": response_keychain_uid,
            "response_key_algo": "RSA_OAEP",
            "cryptainer_uid": symkey_revelation_requests[0]["cryptainer_uid"],
            "cryptainer_metadata": symkey_revelation_requests[0]["cryptainer_metadata"],
            "symkey_ciphertext": symkey_revelation_requests[0]["symkey_decryption_request_data"],
            "foreign_keystore": foreign_keystore,
            "passphrase": [passphrase],
        }
        revelation_requests_info.append(revelation_request_info)

    return revelation_requests_info


def _check_operation_report_entry(
    operation_report, entry_type, entry_criticity, entry_msg_match, exception_class=None, occurrence_count=1
):
    real_occurrence_count = 0

    print("REPORT LIST:")
    print(operation_report.format_entries())

    for entry in operation_report.get_all_entries():
        try:
            assert entry["entry_type"] == entry_type
            assert entry["entry_criticity"] == entry_criticity
            assert entry_msg_match.lower() in entry["entry_message"].lower()

            if exception_class is not None:
                real__exception_class = entry["entry_exception"].__class__  # EXACT match, not "issubclass"!
                assert real__exception_class == exception_class
            else:
                assert entry["entry_exception"] is None

            real_occurrence_count += 1
        except AssertionError:
            pass  # It was not the entry we searched for

    assert real_occurrence_count == occurrence_count


def test_cryptainer_decryption_with_trustees_not_supporting_algo():
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=payload, cryptoconf=SIMPLE_SHAMIR_CRYPTOCONF, cryptainer_metadata=None
    )

    original_decrypt_with_private_key = TrusteeApi.decrypt_with_private_key
    call_count = 0

    def _decrypt_with_private_key_sometimes_unsupported(self, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count <= 2:  # Shamir shards are decrypted first, and 3 of the 5 are enough
            raise AlgorithmNotSupported("Unsupported algorithm %r" % kwargs["cipher_algo"])
        return original_decrypt_with_private_key(self, **kwargs)

    with patch.object(TrusteeApi, "decrypt_with_private_key", _decrypt_with_private_key_sometimes_unsupported):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer=cryptainer)

    assert result_payload == payload  # Only the branches of the unsupporting trustee were lost
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="Algorithm not supported by trustee",
        exception_class=AlgorithmNotSupported,
        occurrence_count=2,
    )


def _get_unfinished_cryptoconf(payload_cipher_algos):
    return dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo=payload_cipher_algo,
                key_cipher_layers=[
                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                ],
                payload_ciphertext_signatures=[
                    dict(
                        payload_digest_algo="SHA256",
                        payload_signature_algo="ECC_DSS",
                        payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                    )
                ],
            )
            for payload_cipher_algo in payload_cipher_algos
        ],
        payload_plaintext_signatures=[
            dict(
                payload_digest_algo="SHA512",
                payload_signature_algo="ECC_DSS",
                payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
            )
        ],
    )


@pytest.mark.parametrize("cryptainer_filename", ["rec.crypt.json", "rec.crypt.cbor", "rec.flightbox"])
@pytest.mark.parametrize(
    "payload_cipher_algos",
    [["AES_CBC"], ["AES_EAX"], ["CHACHA20_POLY1305"], ["AES_CBC", "CHACHA20_POLY1305"], ["CHACHA20_POLY1305", "AES_CBC"]],
)
def test_unfinished_cryptainer_decryption(tmp_path, payload_cipher_algos, cryptainer_filename):
    keystore_pool = InMemoryKeystorePool()
    cryptoconf = _get_unfinished_cryptoconf(payload_cipher_algos)
    plaintext = b"A" * 1000 + b"B" * 37
    has_cbc_layer = "AES_CBC" in payload_cipher_algos

    cryptainer_filepath = tmp_path / cryptainer_filename
    pipeline = CryptainerEncryptionPipeline(
        cryptainer_filepath,
        cryptoconf=cryptoconf,
        cryptainer_metadata={"place": "home"},
        signature_policy=None,
        keystore_pool=keystore_pool,
        dump_initial_cryptainer=True,
    )
    pipeline.encrypt_chunk(plaintext[:500])
    pipeline.encrypt_chunk(plaintext[500:])
    pipeline._output_data_stream.flush()  # Like the system would, sooner or later, before the crash
    savegame_filepath = tmp_path / (cryptainer_filename + "~")
    unfinished_cryptainer = load_cryptainer_from_filesystem(savegame_filepath, include_payload_ciphertext=True)
    assert unfinished_cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED

    # Refused by default, with an explicit message
    for cryptainer in (unfinished_cryptainer, ensure_validated_cryptainer(unfinished_cryptainer, require_inline_payload=False)):
        with pytest.raises(SchemaValidationError, match="unfinished.*allow_unfinished=True"):
            decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)

    result, operation_report = decrypt_payload_from_cryptainer(
        unfinished_cryptainer, keystore_pool=keystore_pool, allow_unfinished=True
    )
    assert result is not None
    assert plaintext.startswith(result)
    if has_cbc_layer:
        assert len(result) == 1024  # The last incomplete block was never encrypted
    else:
        assert len(result) == len(plaintext)  # Stream ciphers output everything at once

    entries = operation_report.get_error_entries()
    assert entries[0]["entry_message"] == UNFINISHED_CRYPTAINER_ENTRY_MESSAGE
    assert entries[0]["entry_criticity"] == DecryptionErrorCriticity.ERROR
    assert len(entries) == 1 + len(payload_cipher_algos)  # No signature errors, signatures don't exist yet
    for entry, payload_cipher_algo in zip(entries[1:], reversed(payload_cipher_algos)):
        assert entry["entry_criticity"] == DecryptionErrorCriticity.WARNING
        assert entry["entry_message"].startswith(
            "Integrity of %s payload cipher layer not verified" % payload_cipher_algo
        )
        assert ("trailing ciphertext byte(s)" in entry["entry_message"]) == (payload_cipher_algo == "AES_CBC")

    # Once finished, the same cryptainer decrypts normally, with or without allow_unfinished
    pipeline.finalize_cryptainer()
    finished_cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
    for allow_unfinished in (False, True):
        result, operation_report = decrypt_payload_from_cryptainer(
            finished_cryptainer, keystore_pool=keystore_pool, allow_unfinished=allow_unfinished
        )
        assert result == plaintext
        assert not operation_report.get_error_entries()


def test_unfinished_cryptainer_decryption_edge_cases():
    keystore_pool = InMemoryKeystorePool()
    plaintext = b"0123456789abcdef" * 4  # Whole blocks
    finished_cryptainer = encrypt_payload_into_cryptainer(
        plaintext,
        cryptoconf=_get_unfinished_cryptoconf(["AES_CBC"]),
        cryptainer_metadata=None,
        keystore_pool=keystore_pool,
    )

    # A complete payload, whose finalization was interrupted before the final dump, keeps its CBC padding
    unfinished_cryptainer = copy.deepcopy(dict(finished_cryptainer))
    unfinished_cryptainer["cryptainer_state"] = CRYPTAINER_STATES.STARTED
    unfinished_cryptainer["payload_cipher_layers"][0]["payload_macs"] = None
    result, operation_report = decrypt_payload_from_cryptainer(
        unfinished_cryptainer, keystore_pool=keystore_pool, allow_unfinished=True
    )
    assert result == plaintext + b"\x10" * 16
    assert "0 trailing ciphertext byte(s)" in operation_report.get_error_entries()[1]["entry_message"]

    # Truncated ciphertexts, down to an empty one
    for length, expected_result in [(70, plaintext + b"\x10" * 16), (79, plaintext + b"\x10" * 16), (15, b""), (0, b"")]:
        truncated_cryptainer = copy.deepcopy(unfinished_cryptainer)
        ciphertext = truncated_cryptainer["payload_ciphertext_struct"]["ciphertext_value"]
        truncated_cryptainer["payload_ciphertext_struct"]["ciphertext_value"] = ciphertext[:length]
        result, operation_report = decrypt_payload_from_cryptainer(
            truncated_cryptainer, keystore_pool=keystore_pool, allow_unfinished=True
        )
        assert result == expected_result[: length // 16 * 16]
        assert "%d trailing ciphertext byte(s)" % (length % 16) in operation_report.get_error_entries()[1]["entry_message"]

    # A token validated with allow_unfinished doesn't let an unfinished cryptainer through a strict decryption
    token = ensure_validated_cryptainer(unfinished_cryptainer, allow_unfinished=True)
    assert token.unfinished_tolerated
    with pytest.raises(SchemaValidationError):
        ensure_validated_cryptainer(token)
    with pytest.raises(SchemaValidationError, match="allow_unfinished=True"):
        decrypt_payload_from_cryptainer(token, keystore_pool=keystore_pool)

    # Payload MACs stay required in finished cryptainers, and the state alone doesn't change decryption
    broken_cryptainer = copy.deepcopy(dict(finished_cryptainer))
    broken_cryptainer["payload_cipher_layers"][0]["payload_macs"] = None
    with pytest.raises(SchemaValidationError):
        decrypt_payload_from_cryptainer(broken_cryptainer, keystore_pool=keystore_pool, allow_unfinished=True)


def _get_one_of_two_shards_cryptoconf(signature_trustee=None):
    shard = dict(key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)])
    payload_plaintext_signatures = []
    if signature_trustee:
        payload_plaintext_signatures.append(
            dict(payload_digest_algo="SHA256", payload_signature_algo="DSA_DSS", payload_signature_trustee=signature_trustee)
        )
    return dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=1,
                        key_shared_secret_shards=[shard, copy.deepcopy(shard)],
                    )
                ],
                payload_ciphertext_signatures=[],
            )
        ],
        payload_plaintext_signatures=payload_plaintext_signatures,
    )


def test_cryptainer_decryption_with_unavailable_key_trustees():
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(
        payload=payload, cryptoconf=_get_one_of_two_shards_cryptoconf(), cryptainer_metadata=None,
        keystore_pool=DUMMY_KEYSTORE_POOL,
    )
    unreachable_url = "http://127.0.0.1:9/"

    # The first shard trustee, rewritten to an unreachable server, only loses its own branch
    unreachable_cryptainer = copy.deepcopy(cryptainer)
    first_shard_layer = unreachable_cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0][
        "key_shared_secret_shards"][0]["key_cipher_layers"][0]
    first_shard_layer["key_cipher_trustee"] = dict(trustee_type="jsonrpc_api", jsonrpc_url=unreachable_url)
    with responses.RequestsMock() as requests_mock:
        requests_mock.add(responses.POST, unreachable_url, body=requests.exceptions.ConnectionError("Unreachable"))
        result_payload, operation_report = decrypt_payload_from_cryptainer(unreachable_cryptainer)
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="Trustee jsonrpc_api@%s failed decrypting key" % unreachable_url,
        exception_class=TransportError,
    )

    # A server answering with an error of unknown status slugs (re-raised as the fallback Exception) is reported too
    with patch.object(JsonRpcProxy, "__getattr__", side_effect=lambda name: mock.Mock(side_effect=Exception("Boom"))):
        result_payload, operation_report = decrypt_payload_from_cryptainer(unreachable_cryptainer)
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="failed decrypting key",
        exception_class=Exception,
    )

    # A missing authenticator keystore, or a local trustee failing with an OSError, is reported as well
    missing_keystore_cryptainer = copy.deepcopy(cryptainer)
    missing_keystore_cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_shared_secret_shards"][0][
        "key_cipher_layers"][0]["key_cipher_trustee"] = dict(trustee_type="authenticator", keystore_uid=generate_uuid0())
    result_payload, operation_report = decrypt_payload_from_cryptainer(missing_keystore_cryptainer)
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="Trustee key storage not found (authenticator@",
        exception_class=KeystoreDoesNotExist,
    )

    original_decrypt_with_private_key = TrusteeApi.decrypt_with_private_key
    for exception, expected_message in [
        (OSError("Disk unplugged"), "Trustee local_keyfactory failed decrypting key"),
        (AuthorizationError("Not yet approved"), "Decryption not authorized by trustee local_keyfactory"),
    ]:
        call_count = 0

        def _decrypt_with_private_key_failing_first(self, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise exception
            return original_decrypt_with_private_key(self, **kwargs)

        with patch.object(TrusteeApi, "decrypt_with_private_key", _decrypt_with_private_key_failing_first):
            result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
        assert result_payload == payload
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.WARNING,
            entry_msg_match=expected_message,
            exception_class=type(exception),
        )


def test_payload_authenticity_reporting_and_expected_signers():
    """Payloads that nothing authenticates are reported, failed signatures are errors, and signers can be pinned."""
    keystore_pool = InMemoryKeystorePool()
    payload = b"some payload"
    rsa_layer = dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    signature_conf = dict(
        payload_digest_algo="SHA256", payload_signature_algo="ECC_DSS", payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER
    )

    def _encrypt(payload_cipher_algos, ciphertext_signatures=(), plaintext_signatures=()):
        cryptoconf = dict(
            payload_cipher_layers=[
                dict(
                    payload_cipher_algo=payload_cipher_algo,
                    key_cipher_layers=[rsa_layer],
                    payload_ciphertext_signatures=list(ciphertext_signatures),
                )
                for payload_cipher_algo in payload_cipher_algos
            ],
        )
        if plaintext_signatures:
            cryptoconf["payload_plaintext_signatures"] = list(plaintext_signatures)
        return copy.deepcopy(  # Plain dict, validated tokens must not be mutated
            encrypt_payload_into_cryptainer(
                payload, cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
            )
        )

    def _get_error_entry_summaries(cryptainer, **kwargs):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer, keystore_pool=keystore_pool, **kwargs
        )
        assert result_payload == payload  # Reported problems are never fatal
        return [
            (entry["entry_type"], entry["entry_criticity"], entry["entry_message"])
            for entry in operation_report.get_error_entries()
        ]

    unauthenticated_entry = (
        DecryptionErrorType.SIGNATURE_ERROR, DecryptionErrorCriticity.WARNING, UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE
    )

    # Without AEAD layer nor verified signature, the payload is reported as unauthenticated
    aes_cbc_cryptainer = _encrypt(["AES_CBC"])
    assert _get_error_entry_summaries(aes_cbc_cryptainer) == [unauthenticated_entry]
    chacha_cryptainer = _encrypt(["CHACHA20_POLY1305"])
    assert _get_error_entry_summaries(chacha_cryptainer) == []
    assert _get_error_entry_summaries(chacha_cryptainer, verify_integrity_tags=False) == [unauthenticated_entry]
    assert _get_error_entry_summaries(_encrypt(["AES_CBC", "AES_EAX"])) == []

    # A verified signature authenticates an AES_CBC payload, a failed one is an ERROR
    for signature_kwargs in (dict(ciphertext_signatures=[signature_conf]), dict(plaintext_signatures=[signature_conf])):
        signed_cryptainer = _encrypt(["AES_CBC"], **signature_kwargs)
        assert _get_error_entry_summaries(signed_cryptainer) == []
        if "payload_plaintext_signatures" in signed_cryptainer:
            signature_struct = signed_cryptainer["payload_plaintext_signatures"][0]["payload_signature_struct"]
        else:
            signature_struct = signed_cryptainer["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0][
                "payload_signature_struct"
            ]
        signature_value = signature_struct["signature_value"]
        signature_struct["signature_value"] = bytes([signature_value[0] ^ 1]) + signature_value[1:]
        error_entry_summaries = _get_error_entry_summaries(signed_cryptainer)
        assert len(error_entry_summaries) == 2, error_entry_summaries
        assert error_entry_summaries[0][:2] == (DecryptionErrorType.SIGNATURE_ERROR, DecryptionErrorCriticity.ERROR)
        assert "Failed signature verification ECC_DSS" in error_entry_summaries[0][2]
        assert error_entry_summaries[1] == unauthenticated_entry

    # Expected signers: missing ones are errors, others are warnings, whatever the payload cipher
    other_signer = dict(trustee_type=CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE, keystore_uid=generate_uuid0())
    other_signer_id = get_trustee_id(other_signer)
    missing_signer_entry = (
        DecryptionErrorType.SIGNATURE_ERROR,
        DecryptionErrorCriticity.ERROR,
        "No verified signature by expected signer %s" % other_signer_id,
    )
    unexpected_signer_entry = (
        DecryptionErrorType.SIGNATURE_ERROR,
        DecryptionErrorCriticity.WARNING,
        "Signature by unexpected signer local_keyfactory, not taken into account",
    )
    signed_chacha_cryptainer = _encrypt(
        ["CHACHA20_POLY1305"], ciphertext_signatures=[signature_conf], plaintext_signatures=[signature_conf]
    )
    assert _get_error_entry_summaries(signed_chacha_cryptainer, expected_signers=[LOCAL_KEYFACTORY_TRUSTEE_MARKER]) == []
    assert _get_error_entry_summaries(signed_chacha_cryptainer, expected_signers=[other_signer]) == [
        missing_signer_entry,
        unexpected_signer_entry,
    ]
    assert _get_error_entry_summaries(signed_chacha_cryptainer, expected_signers=[]) == [unexpected_signer_entry]
    assert _get_error_entry_summaries(
        signed_chacha_cryptainer, expected_signers=[LOCAL_KEYFACTORY_TRUSTEE_MARKER, other_signer]
    ) == [missing_signer_entry]
    assert _get_error_entry_summaries(chacha_cryptainer, expected_signers=[LOCAL_KEYFACTORY_TRUSTEE_MARKER]) == [
        (
            DecryptionErrorType.SIGNATURE_ERROR,
            DecryptionErrorCriticity.ERROR,
            "No verified signature by expected signer local_keyfactory",
        )
    ]

    # A stripped signature conf, or a failed signature, leaves the expected signer missing
    stripped_cryptainer = copy.deepcopy(signed_chacha_cryptainer)
    del stripped_cryptainer["payload_plaintext_signatures"]
    stripped_cryptainer["payload_cipher_layers"][0]["payload_ciphertext_signatures"] = []
    assert _get_error_entry_summaries(stripped_cryptainer, expected_signers=[LOCAL_KEYFACTORY_TRUSTEE_MARKER]) == [
        (
            DecryptionErrorType.SIGNATURE_ERROR,
            DecryptionErrorCriticity.ERROR,
            "No verified signature by expected signer local_keyfactory",
        )
    ]
    signed_aes_cbc_cryptainer = _encrypt(["AES_CBC"], ciphertext_signatures=[signature_conf])
    signature_struct = signed_aes_cbc_cryptainer["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0][
        "payload_signature_struct"
    ]
    signature_struct["signature_value"] = signature_struct["signature_value"][::-1]
    error_entry_summaries = _get_error_entry_summaries(
        signed_aes_cbc_cryptainer, expected_signers=[LOCAL_KEYFACTORY_TRUSTEE_MARKER]
    )
    assert [summary[:2] for summary in error_entry_summaries] == [
        (DecryptionErrorType.SIGNATURE_ERROR, DecryptionErrorCriticity.ERROR),  # Failed verification
        (DecryptionErrorType.SIGNATURE_ERROR, DecryptionErrorCriticity.WARNING),  # Unauthenticated payload
        (DecryptionErrorType.SIGNATURE_ERROR, DecryptionErrorCriticity.ERROR),  # Missing expected signer
    ], error_entry_summaries

    # Also available through the decryptor
    decryptor = CryptainerDecryptor(keystore_pool=keystore_pool)
    result_payload, operation_report = decryptor.decrypt_payload(signed_chacha_cryptainer, expected_signers=[other_signer])
    assert result_payload == payload
    assert operation_report.get_error_count() == 2


def test_cryptainer_decryption_with_unavailable_signature_trustees():
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(
        payload=payload,
        cryptoconf=_get_one_of_two_shards_cryptoconf(signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
        cryptainer_metadata=None,
        keystore_pool=DUMMY_KEYSTORE_POOL,
    )
    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload
    assert not operation_report.has_errors()

    unreachable_url = "http://127.0.0.1:9/"
    for signature_trustee, expected_exception_class in [
        (dict(trustee_type="authenticator", keystore_uid=generate_uuid0()), KeystoreDoesNotExist),
        (dict(trustee_type="jsonrpc_api", jsonrpc_url=unreachable_url), TransportError),
    ]:
        altered_cryptainer = copy.deepcopy(cryptainer)
        altered_cryptainer["payload_plaintext_signatures"][0]["payload_signature_trustee"] = signature_trustee
        with responses.RequestsMock(assert_all_requests_are_fired=False) as requests_mock:
            requests_mock.add(responses.POST, unreachable_url, body=requests.exceptions.ConnectionError("Unreachable"))
            result_payload, operation_report = decrypt_payload_from_cryptainer(altered_cryptainer)
        assert result_payload == payload  # Decrypted, the signature failure being reported
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.SIGNATURE_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match="Public signature key DSA_DSS/%s not obtained from trustee" % cryptainer["keychain_uid"],
            exception_class=expected_exception_class,
        )


def test_cryptainer_decryption_rare_cipher_errors(tmp_path):
    keychain_uid = generate_uuid0()

    cryptoconf = dict(
        keychain_uid=keychain_uid,
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo="AES_EAX",
                        key_cipher_layers=[
                            dict(
                                key_cipher_algo="RSA_OAEP",
                                keychain_uid=keychain_uid,
                                key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                            )
                        ],
                    )
                ],
                payload_ciphertext_signatures=[],
            )
        ],
    )

    check_cryptoconf_sanity(cryptoconf=cryptoconf, jsonschema_mode=False)

    # Encrypt payload into cryptainer
    payload = b"sdfsfsdfsdf"

    cryptainer_original = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None
    )
    pprint(cryptainer_original)

    cryptainer = copy.deepcopy(cryptainer_original)

    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload  # SUCCESS

    # Corrupt the integrity tag of the ciphertext
    key_ciphertext = cryptainer["payload_cipher_layers"][0]["key_ciphertext"]
    key_cipherdict = load_from_json_bytes(key_ciphertext)
    key_cipherdict["tag"] += b"xxx"
    cryptainer["payload_cipher_layers"][0]["key_ciphertext"] = dump_to_json_bytes(key_cipherdict)

    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert not result_payload

    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="decrypting key with symmetric algorithm AES_EAX",
        exception_class=DecryptionIntegrityError,
    )
    assert operation_report.get_error_count() == 2
    assert operation_report.has_errors()

    # ---

    cryptainer = copy.deepcopy(cryptainer_original)
    key_ciphertext = cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_ciphertext"]
    key_cipherdict = load_from_json_bytes(key_ciphertext)
    key_cipherdict["ciphertext_chunks"][0] += b"xxx"
    cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_ciphertext"] = dump_to_json_bytes(
        key_cipherdict
    )

    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert not result_payload

    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="decrypting key with asymmetric algorithm",
        exception_class=DecryptionError,
    )
    assert operation_report.get_error_count() == 2


def test_cryptainer_decryption_with_malformed_revealed_key_cipherdicts():
    # Each shard has 2 RSA_OAEP layers, so the inner cipherdict is only revealed by the first decryption
    double_rsa_layers = [
        dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
        dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
    ]
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=2,
                        key_shared_secret_shards=[dict(key_cipher_layers=double_rsa_layers)] * 4,
                    )
                ],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None)

    # Each trustee call decrypts the outer layer of a shard, if the revealed inner cipherdict is valid
    for forged_inner_cipherdicts in [
        (b"\xffnot json", b"[" * 100000),  # Unparseable, the second one being too deeply nested for the json decoder
        (dump_to_json_bytes({"ciphertext": b"abc"}), dump_to_json_bytes({"ciphertext_chunks": [123]})),  # Invalid
    ]:
        call_count = 0

        def _count_calls(key_struct_bytes):
            nonlocal call_count
            call_count += 1
            return key_struct_bytes

        forged_results = {
            1: _forge_key_struct_bytes(forged_inner_cipherdicts[0]),
            2: _forge_key_struct_bytes(forged_inner_cipherdicts[1]),
            **{idx: _count_calls for idx in range(3, 10)},
        }
        with _patch_trustee_decryption_results(forged_results):
            result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)

        assert result_payload == payload  # Only the branches of the 2 forged shards were lost
        assert call_count == 4  # The 2 layers of the 2 remaining shards, forged cipherdicts never reached a trustee
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match="Malformed key cipherdict for algorithm RSA_OAEP",
            exception_class=DecryptionError,
            occurrence_count=2,
        )


def test_cryptainer_decryption_with_revealed_shared_secret_of_wrong_shard_count():
    # The shared secret cipherdict is only revealed by the decryption of the outer RSA_OAEP layer
    rsa_layer = dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=1,
                        key_shared_secret_shards=[dict(key_cipher_layers=[rsa_layer])] * 2,
                    ),
                    rsa_layer,
                ],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None)
    assert decrypt_payload_from_cryptainer(cryptainer)[0] == payload

    for alter_shard_ciphertexts, expected_counts in [
        (lambda shard_ciphertexts: shard_ciphertexts[:1], (1, 2)),  # zip() would just decrypt the first shard
        (lambda shard_ciphertexts: shard_ciphertexts + shard_ciphertexts[:1], (3, 2)),  # Or ignore the extra one
    ]:

        def _alter_shared_secret_cipherdict(key_struct_bytes):
            key_struct = load_from_json_bytes(key_struct_bytes)
            key_cipherdict = load_from_json_bytes(key_struct["key_bytes"])
            key_cipherdict["shard_ciphertexts"] = alter_shard_ciphertexts(key_cipherdict["shard_ciphertexts"])
            return _forge_key_struct_bytes(dump_to_json_bytes(key_cipherdict))

        with _patch_trustee_decryption_results({1: _alter_shared_secret_cipherdict}):
            result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
        assert result_payload is None
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match="Shared secret has %d shard ciphertexts for %d configured shards" % expected_counts,
            exception_class=None,
        )


def _forge_key_struct_bytes(key_bytes):
    return dump_to_json_bytes(dict(key_bytes=key_bytes, cryptainer_metadata=None))


def _patch_trustee_decryption_results(forged_results: dict):
    """Make the Nth (1-based) trustee decryptions return forged key structs, like forged ciphertexts would do,
    since anyone can encrypt data with the public key of a trustee."""
    original_decrypt_with_private_key = TrusteeApi.decrypt_with_private_key
    call_count = 0

    def _decrypt_with_private_key_sometimes_forged(self, **kwargs):
        nonlocal call_count
        call_count += 1
        key_struct_bytes = original_decrypt_with_private_key(self, **kwargs)
        forged_result = forged_results.get(call_count)
        return forged_result(key_struct_bytes) if callable(forged_result) else (forged_result or key_struct_bytes)

    return patch.object(TrusteeApi, "decrypt_with_private_key", _decrypt_with_private_key_sometimes_forged)


def test_cryptainer_decryption_with_forged_decrypted_structures():
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=payload, cryptoconf=SIMPLE_SHAMIR_CRYPTOCONF, cryptainer_metadata=None
    )

    # Malformed key structs and shards only lose their own branch, since 3 of the 5 shards are enough
    forged_results = {1: b"garbage", 2: _forge_key_struct_bytes(dump_to_json_bytes(["abc", 1]))}
    with _patch_trustee_decryption_results(forged_results):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Failed decrypting key with asymmetric algorithm RSA_OAEP",
        exception_class=DecryptionError,
    )
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Malformed shared secret shard",
        exception_class=DecryptionError,
    )

    # Shards which can't be recombined (here, of inconsistent lengths) are reported too
    forged_results = {
        2: _forge_key_struct_bytes(dump_to_json_bytes([2, b"x" * 16])),  # Shorter than the real shards
    }
    with _patch_trustee_decryption_results(forged_results):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Shards could not be recombined",
        exception_class=ValueError,
    )

    # A malformed payload symkey (here, lacking its AES_CBC "iv") is reported too
    forged_results = {4: _forge_key_struct_bytes(dump_to_json_bytes({"key": b"x" * 32}))}  # After the 3 shards
    with _patch_trustee_decryption_results(forged_results):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Failed symmetric decryption (AES_CBC)",
        exception_class=DecryptionError,
    )


def test_cryptainer_decryption_errors_never_disclose_decrypted_key_material():
    # Like a 1-of-1 shared secret restructured by an attacker, so that a decrypted symkey dict gets checked as a shard
    one_shard_cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=1,
                        key_shared_secret_shards=[
                            dict(
                                key_cipher_layers=[
                                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                                ]
                            )
                        ],
                    )
                ],
                payload_signatures=[],
            )
        ]
    )
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"some secret payload", cryptoconf=one_shard_cryptoconf, cryptainer_metadata=None
    )
    secret_key = bytes(range(0xA0, 0xC0))
    secret_nonce = bytes(range(0x00, 0x0C))
    revealed_symkey_bytes = dump_to_json_bytes({"key": secret_key, "nonce": secret_nonce})

    for forged_key_bytes, expected_exception_message in [
        (revealed_symkey_bytes, "Invalid shared secret shard (got dict of length 2)"),  # Rejected by the schema
        (revealed_symkey_bytes[:-1], "Unparseable shared secret shard, in format 'json' (JSONDecodeError, "),
    ]:
        log_stream = io.StringIO()
        log_handler = logging.StreamHandler(log_stream)
        wacryptolib_logger = logging.getLogger("wacryptolib")
        previous_log_level = wacryptolib_logger.level
        wacryptolib_logger.addHandler(log_handler)
        wacryptolib_logger.setLevel(logging.DEBUG)
        try:
            with _patch_trustee_decryption_results({1: _forge_key_struct_bytes(forged_key_bytes)}):
                result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
        finally:
            wacryptolib_logger.removeHandler(log_handler)
            wacryptolib_logger.setLevel(previous_log_level)
        assert "Malformed shared secret shard" in log_stream.getvalue()  # Debug logs were captured
        assert result_payload is None
        (entry,) = [e for e in operation_report.get_error_entries() if "Malformed shared secret shard" in e["entry_message"]]
        exception = entry["entry_exception"]
        assert isinstance(exception, DecryptionError)
        assert expected_exception_message in str(exception)
        assert exception.__cause__ is None and exception.__context__ is None  # No chained parser or schema error

        disclosed_texts = [operation_report.format_entries(), repr(exception), str(exception), log_stream.getvalue()]
        for secret in (secret_key, secret_nonce):
            for fragment in (secret[:3], secret[-3:]):
                for disclosed_text in disclosed_texts:
                    assert repr(fragment)[2:-1] not in disclosed_text  # E.g. "\xa0\xa1\xa2"
        assert not any(marker in disclosed_text for marker in ("'key'", "$binary") for disclosed_text in disclosed_texts)


def _forge_shard_index(shard_index_json: bytes):
    """Return a trustee decryption result forger, replacing the index of the real shard with raw JSON."""

    def _forge(key_struct_bytes):
        key_struct = load_from_json_bytes(key_struct_bytes)
        real_index, shard_bytes = load_from_json_bytes(key_struct["key_bytes"])
        forged_shard = re.sub(rb"^\[%d," % real_index, b"[" + shard_index_json + b",", key_struct["key_bytes"])
        assert forged_shard != key_struct["key_bytes"]
        return _forge_key_struct_bytes(forged_shard)

    return _forge


@pytest.mark.parametrize("shard_index_json", [b"-1", b"0", b"31", b"true", str(2**200).encode("ascii"), b"1.0"])
def test_cryptainer_decryption_with_forged_shard_index(shard_index_json):
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=payload, cryptoconf=SIMPLE_SHAMIR_CRYPTOCONF, cryptainer_metadata=None
    )

    # The first shard is rejected before any recombination, the next 3 shards are enough
    with _patch_trustee_decryption_results({1: _forge_shard_index(shard_index_json)}), \
            patch("wacryptolib._crypto_backend.shamir_128b_combine_func", wraps=_crypto_backend.shamir_128b_combine_func) \
            as shamir_combine_func:
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload
    assert all(index in (2, 3, 4) for call in shamir_combine_func.call_args_list for (index, _chunk) in call.args[0])
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Malformed shared secret shard",
        exception_class=DecryptionError,
    )
    (entry,) = [e for e in operation_report.get_error_entries() if "shard" in e["entry_message"]]
    assert "Invalid shared secret shard" in str(entry["entry_exception"])  # Parsed, but rejected by the schema

    # Without enough other shards, nothing is recombined
    forged_results = {idx: _forge_shard_index(shard_index_json) for idx in (1, 2, 3)}
    with _patch_trustee_decryption_results(forged_results), \
            patch("wacryptolib._crypto_backend.shamir_128b_combine_func", side_effect=AssertionError("Recombined")):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Malformed shared secret shard",
        exception_class=DecryptionError,
        occurrence_count=3,
    )


def test_cryptainer_decryption_with_duplicate_shard_indices():
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=payload, cryptoconf=SIMPLE_SHAMIR_CRYPTOCONF, cryptainer_metadata=None
    )
    first_key_struct_bytes = None

    def _replay_first_key_struct(key_struct_bytes):
        nonlocal first_key_struct_bytes
        first_key_struct_bytes = first_key_struct_bytes or key_struct_bytes
        return first_key_struct_bytes

    # Replayed shards are rejected before any recombination, the 2 last shards complete the threshold
    forged_results = {1: _replay_first_key_struct, 2: _replay_first_key_struct, 3: _replay_first_key_struct}
    with _patch_trustee_decryption_results(forged_results):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Duplicate shared secret shard index 1",
        occurrence_count=2,
    )

    # Same index, different shard bytes (e.g. forged by someone knowing the public key of a trustee)
    first_key_struct_bytes = None
    forged_results = {1: _replay_first_key_struct, 2: _forge_shard_index(b"1")}
    with _patch_trustee_decryption_results(forged_results):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Duplicate shared secret shard index 1",
    )

    # Without enough distinct shards, nothing is recombined
    first_key_struct_bytes = None
    forged_results = {idx: _replay_first_key_struct for idx in range(1, 6)}
    with _patch_trustee_decryption_results(forged_results), \
            patch("wacryptolib._crypto_backend.shamir_128b_combine_func", side_effect=AssertionError("Recombined")):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Duplicate shared secret shard index 1",
        occurrence_count=4,
    )
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="2 valid shard(s) missing",
    )


def test_cryptainer_decryption_with_forged_sub_symkey():
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo="AES_EAX",
                        key_cipher_layers=[
                            dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                        ],
                    )
                ],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None)

    forged_results = {1: _forge_key_struct_bytes(dump_to_json_bytes({"key": 123, "nonce": b"x"}))}
    with _patch_trustee_decryption_results(forged_results):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Error decrypting key with symmetric algorithm AES_EAX",
        exception_class=DecryptionError,
    )


def test_unwrap_malformed_predecrypted_symkeys():
    keystore_pool = InMemoryKeystorePool()
    local_keystore = keystore_pool.get_local_keyfactory()
    response_keychain_uid = generate_uuid0()
    generate_keypair_for_storage(key_algo="RSA_OAEP", keystore=local_keystore, keychain_uid=response_keychain_uid)
    response_public_key = load_asymmetric_key_from_pem_bytestring(
        key_pem=local_keystore.get_public_key(keychain_uid=response_keychain_uid, key_algo="RSA_OAEP"),
        key_algo="RSA_OAEP",
    )

    def _build_symkey_decryption(request_data, response_data):
        revelation_request = dict(revelation_response_keychain_uid=response_keychain_uid,
                                  revelation_response_key_algo="RSA_OAEP")
        return dict(
            revelation_request=revelation_request,
            symkey_decryption_request_data=request_data,
            symkey_decryption_response_data=response_data,
        )

    def _encrypt_for_response_key(plaintext):
        return dump_to_json_bytes(
            encrypt_bytestring(plaintext=plaintext, cipher_algo="RSA_OAEP", key_dict=dict(key=response_public_key))
        )

    valid_key_struct_bytes = _forge_key_struct_bytes(b"symkey")
    successful_symkey_decryptions = [
        _build_symkey_decryption(b"request1", b"garbage"),
        _build_symkey_decryption(b"request2", dump_to_json_bytes({"ciphertext": b"abc"})),
        _build_symkey_decryption(b"request3", _encrypt_for_response_key(b"not a key struct")),
        _build_symkey_decryption(b"request4", _encrypt_for_response_key(valid_key_struct_bytes)),
        _build_symkey_decryption(b"request4", _encrypt_for_response_key(b"second response")),
    ]

    decryptor = CryptainerDecryptor(keystore_pool=keystore_pool)
    operation_report = OperationReport()
    predecrypted_symkey_mapper = decryptor._unwrap_predecrypted_symkeys(
        successful_symkey_decryptions, operation_report=operation_report
    )
    # Every decrypted response is kept, in order, since key structs can only be parsed once their format is known
    assert predecrypted_symkey_mapper == {
        b"request3": [b"not a key struct"],
        b"request4": [valid_key_struct_bytes, b"second response"],
    }

    for entry_msg_match in [
        "Malformed remote symkey/shard cipherdict",
        "Failed decryption of remote symkey/shard RSA_OAEP",
    ]:
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match=entry_msg_match,
            exception_class=DecryptionError,
        )


@pytest.mark.parametrize(
    "inner_key_cipher_layer, expected_entry_type",
    [
        (
            dict(key_cipher_algo="ECIES_X25519", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER),
            DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        ),
        (
            dict(
                key_cipher_algo="AES_EAX",
                key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            ),
            DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
        ),
    ],
)
def test_cryptainer_decryption_with_malformed_revealed_ecies_and_symmetric_key_cipherdicts(
    inner_key_cipher_layer, expected_entry_type
):
    payload = b"some secret payload"
    outer_key_cipher_layer = dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[inner_key_cipher_layer, outer_key_cipher_layer],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None)
    result_payload, _operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload

    # The outer RSA_OAEP decryption reveals a cipherdict lacking a field required by both algos
    forged_results = {1: _forge_key_struct_bytes(dump_to_json_bytes({"ciphertext": b"abc"}))}
    with _patch_trustee_decryption_results(forged_results):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=expected_entry_type,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Malformed key cipherdict for algorithm %s" % inner_key_cipher_layer["key_cipher_algo"],
        exception_class=DecryptionError,
    )


def test_cryptainer_encryption_with_aliased_cryptoconf_layers():
    # The same layer dicts are reused at several places, but each one must store its own key ciphertext
    rsa_layer = dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    chacha_layer = dict(key_cipher_algo="CHACHA20_POLY1305", key_cipher_layers=[rsa_layer])
    payload_cipher_layer = dict(
        payload_cipher_algo="AES_CBC",
        key_cipher_layers=[chacha_layer, chacha_layer, rsa_layer],
        payload_ciphertext_signatures=[],
    )
    cryptoconf = dict(payload_cipher_layers=[payload_cipher_layer, payload_cipher_layer])
    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None)

    assert "key_ciphertext" not in chacha_layer  # Cryptoconf was left untouched
    first_key_cipher_layers = cryptainer["payload_cipher_layers"][0]["key_cipher_layers"]
    assert first_key_cipher_layers[0]["key_ciphertext"] != first_key_cipher_layers[1]["key_ciphertext"]

    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload
    # AES_CBC payload cipher layers, without signatures
    assert [entry["entry_message"] for entry in operation_report.get_error_entries()] == [
        UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE
    ]


def test_cryptainer_validation_of_readable_key_cipherdicts():
    rsa_layer = dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    def _get_chacha_layer():  # Distinct dicts, since corruptions below must target a single location
        return dict(key_cipher_algo="CHACHA20_POLY1305", key_cipher_layers=[rsa_layer])

    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(key_cipher_algo="AES_EAX", key_cipher_layers=[rsa_layer]),
                    dict(  # Outermost shared secret, so its shard ciphertexts are readable
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=1,
                        key_shared_secret_shards=[
                            dict(key_cipher_layers=[rsa_layer]),
                            dict(key_cipher_layers=[_get_chacha_layer(), rsa_layer]),
                        ],
                    ),
                ],
                payload_ciphertext_signatures=[],
            ),
            dict(
                payload_cipher_algo="AES_EAX",
                key_cipher_layers=[
                    dict(  # Inner shared secret, so only the key ciphertexts of its symmetric layers are readable
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=1,
                        key_shared_secret_shards=[dict(key_cipher_layers=[_get_chacha_layer(), rsa_layer])],
                    ),
                    rsa_layer,
                ],
                payload_ciphertext_signatures=[],
            ),
        ]
    )
    payload = b"some secret payload"
    cryptainer_original = copy.deepcopy(  # Gives a plain (non-validated) dict
        encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None)
    )
    check_cryptainer_sanity(cryptainer_original)
    result_payload, _operation_report = decrypt_payload_from_cryptainer(cryptainer_original)
    assert result_payload == payload

    def _corrupt_layer(layer_path, corrupt_key_cipherdict):
        cryptainer = copy.deepcopy(cryptainer_original)
        layer = cryptainer["payload_cipher_layers"]
        for key in layer_path:
            layer = layer[key]
        layer["key_ciphertext"] = corrupt_key_cipherdict(load_from_json_bytes(layer["key_ciphertext"]))
        return cryptainer

    def _corrupt_shard(layer_path, shard_index, shard_ciphertext):
        def _corrupt_key_cipherdict(key_cipherdict):
            key_cipherdict["shard_ciphertexts"][shard_index] = shard_ciphertext
            return dump_to_json_bytes(key_cipherdict)

        return _corrupt_layer(layer_path, _corrupt_key_cipherdict)

    def _drop_shard(key_cipherdict):
        key_cipherdict["shard_ciphertexts"].pop()
        return dump_to_json_bytes(key_cipherdict)

    invalid_rsa_cipherdict = dump_to_json_bytes({"ciphertext": b"abc"})
    for corrupted_cryptainer, error_match in [
        (
            _corrupt_layer([0], lambda _cipherdict: b"[" * 100000),
            r"Unparseable \[SHARED_SECRET\] .* payload_cipher_layers\[0\]/key_ciphertext",
        ),
        (_corrupt_layer([0], _drop_shard), "1 shard ciphertexts for 2 configured shards"),
        (_corrupt_shard([0], 0, b"[1"), r"Unparseable RSA_OAEP .*/shard_ciphertexts\[0\]"),
        (_corrupt_shard([0], 1, invalid_rsa_cipherdict), r"Invalid RSA_OAEP .*/shard_ciphertexts\[1\]"),
        (
            _corrupt_layer([0, "key_cipher_layers", 0], lambda _cipherdict: invalid_rsa_cipherdict),
            r"Invalid RSA_OAEP .* payload_cipher_layers\[0\]/key_cipher_layers\[0\]/key_ciphertext",
        ),
        (
            _corrupt_layer(
                [0, "key_cipher_layers", 1, "key_shared_secret_shards", 1, "key_cipher_layers", 0],
                lambda _cipherdict: invalid_rsa_cipherdict,
            ),
            r"key_shared_secret_shards\[1\]/key_cipher_layers\[0\]/key_ciphertext",
        ),
        (
            _corrupt_layer(
                [1, "key_cipher_layers", 0, "key_shared_secret_shards", 0, "key_cipher_layers", 0],
                lambda _cipherdict: invalid_rsa_cipherdict,
            ),
            r"payload_cipher_layers\[1\]/key_cipher_layers\[0\]/key_shared_secret_shards\[0\]",
        ),
    ]:
        with pytest.raises(SchemaValidationError, match=error_match):
            check_cryptainer_sanity(corrupted_cryptainer)
        with pytest.raises(SchemaValidationError, match=error_match):  # No decryption operation even starts
            decrypt_payload_from_cryptainer(corrupted_cryptainer)


def test_gather_decryptable_symkeys_with_malformed_shared_secret():
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"abc", cryptoconf=SIMPLE_SHAMIR_CRYPTOCONF, cryptainer_metadata=None
    )
    malformed_cryptainer = copy.deepcopy(cryptainer)
    malformed_cryptainer["payload_cipher_layers"][0]["key_ciphertext"] = dump_to_json_bytes({"shard_ciphertexts": 1})

    decryptable_symkeys_per_trustee = gather_decryptable_symkeys(cryptainers_with_names=[("good", cryptainer)])
    assert sum(len(symkeys) for (_trustee_data, symkeys) in decryptable_symkeys_per_trustee.values()) == 5  # Shards

    # Readable cipherdicts are validated upfront along with the cryptainer, like any other part of its structure
    with pytest.raises(SchemaValidationError, match=r"Invalid cryptainer bad: Invalid \[SHARED_SECRET\] key cipherdict"):
        gather_decryptable_symkeys(cryptainers_with_names=[("bad", malformed_cryptainer), ("good", cryptainer)])


def test_operation_report_entries_dont_keep_tracebacks():
    def _fail_with_local_payload(payload):
        try:
            raise ValueError("inner error")
        except ValueError as exc:
            raise DecryptionError("outer error") from exc

    operation_report = OperationReport()
    try:
        _fail_with_local_payload(b"big payload")
    except DecryptionError as exc:
        assert exc.__traceback__ is not None and exc.__cause__.__traceback__ is not None
        operation_report.add_entry(
            entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR, entry_message="Failure", entry_exception=exc
        )

    (entry,) = operation_report.get_error_entries()
    entry_exception = entry["entry_exception"]
    assert str(entry_exception) == "outer error" and str(entry_exception.__cause__) == "inner error"  # Chain is kept
    assert entry_exception.__traceback__ is None  # Frames, and thus payloads, are not kept alive
    assert entry_exception.__cause__.__traceback__ is None


def test_key_cipherdict_sanity_checks():
    check_key_cipherdict_sanity(
        {"shard_ciphertexts": [b"abc"], "unused_field": 1}, key_cipher_algo=SHARED_SECRET_ALGO_MARKER
    )
    check_key_cipherdict_sanity({"shard_ciphertexts": [b"abc"] * 30}, key_cipher_algo=SHARED_SECRET_ALGO_MARKER)
    for invalid_cipherdict in [
        {"shard_ciphertexts": []},
        {"shard_ciphertexts": [None]},
        {"shard_ciphertexts": [b"abc"] * 31},  # At most 30 shards
        [b"abc"],
        None,
    ]:
        with pytest.raises(SchemaValidationError):
            check_key_cipherdict_sanity(invalid_cipherdict, key_cipher_algo=SHARED_SECRET_ALGO_MARKER)

    # Other cipherdicts are checked against the schemas of their cipher algo
    check_key_cipherdict_sanity({"kem_ciphertext": b"abc", "ciphertext": b"def"}, key_cipher_algo="ECIES_X25519")
    with pytest.raises(SchemaValidationError):
        check_key_cipherdict_sanity({"ciphertext": b"def"}, key_cipher_algo="ECIES_X25519")
    with pytest.raises(ValueError, match="Unknown cipher type"):
        check_key_cipherdict_sanity({"ciphertext": b"def"}, key_cipher_algo="RSA_PSS")  # Signature-only algo


def test_cryptainer_validation_of_payload_macs():
    payload = b"some secret payload"

    def _get_cryptainer(payload_cipher_algo):
        cryptoconf = dict(
            payload_cipher_layers=[
                dict(
                    payload_cipher_algo=payload_cipher_algo,
                    key_cipher_layers=[
                        dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                    ],
                    payload_ciphertext_signatures=[],
                )
            ]
        )
        return copy.deepcopy(  # Gives a plain (non-validated) dict
            encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None)
        )

    # AES_CBC has no MAC
    cryptainer = _get_cryptainer("AES_CBC")
    assert cryptainer["payload_cipher_layers"][0]["payload_macs"] == {}
    result_payload, _operation_report = decrypt_payload_from_cryptainer(cryptainer)
    assert result_payload == payload

    cryptainer = _get_cryptainer("AES_EAX")
    cryptainer["payload_cipher_layers"][0]["payload_macs"] = {}  # Allowed by the generic cryptainer schema
    error_match = r"Invalid AES_EAX payload MACs at payload_cipher_layers\[0\]/payload_macs"
    with pytest.raises(SchemaValidationError, match=error_match):
        check_cryptainer_sanity(cryptainer)
    with pytest.raises(SchemaValidationError, match=error_match):  # No decryption operation even starts
        decrypt_payload_from_cryptainer(cryptainer)

    # Unfinished cryptainers only get their payload MACs at finalization, but they can't be decrypted meanwhile
    cryptainer["cryptainer_state"] = CRYPTAINER_STATES.STARTED
    with pytest.raises(SchemaValidationError, match=error_match):
        check_cryptainer_sanity(cryptainer)
    check_cryptainer_sanity(cryptainer, require_inline_payload=False)
    cryptainer["payload_cipher_layers"][0]["payload_macs"] = None
    check_cryptainer_sanity(cryptainer, require_inline_payload=False)


def test_common_passphrases_are_not_sent_to_jsonrpc_trustees():
    from wacryptolib.cryptainer._decryptor import CryptainerDecryptor

    sent_passphrases = []

    class FakeProxy:
        def decrypt_with_private_key(self, **kwargs):
            sent_passphrases.append(kwargs["passphrases"])
            raise KeyDoesNotExist("fake")

    jsonrpc_trustee = dict(trustee_type="jsonrpc_api", jsonrpc_url="http://example.com/jsonrpc")
    local_trustee = dict(trustee_type="local_keyfactory")
    mapper = {
        get_trustee_id(jsonrpc_trustee): ["remote_pass"],
        get_trustee_id(local_trustee): ["local_pass"],
        None: ["common_pass"],
    }
    decryptor = CryptainerDecryptor(keystore_pool=InMemoryKeystorePool(), passphrase_mapper=mapper)

    with patch("wacryptolib.cryptainer._decryptor.get_trustee_proxy", return_value=FakeProxy()):
        for trustee in (jsonrpc_trustee, local_trustee):
            decryptor._decrypt_with_asymmetric_cipher(
                cipher_algo="RSA_OAEP",
                keychain_uid=uuid.uuid4(),
                cipherdict={},
                trustee=trustee,
                cryptainer_metadata=None,
                operation_report=OperationReport(),
                key_ciphertext_format="json",
            )

    assert sent_passphrases == [["remote_pass"], ["local_pass", "common_pass"]]

    # The report of a passphrase failure tells why common passphrases didn't help, only when they were withheld
    class FakeProxyWithProtectedKeys:
        def decrypt_with_private_key(self, **kwargs):
            raise KeyLoadingError("fake")

    for trustee, passphrase_mapper, withheld in [
        (jsonrpc_trustee, mapper, True),
        (jsonrpc_trustee, {get_trustee_id(jsonrpc_trustee): ["remote_pass"]}, False),
        (local_trustee, mapper, False),
    ]:
        decryptor = CryptainerDecryptor(keystore_pool=InMemoryKeystorePool(), passphrase_mapper=passphrase_mapper)
        operation_report = OperationReport()
        with patch("wacryptolib.cryptainer._decryptor.get_trustee_proxy", return_value=FakeProxyWithProtectedKeys()):
            decryptor._decrypt_with_asymmetric_cipher(
                cipher_algo="RSA_OAEP",
                keychain_uid=uuid.uuid4(),
                cipherdict={},
                trustee=trustee,
                cryptainer_metadata=None,
                operation_report=operation_report,
                key_ciphertext_format="json",
            )
        (error_entry,) = operation_report.get_error_entries()
        assert "missing passphrase?" in error_entry["entry_message"]
        assert ("common passphrases are not sent to remote trustees" in error_entry["entry_message"]) == withheld


# Cryptoconf with 1 payload_cipher_layer containing 1 key_cipher_layer managed by an authenticator
def test_cryptainer_decryption_with_passphrases_and_mock_authenticator_from_simplecryptoconf(tmp_path):

    keychain_uid_trustee = generate_uuid0()
    keystore_uid = generate_uuid0()
    passphrase = "tata"

    # Create fake keystore and keypair trustee in foreign key
    (
        keystore_pool,
        foreign_keystore,
        key_cipher_trustee,
    ) = _create_keystore_and_keypair_protected_by_passphrase_in_foreign_keystore(
        keystore_uid=keystore_uid, keychain_uid=keychain_uid_trustee, passphrase=passphrase
    )

    # Get shard trustee id
    list_shard_trustee_id = []
    shard_trustee_id = get_trustee_id(key_cipher_trustee)
    trustee_info = (shard_trustee_id, passphrase)
    list_shard_trustee_id.append(trustee_info)

    # Cryptoconf
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",  # Authenticated, so that reports only list trustee problems
                key_cipher_layers=[
                    dict(
                        key_cipher_algo="RSA_OAEP",
                        keychain_uid=keychain_uid_trustee,
                        key_cipher_trustee=key_cipher_trustee,
                    )
                ],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    check_cryptoconf_sanity(cryptoconf=cryptoconf, jsonschema_mode=False)

    # Ecrypt payload into cryptainer
    keychain_uid = random.choice([None, uuid.UUID("450fc293-b702-42d3-ae65-e9cc58e5a62a")])
    cryptoconf = _get_enriched_cryptoconf(cryptoconf, keychain_uid=keychain_uid)
    payload = b"sjzgzj"

    cryptainer = encrypt_payload_into_cryptainer(
        payload=payload,
        cryptoconf=cryptoconf,
        keystore_pool=keystore_pool,
        cryptainer_metadata=None,
    )
    passphrase_mapper = {shard_trustee_id: [passphrase]}

    # Decrypt cryptainer with passphrase
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={shard_trustee_id: [passphrase]}
    )
    assert result_payload == payload

    # Common passphrases must not be appended in-place to the caller's trustee passphrases
    mutable_passphrase_mapper = {shard_trustee_id: [passphrase], None: ["commonpassphrase"]}
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper=mutable_passphrase_mapper
    )
    assert result_payload == payload
    assert mutable_passphrase_mapper == {shard_trustee_id: [passphrase], None: ["commonpassphrase"]}

    # Common passphrases (even as a tuple) must be able to unlock the key on their own
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={None: ("fakepassphrase", passphrase)}
    )
    assert result_payload == payload

    # Per-trustee passphrases as a tuple are accepted too
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={shard_trustee_id: ("fakepassphrase", passphrase)}
    )
    assert result_payload == payload

    # A single passphrase (not in a sequence) is rejected instead of being split into characters
    for bad_passphrases in (passphrase, passphrase.encode(), bytearray(passphrase.encode()), 42):
        with pytest.raises(ValueError, match="must be a list/tuple"):
            decrypt_payload_from_cryptainer(
                cryptainer, keystore_pool=keystore_pool, passphrase_mapper={shard_trustee_id: bad_passphrases}
            )
    for bad_items in ([None], [passphrase, 42]):
        with pytest.raises(ValueError, match="must be str or bytes"):
            decrypt_payload_from_cryptainer(
                cryptainer, keystore_pool=keystore_pool, passphrase_mapper={None: bad_items}
            )

    # Entries added to the mapper after the decryptor creation are taken into account
    late_passphrase_mapper = {}
    decryptor = CryptainerDecryptor(keystore_pool=keystore_pool, passphrase_mapper=late_passphrase_mapper)
    late_passphrase_mapper[shard_trustee_id] = [passphrase]
    assert decryptor._get_passphrases(shard_trustee_id) == [passphrase]
    assert decryptor._get_passphrases("unknown") == []

    # Wrong passphrase
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={shard_trustee_id: ["fakepassphrase"]}
    )
    assert result_payload is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="Could not load private key",
        exception_class=KeyLoadingError,
    )
    # DecryptionError is present whenever decryption fails (will not always be tested)
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Failed symmetric decryption",
    )

    assert operation_report.get_error_count() == 2

    revelation_requestor_uid = generate_uuid0()

    cryptainers_with_names = [("cryptainer_name.mp4.crypt", cryptainer)]

    revelation_requests_info = _create_response_keyair_in_local_keyfactory_and_build_fake_revelation_request_info(
        revelation_requestor_uid, cryptainers_with_names, keystore_pool, list_shard_trustee_id
    )

    gateway_urls = DUMMY_GATEWAY_URLS

    # Network warning when the gateway can't be reached (simulated, since tests can't use real sockets)
    with responses.RequestsMock() as requests_mock:  # Also checks that the gateway was called
        requests_mock.add(
            responses.POST, gateway_urls[0], body=requests.exceptions.ConnectionError("Simulated unreachable gateway")
        )
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer=cryptainer,
            keystore_pool=keystore_pool,
            passphrase_mapper=passphrase_mapper,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
        )
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="reach remote server",
        exception_class=TransportError,
    )
    assert operation_report.get_error_count() == 1

    # Remote revelation request return right symkey_revelation_response_data
    with _patched_gateway_revelation_request_list(
        return_value=_build_fake_gateway_revelation_request_list(revelation_requests_info)
    ):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer=cryptainer,
            keystore_pool=keystore_pool,
            passphrase_mapper=passphrase_mapper,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
        )
        assert result_payload == payload
        assert not operation_report.get_error_entries()

    # Response keypair in not local key factory
    fake_revelation_request_info = copy.deepcopy(revelation_requests_info)
    wrong_response_keychain_uid = generate_uuid0()
    fake_revelation_request_info[0]["response_keychain_uid"] = wrong_response_keychain_uid

    with _patched_gateway_revelation_request_list(
        return_value=_build_fake_gateway_revelation_request_list(fake_revelation_request_info)
    ):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer=cryptainer,
            keystore_pool=keystore_pool,
            passphrase_mapper=passphrase_mapper,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
        )
        assert (
            result_payload == payload
        )  # Using imported trustee because can't decrypt the symkey_decryption_response_data with response key
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match="Private key of revelation response not found",
            exception_class=KeyDoesNotExist,
        )
        assert operation_report.get_error_count() == 1
        assert operation_report.has_errors()

    # Wrong symkey revelation response data
    gateway_revelation_request_list = _build_fake_gateway_revelation_request_list(revelation_requests_info)
    # Corrupted symkey
    gateway_revelation_request_list[0]["symkey_decryption_requests"][0][
        "symkey_decryption_response_data"
    ] = b'{"ciphertext_chunks": [{"$binary": {"base64": "FImgSTpvmdIGPjml5YzI1qtOrN/I34DkG1PTNWqnqg==", "subType": "00"}}]}'

    with _patched_gateway_revelation_request_list(return_value=gateway_revelation_request_list):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer=cryptainer,
            keystore_pool=keystore_pool,
            passphrase_mapper=passphrase_mapper,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
        )
        assert result_payload == payload  # Using asymmetric algorithm because response_data corrupted
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match="Failed decryption of remote symkey/shard",
            exception_class=DecryptionError,
        )
        assert operation_report.get_error_count() == 1

    # Malformed gateway answers are reported and ignored, instead of escaping as KeyError or TypeError (CPY3-9)
    def _get_malformed_gateway_answer(mutator):
        revelation_request_list = _build_fake_gateway_revelation_request_list(revelation_requests_info)
        return mutator(revelation_request_list)

    def _set_field(container_getter, key, value):
        def _mutator(revelation_request_list):
            container_getter(revelation_request_list)[key] = value
            return revelation_request_list
        return _mutator

    def _del_field(container_getter, key):
        def _mutator(revelation_request_list):
            del container_getter(revelation_request_list)[key]
            return revelation_request_list
        return _mutator

    first_request = lambda request_list: request_list[0]  # noqa: E731
    first_symkey_decryption = lambda request_list: request_list[0]["symkey_decryption_requests"][0]  # noqa: E731

    for mutator, entry_msg_match, exception_class in [
        (lambda request_list: "garbage", "Malformed revelation request list", None),
        (lambda request_list: {"a": request_list}, "Malformed revelation request list", None),
        (lambda request_list: request_list + ["garbage"], "Malformed revelation request from", SchemaValidationError),
        (_del_field(first_request, "revelation_request_status"), "Malformed revelation request from",
         SchemaValidationError),
        (_set_field(first_request, "revelation_response_keychain_uid", "abc"), "Malformed revelation request from",
         SchemaValidationError),
        (_set_field(first_request, "revelation_response_key_algo", "AES_CBC"), "Malformed revelation request from",
         SchemaValidationError),
        (_set_field(first_request, "symkey_decryption_requests", None), "Malformed revelation request from",
         SchemaValidationError),
        (_del_field(first_symkey_decryption, "cryptainer_uid"), "Malformed revelation request from",
         SchemaValidationError),
        (_set_field(first_symkey_decryption, "symkey_decryption_response_data", None),
         "Malformed symkey decryption in a revelation request", SchemaValidationError),
        (_del_field(first_symkey_decryption, "symkey_decryption_request_data"),
         "Malformed symkey decryption in a revelation request", SchemaValidationError),
    ]:
        with _patched_gateway_revelation_request_list(return_value=_get_malformed_gateway_answer(mutator)):
            result_payload, operation_report = decrypt_payload_from_cryptainer(
                cryptainer=cryptainer,
                keystore_pool=keystore_pool,
                passphrase_mapper=passphrase_mapper,
                gateway_urls=gateway_urls,
                revelation_requestor_uid=revelation_requestor_uid,
            )
        assert result_payload == payload  # Through the local trustees
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match=entry_msg_match,
            exception_class=exception_class,
        )
        assert operation_report.get_error_count() == 1

    # Error responses of the gateway, re-raised client-side as any builtin exception class, are reported too
    with mock.patch(
        "wacryptolib.jsonrpc_client.JsonRpcProxy.list_requestor_revelation_requests",
        create=True,
        side_effect=RuntimeError("Some server failure"),
    ):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer=cryptainer,
            keystore_pool=keystore_pool,
            passphrase_mapper=passphrase_mapper,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
        )
    assert result_payload == payload
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="reach remote server",
        exception_class=RuntimeError,
    )

    # keystore pool without trustee and response keypair
    keystore_pool1 = InMemoryKeystorePool()
    response_keychain_uid = revelation_requests_info[0]["response_keychain_uid"]
    keystore_pool1._register_fake_imported_storage_uids(storage_uids=[keystore_uid])

    with _patched_gateway_revelation_request_list(
        return_value=_build_fake_gateway_revelation_request_list(revelation_requests_info)
    ):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer=cryptainer,
            keystore_pool=keystore_pool1,
            passphrase_mapper=passphrase_mapper,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
        )
        assert result_payload is None
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.WARNING,
            entry_msg_match="Private key not found",
            exception_class=KeyDoesNotExist,
        )  # TRUSTEE KEYPAIR
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match="Private key of revelation response not found",
            exception_class=KeyDoesNotExist,
        )  # RESPONSE KEYPAIR

        assert operation_report.get_error_count() == 3  # with Symmetric decryption error

    # Keystore pool empty( without trustee keystore in imported keystore and response key in local keystore)
    keystore_pool2 = InMemoryKeystorePool()
    with _patched_gateway_revelation_request_list(
        return_value=_build_fake_gateway_revelation_request_list(revelation_requests_info)
    ):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            cryptainer=cryptainer,
            keystore_pool=keystore_pool2,
            passphrase_mapper=passphrase_mapper,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
        )
        assert result_payload is None
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.ERROR,
            entry_msg_match="Private key of revelation response not found",
            exception_class=KeyDoesNotExist,
        )  # RESPONSE KEYPAIR
        _check_operation_report_entry(
            operation_report=operation_report,
            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            entry_criticity=DecryptionErrorCriticity.WARNING,
            entry_msg_match="Trustee key storage not found",
            exception_class=KeystoreDoesNotExist,
        )  # TRUSTEE KEYSTORE
        assert operation_report.get_error_count() == 3  # with Symmetric decryption error


def test_get_proxy_for_trustee(tmp_path):
    cryptainer_base1 = CryptainerBase()
    proxy1 = get_trustee_proxy(LOCAL_KEYFACTORY_TRUSTEE_MARKER, cryptainer_base1._keystore_pool)
    assert isinstance(proxy1, TrusteeApi)  # Local Trustee
    assert isinstance(proxy1._keystore, InMemoryKeystore)  # Default type

    cryptainer_base1_bis = CryptainerBase()
    proxy1_bis = get_trustee_proxy(LOCAL_KEYFACTORY_TRUSTEE_MARKER, cryptainer_base1_bis._keystore_pool)
    assert proxy1_bis._keystore is proxy1_bis._keystore  # process-local storage is SINGLETON!

    cryptainer_base2 = CryptainerBase(keystore_pool=FilesystemKeystorePool(str(tmp_path)))
    proxy2 = get_trustee_proxy(LOCAL_KEYFACTORY_TRUSTEE_MARKER, cryptainer_base2._keystore_pool)
    assert isinstance(proxy2, TrusteeApi)  # Local Trustee
    assert isinstance(proxy2._keystore, FilesystemKeystore)

    for cryptainer_base in (cryptainer_base1, cryptainer_base2):
        proxy = get_trustee_proxy(
            dict(trustee_type="jsonrpc_api", jsonrpc_url="http://example.com/jsonrpc"), cryptainer_base._keystore_pool
        )
        assert isinstance(proxy, JsonRpcProxy)  # It should expose identical methods to TrusteeApi

        assert proxy._url == "http://example.com/jsonrpc"
        assert proxy._response_error_handler == status_slugs_response_error_handler

        with pytest.raises(ValueError):
            get_trustee_proxy(dict(trustee_type="something-wrong"), cryptainer_base._keystore_pool)

        with pytest.raises(ValueError):
            get_trustee_proxy(dict(urn="athena"), cryptainer_base._keystore_pool)


def test_cryptainer_list_cryptainer_properties(tmp_path):
    storage, cryptainer_name = _intialize_real_cryptainer_with_single_file(tmp_path, allow_readonly_storage=True)

    assert not storage.list_cryptainer_properties(finished=False)

    properties = storage.list_cryptainer_properties()
    assert properties == [dict(name=cryptainer_name)]

    properties = storage.list_cryptainer_properties(with_size=True, finished=True)
    (first_properties,) = properties
    assert isinstance(first_properties["size"], int) and first_properties["size"] > 0
    del first_properties["size"]
    assert properties == [dict(name=cryptainer_name)]

    properties = storage.list_cryptainer_properties(with_age=True, finished=None)
    (first_properties,) = properties
    assert isinstance(first_properties["age"], timedelta)
    del first_properties["age"]
    assert first_properties == dict(name=cryptainer_name)

    properties = storage.list_cryptainer_properties(with_size=True, with_age=True)
    (first_properties,) = properties
    assert sorted(first_properties.keys()) == ["age", "name", "size"]

    cryptainer_filepath_pending = _add_unfinished_cryptainer_to_folder(tmp_path)

    properties = storage.list_cryptainer_properties(finished=False)
    (first_properties,) = properties
    assert first_properties["name"] == Path(cryptainer_filepath_pending.name)

    properties = storage.list_cryptainer_properties(finished=True)
    (first_properties,) = properties
    assert first_properties["name"] == cryptainer_name

    properties = storage.list_cryptainer_properties(as_sorted_list=random_bool(), finished=None)
    (first_properties, second_properties) = properties
    assert first_properties["name"] == cryptainer_name
    assert second_properties["name"] == Path(cryptainer_filepath_pending.name)


def test_cryptainer_storage_and_executor(tmp_path, capsys):
    side_tmp = tmp_path / "side_tmp"
    side_tmp.mkdir()

    cryptainer_dir = tmp_path / "cryptainers_dir"
    cryptainer_dir.mkdir()

    cryptainer_filepath_unfinished = _add_unfinished_cryptainer_to_folder(cryptainer_dir)

    animals_file_path = side_tmp / "animals"
    animals_file_path.write_bytes(b"dogs\ncats\n")
    assert animals_file_path.is_file()

    animals_file_handle = animals_file_path.open("rb")

    already_deleted_file_input = random_bool()
    if already_deleted_file_input:
        try:
            animals_file_path.unlink()
        except PermissionError:
            already_deleted_file_input = False  # Win32 doesn't allow that

    # Beware, here we use the REAL CryptainerStorage, not FakeTestCryptainerStorage!
    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=cryptainer_dir)
    assert storage._max_cryptainer_count is None
    assert storage.get_cryptainer_count() == 0
    assert storage.list_cryptainer_names() == []

    storage.enqueue_file_for_encryption("animals.dat", animals_file_handle, cryptainer_metadata=None)
    storage.enqueue_file_for_encryption("empty.txt", b"", cryptainer_metadata=dict(somevalue=True))
    assert storage.get_cryptainer_count() == 0  # Cryptainer threads are just beginning to work!

    storage.wait_for_idle_state()

    assert animals_file_path.is_file() == (not already_deleted_file_input)  # NOT AUTO-DELETED after encryption!

    assert storage.get_cryptainer_count() == 2
    assert storage.list_cryptainer_names(as_sorted_list=True) == [Path("animals.dat.crypt.json"), Path("empty.txt.crypt.json")]
    assert storage._cryptainer_dir.joinpath(
        "animals.dat.crypt.json.payload"
    ).is_file()  # By default, DATA OFFLOADING is activated
    assert storage._cryptainer_dir.joinpath("empty.txt.crypt.json.payload").is_file()
    assert len(list(storage._cryptainer_dir.iterdir())) == 6  # 2 files per cryptainer, including the pending cryptainer

    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=cryptainer_dir, offload_payload_ciphertext=False
    )
    storage.enqueue_file_for_encryption("newfile.bmp", b"stuffs", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.get_cryptainer_count() == 3
    expected_cryptainer_names = [Path("animals.dat.crypt.json"), Path("empty.txt.crypt.json"), Path("newfile.bmp.crypt.json")]
    assert storage.list_cryptainer_names(as_sorted_list=True) == expected_cryptainer_names
    assert sorted(storage.list_cryptainer_names(as_sorted_list=False)) == expected_cryptainer_names

    assert not list(storage._cryptainer_dir.glob("newfile*data"))  # Offloading is well disabled now
    assert len(list(storage._cryptainer_dir.iterdir())) == 7  # Still the pending cryptainer is here

    _cryptainer_for_txt = storage.load_cryptainer_from_storage("empty.txt.crypt.json")
    assert storage.load_cryptainer_from_storage(1) == _cryptainer_for_txt
    assert _cryptainer_for_txt["payload_ciphertext_struct"]  # Padding occurs for AES_CBC

    _cryptainer_for_txt2 = storage.load_cryptainer_from_storage("empty.txt.crypt.json", include_payload_ciphertext=False)
    assert storage.load_cryptainer_from_storage(1, include_payload_ciphertext=False) == _cryptainer_for_txt2
    assert not hasattr(_cryptainer_for_txt2, "payload_ciphertext_struct")

    # We continue test with a randomly configured storage
    offload_payload_ciphertext = random_bool()
    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=cryptainer_dir,
        offload_payload_ciphertext=offload_payload_ciphertext,
    )

    # Test proper logging of errors occurring in thread pool executor
    assert storage._make_absolute  # Instance method
    storage._make_absolute = None  # Corruption!
    captured = capsys.readouterr()
    assert "Abnormal exception" not in captured.err, captured.err
    storage.enqueue_file_for_encryption("something.mpg", b"#########", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.get_cryptainer_count() == 3  # Unchanged
    captured = capsys.readouterr()
    assert "Abnormal exception" in captured.err, captured.err
    del storage._make_absolute
    assert storage._make_absolute  # Back to the method

    abs_entries = storage.list_cryptainer_names(as_absolute_paths=True)
    assert len(abs_entries) == 3  # Unchanged
    assert all(entry.is_absolute() for entry in abs_entries)

    animals_content, _operation_report = storage.decrypt_cryptainer_from_storage("animals.dat.crypt.json")
    assert animals_content == b"dogs\ncats\n"

    empty_content, _operation_report = storage.decrypt_cryptainer_from_storage("empty.txt.crypt.json")
    assert empty_content == b""

    assert storage.get_cryptainer_count() == 3
    os.remove(os.path.join(cryptainer_dir, "animals.dat.crypt.json"))
    os.remove(os.path.join(cryptainer_dir, "newfile.bmp.crypt.json"))
    assert storage.list_cryptainer_names(as_sorted_list=True) == [Path("empty.txt.crypt.json")]
    assert storage.get_cryptainer_count() == 1  # Remaining offloaded data file is ignored

    offload_payload_ciphertext1 = random_bool()
    storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=cryptainer_dir,
        offload_payload_ciphertext=offload_payload_ciphertext1,
    )
    assert storage._max_cryptainer_count is None
    for i in range(10):
        storage.enqueue_file_for_encryption("file.dat", b"dogs\ncats\n", cryptainer_metadata=None)
    assert storage.get_cryptainer_count() < 11  # In progress
    storage.wait_for_idle_state()
    assert storage.get_cryptainer_count() == 11  # Still the older file remains

    assert storage.get_cryptainer_count(finished=False) == 1
    assert storage.get_cryptainer_count(finished=None) == 12
    assert storage.list_cryptainer_names(as_sorted_list=random_bool(), finished=False) == [
        Path(cryptainer_filepath_unfinished.name)
    ]
    assert storage.list_cryptainer_names(as_sorted_list=random_bool(), as_absolute_paths=True, finished=False) == [
        cryptainer_filepath_unfinished
    ]
    assert (
        len(storage.list_cryptainer_names(as_sorted_list=random_bool(), as_absolute_paths=random_bool(), finished=None))
        == 12
    )


def test_cryptainer_storage_purge_by_max_count(tmp_path):
    cryptainer_dir = tmp_path

    offload_payload_ciphertext = random_bool()
    storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=cryptainer_dir,
        max_cryptainer_count=3,
        offload_payload_ciphertext=offload_payload_ciphertext,
    )
    for i in range(3):
        storage.enqueue_file_for_encryption("xyz.dat", b"abc", cryptainer_metadata=None)

    storage.wait_for_idle_state()
    assert storage.get_cryptainer_count() == 3  # Purged
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("xyz.dat.000.crypt.json"),
        Path("xyz.dat.001.crypt.json"),
        Path("xyz.dat.002.crypt.json"),
    ]

    storage.enqueue_file_for_encryption("xyz.dat", b"abc", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.get_cryptainer_count() == 3  # Purged
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("xyz.dat.001.crypt.json"),
        Path("xyz.dat.002.crypt.json"),
        Path("xyz.dat.003.crypt.json"),
    ]

    time.sleep(0.2)  # Leave delay, else if files have exactly same timestamp, it's the filename that matters

    offload_payload_ciphertext2 = random_bool()
    storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=cryptainer_dir,
        max_cryptainer_count=4,
        offload_payload_ciphertext=offload_payload_ciphertext2,
    )
    assert storage.get_cryptainer_count() == 3  # Retrieves existing cryptainers
    storage.enqueue_file_for_encryption("aaa.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.get_cryptainer_count() == 4  # Unchanged
    storage.enqueue_file_for_encryption("zzz.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.get_cryptainer_count() == 4  # Purge occurred
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("aaa.dat.000.crypt.json"),  # It's the file timestamps that counts, not the name!
        Path("xyz.dat.002.crypt.json"),
        Path("xyz.dat.003.crypt.json"),
        Path("zzz.dat.001.crypt.json"),
    ]

    cryptainer_path = storage._make_absolute("aaa.dat.000.crypt.json")
    cryptainer_path.rename(cryptainer_path.with_suffix(cryptainer_path.suffix + CRYPTAINER_TEMP_SUFFIX))

    storage.delete_cryptainer(Path("xyz.dat.002.crypt.json"))

    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("aaa.dat.000.crypt.json~"),
        Path("xyz.dat.003.crypt.json"),
        Path("zzz.dat.001.crypt.json"),
    ]

    storage.enqueue_file_for_encryption("20201121_222727_whatever.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()

    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("20201121_222727_whatever.dat.002.crypt.json"),
        Path("aaa.dat.000.crypt.json~"),
        Path("xyz.dat.003.crypt.json"),
        Path("zzz.dat.001.crypt.json"),
    ]

    storage.enqueue_file_for_encryption("21201121_222729_smth.dat", b"000", cryptainer_metadata=None)
    storage.enqueue_file_for_encryption("lmn.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()

    # print(">>>>>>>", storage.list_cryptainer_names(as_sorted_list=True))
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("21201121_222729_smth.dat.003.crypt.json"),
        Path("aaa.dat.000.crypt.json~"),  # It's the file timestamps that counts, not the name!
        Path("lmn.dat.004.crypt.json"),
        Path("zzz.dat.001.crypt.json"),
    ]

    assert storage._max_cryptainer_count
    storage._max_cryptainer_count = 0

    storage.enqueue_file_for_encryption("abc.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == []  # ALL PURGED


def test_cryptainer_storage_purge_by_age(tmp_path):
    cryptainer_dir = tmp_path
    now = get_utc_now_date()

    (cryptainer_dir / "20201021_222700_oldfile.dat.crypt~").touch()
    (cryptainer_dir / "20301021_222711_oldfile.dat.crypt").touch()

    offload_payload_ciphertext = random_bool()
    storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=cryptainer_dir,
        max_cryptainer_age=timedelta(days=2),
        offload_payload_ciphertext=offload_payload_ciphertext,
    )

    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("20201021_222700_oldfile.dat.crypt~"),
        Path("20301021_222711_oldfile.dat.crypt"),
    ]

    dt = now - timedelta(seconds=1)
    for i in range(5):
        storage.enqueue_file_for_encryption(
            "%s_stuff.dat" % dt.strftime(CRYPTAINER_DATETIME_FORMAT), b"abc", cryptainer_metadata=None
        )
        dt -= timedelta(days=1)
    storage.enqueue_file_for_encryption(
        "whatever_stuff.dat", b"xxx", cryptainer_metadata=None
    )  # File timestamp with be used instead
    storage.wait_for_idle_state()

    cryptainer_names = storage.list_cryptainer_names(as_sorted_list=True, finished=None)

    assert Path("20201021_222700_oldfile.dat.crypt~") not in cryptainer_names

    assert Path("20301021_222711_oldfile.dat.crypt") in cryptainer_names
    assert Path("whatever_stuff.dat.005.crypt.json") in cryptainer_names

    assert storage.get_cryptainer_count() == 4  # 2 listed just above + 2 recent "<date>_stuff.dat" from loop

    # Change mtime to VERY old!
    os.utime(storage._make_absolute(Path("whatever_stuff.dat.005.crypt.json")), (1000, 1000))

    storage.enqueue_file_for_encryption("abcde.dat", b"xxx", cryptainer_metadata=None)
    storage.wait_for_idle_state()

    cryptainer_names = storage.list_cryptainer_names(as_sorted_list=True, finished=None)
    assert Path("whatever_stuff.dat.005.crypt.json") not in cryptainer_names
    assert Path("abcde.dat.006.crypt.json") in cryptainer_names

    assert storage.get_cryptainer_count() == 4

    assert storage._max_cryptainer_age
    storage._max_cryptainer_age = timedelta(days=-1)

    storage.enqueue_file_for_encryption("abc.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("20301021_222711_oldfile.dat.crypt")
    ]  # ALL PURGED


def test_cryptainer_storage_purge_by_quota(tmp_path):
    cryptainer_dir = tmp_path

    offload_payload_ciphertext = random_bool()
    storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=cryptainer_dir,
        max_cryptainer_quota=8000,  # Beware of overhead of encryption and json structs!
        offload_payload_ciphertext=offload_payload_ciphertext,
    )
    assert not storage.get_cryptainer_count()

    storage.enqueue_file_for_encryption("20101021_222711_stuff.dat", b"a" * 2000, cryptainer_metadata=None)
    storage.enqueue_file_for_encryption("20301021_222711_stuff.dat", b"z" * 2000, cryptainer_metadata=None)

    for i in range(10):
        storage.enqueue_file_for_encryption("some_stuff.dat", b"m" * 1000, cryptainer_metadata=None)
    storage.wait_for_idle_state()

    cryptainer_names = storage.list_cryptainer_names(as_sorted_list=True, finished=None)

    # With RELAXED format, cryptainers are smaller (UUIDs and ints are more compact) than canonical ExtJson, so more fit in the quota
    if offload_payload_ciphertext:  # Offloaded cryptainers are smaller due to skipping of base64 encoding of ciphertext
        assert cryptainer_names == [
            Path("20301021_222711_stuff.dat.001.crypt.json"),
            Path("some_stuff.dat.007.crypt.json"),
            Path("some_stuff.dat.008.crypt.json"),
            Path("some_stuff.dat.009.crypt.json"),
            Path("some_stuff.dat.010.crypt.json"),
            Path("some_stuff.dat.011.crypt.json"),
        ]
    else:
        assert cryptainer_names == [
            Path("20301021_222711_stuff.dat.001.crypt.json"),
            Path("some_stuff.dat.009.crypt.json"),
            Path("some_stuff.dat.010.crypt.json"),
            Path("some_stuff.dat.011.crypt.json"),
        ]

    cryptainer_path = storage._make_absolute("20301021_222711_stuff.dat.001.crypt.json")
    cryptainer_path.rename(cryptainer_path.with_suffix(cryptainer_path.suffix + CRYPTAINER_TEMP_SUFFIX))

    storage.delete_cryptainer(Path("some_stuff.dat.009.crypt.json"))

    if offload_payload_ciphertext:
        assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
            Path("20301021_222711_stuff.dat.001.crypt.json~"),
            Path("some_stuff.dat.007.crypt.json"),
            Path("some_stuff.dat.008.crypt.json"),
            Path("some_stuff.dat.010.crypt.json"),
            Path("some_stuff.dat.011.crypt.json"),
        ]
    else:
        assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
            Path("20301021_222711_stuff.dat.001.crypt.json~"),
            Path("some_stuff.dat.010.crypt.json"),
            Path("some_stuff.dat.011.crypt.json"),
        ]

    storage.enqueue_file_for_encryption("abc.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()

    # With RELAXED format, more files fit in the quota so the results differ
    if offload_payload_ciphertext:
        assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
            Path("20301021_222711_stuff.dat.001.crypt.json~"),
            Path("abc.dat.012.crypt.json"),  # Incremented counter from FakeTestCryptainerStorage
            Path("some_stuff.dat.007.crypt.json"),
            Path("some_stuff.dat.008.crypt.json"),  # One more file fits in quota with RELAXED format
            Path("some_stuff.dat.010.crypt.json"),
            Path("some_stuff.dat.011.crypt.json"),
        ]
    else:
        assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
            Path("20301021_222711_stuff.dat.001.crypt.json~"),
            Path("abc.dat.012.crypt.json"),
            Path("some_stuff.dat.010.crypt.json"),
            Path("some_stuff.dat.011.crypt.json"),
        ]

    assert storage._max_cryptainer_quota
    storage._max_cryptainer_quota = 0

    storage.enqueue_file_for_encryption("abc.dat", b"000", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == []  # ALL PURGED


def test_cryptainer_storage_purge_parameter_combinations(tmp_path):
    cryptainer_dir = tmp_path
    now = get_utc_now_date() - timedelta(seconds=1)

    recent_big_file_name = "%s_recent_big_stuff.dat" % now.strftime(CRYPTAINER_DATETIME_FORMAT)

    params_sets = product([None, 2], [None, 1000], [None, timedelta(days=3)])

    for max_cryptainer_count, max_cryptainer_quota, max_cryptainer_age in params_sets:
        offload_payload_ciphertext = random_bool()

        storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
            default_cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_dir=cryptainer_dir,
            max_cryptainer_count=max_cryptainer_count,
            max_cryptainer_quota=max_cryptainer_quota,
            max_cryptainer_age=max_cryptainer_age,
            offload_payload_ciphertext=offload_payload_ciphertext,
        )

        storage.enqueue_file_for_encryption("20001121_222729_smth.dat", b"000", cryptainer_metadata=None)
        storage.enqueue_file_for_encryption(recent_big_file_name, b"0" * 2000, cryptainer_metadata=None)
        storage.enqueue_file_for_encryption("recent_small_file.dat", b"0" * 50, cryptainer_metadata=None)

        storage.wait_for_idle_state()

        first_file_purged = max_cryptainer_count or max_cryptainer_quota or max_cryptainer_age

        if not first_file_purged:
            cryptainer_path = storage._make_absolute("20001121_222729_smth.dat.000.crypt.json")
            cryptainer_path.rename(cryptainer_path.with_suffix(cryptainer_path.suffix + CRYPTAINER_TEMP_SUFFIX))

        cryptainer_names = storage.list_cryptainer_names(as_sorted_list=True, finished=None)

        assert (Path("20001121_222729_smth.dat.000.crypt.json~") in cryptainer_names) == (not first_file_purged)
        assert (Path(recent_big_file_name + ".001.crypt.json") in cryptainer_names) == (not max_cryptainer_quota)
        assert (Path("recent_small_file.dat.002.crypt.json") in cryptainer_names) == True

    # Special case of "everything restricted"

    storage = FakeTestCryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=cryptainer_dir,
        max_cryptainer_count=0,
        max_cryptainer_quota=0,
        max_cryptainer_age=timedelta(days=0),
        offload_payload_ciphertext=False,
    )
    storage.enqueue_file_for_encryption("some_small_file.dat", b"0" * 50, cryptainer_metadata=None)
    storage.wait_for_idle_state()

    cryptainer_names = storage.list_cryptainer_names(as_sorted_list=True, finished=None)
    assert cryptainer_names == []


def test_cryptainer_storage_cryptoconf_precedence(tmp_path):
    # Beware, here we use the REAL CryptainerStorage, not FakeTestCryptainerStorage!
    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=None, cryptainer_dir=tmp_path)

    assert storage.list_cryptainer_names() == []

    with pytest.raises(RuntimeError, match="cryptoconf"):
        storage.enqueue_file_for_encryption("animals.dat", b"dogs\ncats\n", cryptainer_metadata=None)

    storage.enqueue_file_for_encryption(
        "animals.dat", b"dogs\ncats\n", cryptainer_metadata=None, cryptoconf=SIMPLE_CRYPTOCONF
    )

    storage.wait_for_idle_state()
    assert storage.list_cryptainer_names() == [Path("animals.dat.crypt.json")]

    # ---

    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path)
    storage.enqueue_file_for_encryption("stuff_simple.txt", b"aaa", cryptainer_metadata=None)
    storage.enqueue_file_for_encryption(
        "stuff_complex.txt", b"xxx", cryptainer_metadata=None, cryptoconf=COMPLEX_CRYPTOCONF
    )
    storage.wait_for_idle_state()

    StorageClass = _get_random_cryptainer_storage_class()  # Test READONLY mode too!
    storage = StorageClass(tmp_path)

    cryptainer_simple = storage.load_cryptainer_from_storage("stuff_simple.txt.crypt.json")
    assert len(cryptainer_simple["payload_cipher_layers"]) == 1
    cryptainer_complex = storage.load_cryptainer_from_storage("stuff_complex.txt.crypt.json")
    assert len(cryptainer_complex["payload_cipher_layers"]) == 3


def test_cryptainer_storage_decryption_with_authenticated_algo_and_verify_failure(tmp_path):
    # Beware, here we use the REAL CryptainerStorage, not FakeTestCryptainerStorage!
    storage, cryptainer_name = _intialize_real_cryptainer_with_single_file(tmp_path, allow_readonly_storage=True)

    def corrupt_eax_tag(cryptainer):
        cryptainer["payload_cipher_layers"][0]["payload_macs"]["tag"] += b"hi"  # CORRUPTION of EAX

    _corrupt_cryptainer_tree(storage, cryptainer_name=cryptainer_name, corruptor_callback=corrupt_eax_tag)

    result, _operation_report = storage.decrypt_cryptainer_from_storage(cryptainer_name, verify_integrity_tags=False)
    assert result == b"dogs\ncats\n"

    result, operation_report = storage.decrypt_cryptainer_from_storage(cryptainer_name, verify_integrity_tags=True)

    assert result is None
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,
        entry_msg_match="Failed decryption authentication",
        exception_class=DecryptionIntegrityError,
    )
    assert operation_report.get_error_count() == 1


def test_cryptainer_storage_check_cryptainer_sanity(tmp_path):
    storage, cryptainer_name = _intialize_real_cryptainer_with_single_file(tmp_path, allow_readonly_storage=True)

    storage.check_cryptainer_sanity(cryptainer_name_or_idx=cryptainer_name)

    def add_wrong_attribute(cryptainer):
        cryptainer["payload_cipher_layers"][0]["bad_name_of_attribute"] = 42

    _corrupt_cryptainer_tree(storage, cryptainer_name=cryptainer_name, corruptor_callback=add_wrong_attribute)

    with pytest.raises(ValidationError):
        storage.check_cryptainer_sanity(cryptainer_name_or_idx=cryptainer_name)


def test_readonly_cryptainer_storage_limitations(tmp_path):
    """For now we just test that the base ReadonlyCryptainerStorage class doesn't have dangerous fields."""

    normal_storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=COMPLEX_CRYPTOCONF, cryptainer_dir=tmp_path)
    readonly_storage = ReadonlyCryptainerStorage(cryptainer_dir=tmp_path)

    forbidden_fields = [
        # Methods
        "delete_cryptainer",
        "create_cryptainer_encryption_stream",
        "enqueue_file_for_encryption",
        "_offloaded_encrypt_payload_and_dump_cryptainer",
        "wait_for_idle_state",
        # Attributes
        "_thread_pool_executor",
        "_default_cryptoconf",
    ]

    for forbidden_field in forbidden_fields:
        assert hasattr(normal_storage, forbidden_field)
        assert not hasattr(readonly_storage, forbidden_field)


def test_get_cryptoconf_summary():
    payload = b"some data whatever"

    summary = get_cryptoconf_summary(SIMPLE_CRYPTOCONF)

    assert summary == textwrap.dedent(
        """\
        Plaintext signatures: None
        Data encryption layer 1: AES_CBC
          Key encryption layers:
            RSA_OAEP via trustee 'local device'
          Ciphertext signatures:
            SHA256/DSA_DSS via trustee 'local device'
            """
    )  # Ending by newline!

    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=payload, cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
    )
    summary2 = get_cryptoconf_summary(cryptainer)
    assert summary2 == summary  # Identical summary for cryptoconf and generated cryptainers!

    # Simulate a cryptoconf with remote trustee webservices

    CONF_WITH_TRUSTEE = copy.deepcopy(COMPLEX_SHAMIR_CRYPTOCONF)
    CONF_WITH_TRUSTEE["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_cipher_trustee"] = dict(
        trustee_type="jsonrpc_api", jsonrpc_url="http://www.mydomain.com/json"
    )
    CONF_WITH_TRUSTEE["payload_cipher_layers"][1]["key_cipher_layers"][0]["key_cipher_trustee"] = dict(
        trustee_type="authenticator", keystore_uid=UUID("320b35bb-e735-4f6a-a4b2-ada124e30190")
    )
    check_cryptoconf_sanity(CONF_WITH_TRUSTEE)
    print("'-----------------------")
    pprint(CONF_WITH_TRUSTEE)
    print("'-----------------------")

    summary = get_cryptoconf_summary(CONF_WITH_TRUSTEE)
    print("SUMMARY OBTAINED\n" + summary)

    assert summary == textwrap.dedent(
        """\
        Plaintext signatures:
          SHA512/DSA_DSS via trustee 'local device'
        Data encryption layer 1: AES_EAX
          Key encryption layers:
            RSA_OAEP via trustee 'server www.mydomain.com'
          Ciphertext signatures: None
        Data encryption layer 2: AES_CBC
          Key encryption layers:
            RSA_OAEP via trustee 'authenticator 320b35bb-e735-4f6a-a4b2-ada124e30190'
          Ciphertext signatures:
            SHA3_512/DSA_DSS via trustee 'local device'
        Data encryption layer 3: CHACHA20_POLY1305
          Key encryption layers:
            Shared secret with threshold 2:
              Shard 1 encryption layers:
                RSA_OAEP via trustee 'local device'
                RSA_OAEP via trustee 'local device'
              Shard 2 encryption layers:
                AES_CBC with subkey encryption layers:
                  Shared secret with threshold 1:
                    Shard 1 encryption layers:
                      RSA_OAEP via trustee 'local device'
                  RSA_OAEP via trustee 'local device'
              Shard 3 encryption layers:
                RSA_OAEP via trustee 'local device'
              Shard 4 encryption layers:
                RSA_OAEP via trustee 'local device'
          Ciphertext signatures:
            SHA3_256/RSA_PSS via trustee 'local device'
            SHA512/ECC_DSS via trustee 'local device'
            """
    )  # Ending with newline!

    _public_key = generate_keypair(key_algo="RSA_OAEP", serialize=True)["public_key"]
    # We mockup the call to remote trustees
    with patch("wacryptolib.cryptainer._encryptor.FlightboxUtilitiesImpl._fetch_asymmetric_key_pem_from_trustee",
        return_value=_public_key
    ) as mock_method:
        cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
            payload=payload, cryptoconf=CONF_WITH_TRUSTEE, cryptainer_metadata=None
        )
        summary2 = get_cryptoconf_summary(cryptainer)
        assert summary2 == summary  # Identical summary for cryptoconf and generated cryptainers!

    # Test unknown trustee structure

    CONF_WITH_BROKEN_TRUSTEE = copy.deepcopy(SIMPLE_CRYPTOCONF)
    CONF_WITH_BROKEN_TRUSTEE["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_cipher_trustee"] = dict(abc=33)

    with pytest.raises(ValueError, match="Unrecognized key trustee"):
        get_cryptoconf_summary(CONF_WITH_BROKEN_TRUSTEE)


@pytest.mark.parametrize("cryptoconf", [SIMPLE_CRYPTOCONF, COMPLEX_CRYPTOCONF])
def test_filesystem_cryptainer_loading_and_dumping(tmp_path, cryptoconf):
    payload = b"jhf" * 200

    keychain_uid = random.choice([None, uuid.UUID("450fc293-b702-42d3-ae65-e9cc58e5a62a")])
    cryptoconf = _get_enriched_cryptoconf(cryptoconf, keychain_uid=keychain_uid)

    metadata = random.choice([None, dict(a=[123])])

    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=metadata)
    cryptainer_ciphertext_struct_before_dump = cryptainer["payload_ciphertext_struct"]
    cryptainer_ciphertext_value_before_dump = cryptainer_ciphertext_struct_before_dump["ciphertext_value"]

    cryptainer_without_ciphertext = copy.deepcopy(cryptainer)
    del cryptainer_without_ciphertext["payload_ciphertext_struct"]

    # CASE 1 - MONOLITHIC JSON FILE

    cryptainer_filepath = tmp_path / "mycryptainer_monolithic.crypt"
    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=False)
    cryptainer_reloaded = load_from_json_file(cryptainer_filepath)
    assert cryptainer_reloaded["payload_ciphertext_struct"] == cryptainer_ciphertext_struct_before_dump  # NO OFFLOADING
    assert load_cryptainer_from_filesystem(cryptainer_filepath) == cryptainer  # UNCHANGED from original

    cryptainer_truncated = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=False)
    assert "payload_ciphertext_struct" not in cryptainer_truncated
    assert cryptainer_truncated == cryptainer_without_ciphertext

    assert (
        cryptainer["payload_ciphertext_struct"] == cryptainer_ciphertext_struct_before_dump
    )  # Original dict unchanged

    size1 = get_cryptainer_size_on_filesystem(cryptainer_filepath)
    assert size1

    assert cryptainer_filepath.exists()
    # delete_cryptainer_from_filesystem(cryptainer_filepath)
    # assert not cryptainer_filepath.exists()

    # CASE 2 - OFFLOADED CIPHERTEXT FILE

    cryptainer_filepath = tmp_path / "mycryptainer_offloaded.crypt"

    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer)  # OVERWRITE, with offloading by default
    cryptainer_reloaded = load_from_json_file(cryptainer_filepath)
    assert cryptainer_reloaded["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER

    cryptainer_offloaded_filepath = Path(str(cryptainer_filepath) + ".payload")
    offloaded_data_reloaded = cryptainer_offloaded_filepath.read_bytes()
    assert offloaded_data_reloaded == cryptainer_ciphertext_value_before_dump  # WELL OFFLOADED as DIRECT BYTES
    assert load_cryptainer_from_filesystem(cryptainer_filepath) == cryptainer  # UNCHANGED from original

    cryptainer_truncated = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=False)
    assert "payload_ciphertext_struct" not in cryptainer_truncated
    assert cryptainer_truncated == cryptainer_without_ciphertext

    assert (
        cryptainer["payload_ciphertext_struct"] == cryptainer_ciphertext_struct_before_dump
    )  # Original dict unchanged

    size2 = get_cryptainer_size_on_filesystem(cryptainer_filepath)
    assert size2 < size1  # Overhead of base64 encoding in monolithic file!
    assert size1 < size2 + 1000  # Overhead remaings limited though

    assert cryptainer_filepath.exists()
    assert cryptainer_offloaded_filepath.exists()
    delete_cryptainer_from_filesystem(cryptainer_filepath)
    assert not cryptainer_filepath.exists()
    assert not cryptainer_offloaded_filepath.exists()


def test_generate_cryptainer_base_and_symmetric_keys():
    cryptainer_decryptor = CryptainerEncryptor(keystore_pool=DUMMY_KEYSTORE_POOL, signature_policy=SIGNATURE_POLICIES.REQUIRE_SIGNING)
    cryptainer, secrets = cryptainer_decryptor._generate_cryptainer_base_and_secrets(COMPLEX_CRYPTOCONF)

    payload_plaintext_hash_algos = secrets["payload_plaintext_hash_algos"]
    assert payload_plaintext_hash_algos == ["SHA256"]

    payload_cipher_layer_extracts = secrets["payload_cipher_layer_extracts"]

    for payload_cipher_layer in payload_cipher_layer_extracts:
        symkey = payload_cipher_layer["symkey"]
        assert isinstance(symkey, dict)
        assert symkey["key"]  # actual main key
        del payload_cipher_layer["symkey"]

    assert payload_cipher_layer_extracts == [
        {"cipher_algo": "AES_EAX", "hash_algos": []},
        {"cipher_algo": "AES_CBC", "hash_algos": ["SHA3_512"]},
        {"cipher_algo": "CHACHA20_POLY1305", "hash_algos": ["SHA3_256", "SHA512"]},
    ]


def test_create_cryptainer_encryption_stream(tmp_path):
    cryptainer_dir = tmp_path / "cryptainers_dir"
    cryptainer_dir.mkdir()

    filename_base = "20200101_cryptainer_example"

    # Beware, here we use the REAL CryptainerStorage, not FakeTestCryptainerStorage!
    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=None, cryptainer_dir=cryptainer_dir)

    cryptainer_encryption_stream = storage.create_cryptainer_encryption_stream(
        filename_base,
        cryptainer_metadata={"mymetadata": True},
        signature_policy=None,
        cryptoconf=SIMPLE_CRYPTOCONF,
        dump_initial_cryptainer=True,
    )

    cryptainer_started = storage.load_cryptainer_from_storage(
        "20200101_cryptainer_example.crypt.json" + CRYPTAINER_TEMP_SUFFIX
    )
    assert cryptainer_started["cryptainer_state"] == "STARTED"

    cryptainer_encryption_stream.encrypt_chunk(b"bonjour")
    cryptainer_encryption_stream.encrypt_chunk(b"everyone")
    cryptainer_encryption_stream.finalize_cryptainer()

    StorageClass = _get_random_cryptainer_storage_class()  # Test READONLY mode too!
    storage = StorageClass(cryptainer_dir)

    cryptainer = storage.load_cryptainer_from_storage("20200101_cryptainer_example.crypt.json")
    assert cryptainer["cryptainer_metadata"] == {"mymetadata": True}
    assert cryptainer["cryptainer_state"] == "FINISHED"

    plaintext, _operation_report = storage.decrypt_cryptainer_from_storage("20200101_cryptainer_example.crypt.json")
    assert plaintext == b"bonjoureveryone"


def test_cryptainer_storage_purge_spares_encryptions_in_progress(tmp_path):
    # CPY3-14: the savegame of a recording in progress used to be purged like a forsaken unfinished cryptainer
    storage = CryptainerStorage(
        keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=tmp_path,
        max_cryptainer_count=0,
    )

    def _create_stream(filename_base):
        return storage.create_cryptainer_encryption_stream(
            filename_base, cryptainer_metadata=None, signature_policy=None, dump_initial_cryptainer=True
        )

    # A forsaken savegame, e.g. of a crashed process, is purged
    forsaken_stream = CryptainerStorage(cryptainer_dir=tmp_path, keystore_pool=DUMMY_KEYSTORE_POOL)
    forsaken_stream = forsaken_stream.create_cryptainer_encryption_stream(
        "forsaken.dat", cryptainer_metadata=None, signature_policy=None, cryptoconf=SIMPLE_CRYPTOCONF
    )
    forsaken_stream.encrypt_chunk(b"abc")
    forsaken_stream.abort()  # Its files are closed, its savegame being kept

    stream1 = _create_stream("rec1.dat")
    stream1.encrypt_chunk(b"abc")
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [Path("rec1.dat.crypt.json~")]

    stream2 = _create_stream("rec2.dat")  # Purges, but not the cryptainer of stream1, still open
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [
        Path("rec1.dat.crypt.json~"),
        Path("rec2.dat.crypt.json~"),
    ]

    stream1.finalize_cryptainer()
    stream2.abort()  # Its savegame is kept for recovery, but no more protected
    storage.purge_exceeding_cryptainers()
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == []

    # Background encryptions are protected too, while they run
    listings_during_encryption = []

    def _fake_encryption(filename_base, payload, cryptainer_filepath, cryptainer_metadata, cryptoconf):
        temp_filepath = cryptainer_filepath.with_name(cryptainer_filepath.name + CRYPTAINER_TEMP_SUFFIX)
        temp_filepath.write_bytes(b"{}")  # As if this encryption were writing its cryptainer
        storage.purge_exceeding_cryptainers()
        listings_during_encryption.append(storage.list_cryptainer_names(as_sorted_list=True, finished=None))
        temp_filepath.unlink()

    with mock.patch.object(storage, "_do_encrypt_payload_and_dump_cryptainer_to_filepath", _fake_encryption):
        storage.enqueue_file_for_encryption("bg.dat", b"abc", cryptainer_metadata=None)
        storage.wait_for_idle_state()
    assert listings_during_encryption == [[Path("bg.dat.crypt.json~")]]
    assert storage._in_progress_cryptainer_names == {}


def _record_cryptainer_with_stale_savegame(storage, filename_base, payload=b"abc" * 100) -> Path:
    """Record a cryptainer, then put back its savegame, as after a crash between the final dump and the deletion
    of the savegame; return the path of the finished cryptainer."""
    stream = storage.create_cryptainer_encryption_stream(
        filename_base, cryptainer_metadata=None, signature_policy=None, dump_initial_cryptainer=True
    )
    stream.encrypt_chunk(payload)
    savegame_bytes = stream._cryptainer_filepath_temp.read_bytes()
    stream.finalize_cryptainer()
    stream._cryptainer_filepath_temp.write_bytes(savegame_bytes)
    return stream._cryptainer_filepath


@pytest.mark.parametrize("cryptainer_file_format", ["json", "cbor"])
def test_stale_temporary_cryptainer_does_not_own_the_payload(tmp_path, cryptainer_file_format):
    # Audit of unfinished cryptainers, section 6: deleting the stale savegame used to delete the shared payload file
    storage = CryptainerStorage(
        cryptainer_dir=tmp_path,
        keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF_NO_SIGNING,
        cryptainer_file_format=cryptainer_file_format,
    )
    payload = b"abc" * 100
    cryptainer_filepath = _record_cryptainer_with_stale_savegame(storage, "rec.dat", payload=payload)
    cryptainer_name = cryptainer_filepath.name
    savegame_filepath = tmp_path / (cryptainer_name + "~")
    payload_filepath = tmp_path / (cryptainer_name + ".payload")
    savegame_bytes = savegame_filepath.read_bytes()
    assert sorted(tmp_path.iterdir()) == [cryptainer_filepath, payload_filepath, savegame_filepath]

    def _check_finished_cryptainer_intact():
        assert sorted(tmp_path.iterdir()) == [cryptainer_filepath, payload_filepath]
        result, _ = storage.decrypt_cryptainer_from_storage(cryptainer_name)
        assert result == payload

    # Sizes: the payload file only counts for the finished cryptainer
    cryptainer_sizes = {
        str(entry["name"]): entry["size"] for entry in storage.list_cryptainer_properties(with_size=True, finished=None)
    }
    assert cryptainer_sizes == {
        cryptainer_name: cryptainer_filepath.stat().st_size + payload_filepath.stat().st_size,
        cryptainer_name + "~": len(savegame_bytes),
    }
    assert get_cryptainer_size_on_filesystem(savegame_filepath) == len(savegame_bytes)

    # Deletion through the filesystem function, then through the storage
    delete_cryptainer_from_filesystem(savegame_filepath)
    _check_finished_cryptainer_intact()
    savegame_filepath.write_bytes(savegame_bytes)
    storage.delete_cryptainer(cryptainer_name + "~")
    _check_finished_cryptainer_intact()

    # A temporary cryptainer alone owns its payload file
    savegame_filepath.write_bytes(savegame_bytes)
    cryptainer_filepath.unlink()
    assert get_cryptainer_size_on_filesystem(savegame_filepath) == len(savegame_bytes) + payload_filepath.stat().st_size
    storage.delete_cryptainer(cryptainer_name + "~")
    assert not list(tmp_path.iterdir())

    # Legacy "x.crypt~" next to "x.crypt"
    legacy_cryptainer = encrypt_payload_into_cryptainer(
        payload, cryptoconf=SIMPLE_CRYPTOCONF_NO_SIGNING, cryptainer_metadata=None, keystore_pool=DUMMY_KEYSTORE_POOL
    )
    legacy_filepath = tmp_path / "legacy.crypt"
    dump_cryptainer_to_filesystem(legacy_filepath, cryptainer=legacy_cryptainer, offload_payload_ciphertext=True)
    legacy_savegame_filepath = tmp_path / "legacy.crypt~"
    shutil.copyfile(legacy_filepath, legacy_savegame_filepath)
    legacy_payload_filepath = tmp_path / "legacy.crypt.payload"
    assert get_cryptainer_size_on_filesystem(legacy_savegame_filepath) == legacy_savegame_filepath.stat().st_size
    delete_cryptainer_from_filesystem(legacy_savegame_filepath)
    assert sorted(tmp_path.iterdir()) == [legacy_filepath, legacy_payload_filepath]
    assert load_cryptainer_from_filesystem(legacy_filepath)["payload_ciphertext_struct"]["ciphertext_value"]


@pytest.mark.parametrize(
    "purge_settings",
    [
        dict(),
        dict(max_cryptainer_count=10),
        dict(max_cryptainer_count=3),
        dict(max_cryptainer_age=timedelta(days=1)),
        "exact_quota",
    ],
)
def test_cryptainer_storage_purges_stale_temporary_cryptainers_first(tmp_path, purge_settings):
    writing_storage = CryptainerStorage(
        cryptainer_dir=tmp_path, keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF_NO_SIGNING
    )
    writing_storage.encrypt_file("a.dat", b"aaa" * 100, cryptainer_metadata=None)
    writing_storage.encrypt_file("b.dat", b"bbb" * 100, cryptainer_metadata=None)
    _record_cryptainer_with_stale_savegame(writing_storage, "c.dat")
    finished_names = [Path("a.dat.crypt.json"), Path("b.dat.crypt.json"), Path("c.dat.crypt.json")]
    assert writing_storage.list_cryptainer_names(as_sorted_list=True, finished=None) == finished_names + [
        Path("c.dat.crypt.json~")
    ]

    if purge_settings == "exact_quota":  # The stale savegame used to count the shared payload file a second time
        purge_settings = dict(
            max_cryptainer_quota=sum(
                entry["size"] for entry in writing_storage.list_cryptainer_properties(with_size=True, finished=True)
            )
        )
    purging_storage = CryptainerStorage(cryptainer_dir=tmp_path, keystore_pool=DUMMY_KEYSTORE_POOL, **purge_settings)
    assert purging_storage.purge_exceeding_cryptainers() == 1
    assert purging_storage.list_cryptainer_names(as_sorted_list=True, finished=None) == finished_names
    assert sorted(filepath.name for filepath in tmp_path.iterdir() if filepath.name.endswith(".payload")) == [
        "a.dat.crypt.json.payload",
        "b.dat.crypt.json.payload",
        "c.dat.crypt.json.payload",
    ]
    for cryptainer_name in finished_names:
        result, _ = purging_storage.decrypt_cryptainer_from_storage(cryptainer_name)
        assert result


def test_cryptainer_storage_purge_spares_stream_between_final_dump_and_savegame_deletion(tmp_path):
    from wacryptolib.cryptainer import _encryption_pipeline

    storage = CryptainerStorage(
        cryptainer_dir=tmp_path, keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF_NO_SIGNING
    )
    original_write_bytes_or_delete_file = _encryption_pipeline._write_bytes_or_delete_file
    listings_during_finalization = []

    def _write_then_purge(*args, **kwargs):  # Final dump, just before the deletion of the savegame
        original_write_bytes_or_delete_file(*args, **kwargs)
        storage.purge_exceeding_cryptainers()
        listings_during_finalization.append(storage.list_cryptainer_names(as_sorted_list=True, finished=None))

    stream = storage.create_cryptainer_encryption_stream(
        "live.dat", cryptainer_metadata=None, signature_policy=None, dump_initial_cryptainer=True
    )
    stream.encrypt_chunk(b"abc")
    with patch.object(_encryption_pipeline, "_write_bytes_or_delete_file", _write_then_purge):
        stream.finalize_cryptainer()
    assert listings_during_finalization == [[Path("live.dat.crypt.json"), Path("live.dat.crypt.json~")]]
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == [Path("live.dat.crypt.json")]
    result, _ = storage.decrypt_cryptainer_from_storage("live.dat.crypt.json")
    assert result == b"abc"


@pytest.mark.parametrize(
    "cryptoconf",
    [SIMPLE_CRYPTOCONF, COMPLEX_CRYPTOCONF, SIMPLE_SHAMIR_CRYPTOCONF, COMPLEX_SHAMIR_CRYPTOCONF, ECIES_SHAMIR_CRYPTOCONF,
     PQ_HYBRID_CRYPTOCONF],
)
def test_cryptoconf_validation_success(cryptoconf):
    check_cryptoconf_sanity(cryptoconf=cryptoconf, jsonschema_mode=False)

    conf_json = convert_to_extjson(cryptoconf)
    check_cryptoconf_sanity(cryptoconf=conf_json, jsonschema_mode=True)


def _generate_corrupted_cryptoconfs(cryptoconf, is_complex_conf, include_extended_checks):
    corrupted_confs = []

    # Add a false information to config
    corrupted_conf1 = copy.deepcopy(cryptoconf)
    corrupted_conf1["payload_cipher_layers"][0]["keychain_uid"] = ENFORCED_UID2
    corrupted_confs.append(corrupted_conf1)

    # Delete a "key_cipher_layers" at top level
    corrupted_conf2 = copy.deepcopy(cryptoconf)
    del corrupted_conf2["payload_cipher_layers"][0]["key_cipher_layers"]
    corrupted_confs.append(corrupted_conf2)

    # Update payload_cipher_algo with a value algo that does not exist
    corrupted_conf3 = copy.deepcopy(cryptoconf)
    corrupted_conf3["payload_cipher_layers"][0]["payload_cipher_algo"] = "AES_AES"
    corrupted_confs.append(corrupted_conf3)

    # Update a "key_cipher_layers" with a string instead of list
    corrupted_conf4 = copy.deepcopy(cryptoconf)
    corrupted_conf4["payload_cipher_layers"][0]["key_cipher_layers"] = " "
    corrupted_confs.append(corrupted_conf4)

    # Empty the ciphers of payload
    corrupted_conf5 = copy.deepcopy(cryptoconf)
    del corrupted_conf5["payload_cipher_layers"][:]
    corrupted_confs.append(corrupted_conf5)

    # Empty the ciphers of payload key
    corrupted_conf6 = copy.deepcopy(cryptoconf)
    del corrupted_conf6["payload_cipher_layers"][0]["key_cipher_layers"][:]
    corrupted_confs.append(corrupted_conf6)

    if is_complex_conf:
        # Empty the shards of shared secret, along with a zero threshold
        corrupted_conf6_quater = copy.deepcopy(cryptoconf)
        shared_secret = corrupted_conf6_quater["payload_cipher_layers"][2]["key_cipher_layers"][0]
        assert shared_secret["key_cipher_algo"] == SHARED_SECRET_ALGO_MARKER
        shared_secret["key_shared_secret_shards"] = []
        shared_secret["key_shared_secret_threshold"] = 0
        corrupted_confs.append(corrupted_conf6_quater)

        # Empty the shards of shared secret, with a threshold that is valid on its own
        corrupted_conf6_quater_bis = copy.deepcopy(cryptoconf)
        corrupted_conf6_quater_bis["payload_cipher_layers"][2]["key_cipher_layers"][0]["key_shared_secret_shards"] = []
        corrupted_conf6_quater_bis["payload_cipher_layers"][2]["key_cipher_layers"][0]["key_shared_secret_threshold"] = 1
        corrupted_confs.append(corrupted_conf6_quater_bis)

        # Empty the ciphers of a shard
        corrupted_conf6_quinquies = copy.deepcopy(cryptoconf)
        del corrupted_conf6_quinquies["payload_cipher_layers"][2]["key_cipher_layers"][0]["key_shared_secret_shards"][
            0
        ]["key_cipher_layers"][:]
        corrupted_confs.append(corrupted_conf6_quinquies)

    if include_extended_checks:
        if is_complex_conf:
            # Empty the ciphers of shared secret key
            corrupted_conf6_bis = copy.deepcopy(cryptoconf)
            del corrupted_conf6_bis["payload_cipher_layers"][2]["key_cipher_layers"][0]["key_shared_secret_shards"][0][
                "key_cipher_layers"
            ]
            corrupted_confs.append(corrupted_conf6_bis)

            # Empty the ciphers of first key
            corrupted_conf6_ter = copy.deepcopy(cryptoconf)
            del corrupted_conf6_ter["payload_cipher_layers"][2]["key_cipher_layers"][0]["key_shared_secret_shards"][1][
                "key_cipher_layers"
            ][0]["key_cipher_layers"]
            corrupted_confs.append(corrupted_conf6_ter)

            # Corrupt the threshold of shared secret
            corrupted_conf7 = copy.deepcopy(cryptoconf)
            shared_secret = corrupted_conf7["payload_cipher_layers"][2]["key_cipher_layers"][0]
            assert shared_secret["key_cipher_algo"] == SHARED_SECRET_ALGO_MARKER
            shared_secret["key_shared_secret_threshold"] = random.choice([-1, 0, 5, 100])
            corrupted_confs.append(corrupted_conf7)

    return corrupted_confs


@pytest.mark.parametrize(
    "corrupted_conf",
    _generate_corrupted_cryptoconfs(COMPLEX_SHAMIR_CRYPTOCONF, is_complex_conf=True, include_extended_checks=True),
)
def test_cryptoconf_validation_error_via_python_schema(corrupted_conf):
    print("corrupted_conf>>>>>>>>>:")
    pprint(corrupted_conf)
    with pytest.raises(ValidationError):
        check_cryptoconf_sanity(cryptoconf=corrupted_conf, jsonschema_mode=False)


@pytest.mark.parametrize(
    "corrupted_conf",
    _generate_corrupted_cryptoconfs(COMPLEX_SHAMIR_CRYPTOCONF, is_complex_conf=True, include_extended_checks=False),
)
def test_cryptoconf_validation_error_via_json_schema(corrupted_conf):
    with pytest.raises(ValidationError):
        corrupted_conf_json = convert_to_extjson(corrupted_conf)
        check_cryptoconf_sanity(cryptoconf=corrupted_conf_json, jsonschema_mode=True)


@pytest.mark.parametrize("jsonschema_mode", [False, True])
@pytest.mark.parametrize("key_cipher_algo", ["RSA_PSS", "DSA_DSS", "ECC_DSS", "ML_DSA_65"])
def test_cryptoconf_validation_rejects_signature_only_key_cipher_algos(key_cipher_algo, jsonschema_mode):
    cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"] = [
        dict(key_cipher_algo=key_cipher_algo, key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    ]
    if jsonschema_mode:
        cryptoconf = convert_to_extjson(cryptoconf)
    with pytest.raises(ValidationError):
        check_cryptoconf_sanity(cryptoconf=cryptoconf, jsonschema_mode=jsonschema_mode)


@pytest.mark.parametrize("jsonschema_mode", [False, True])
@pytest.mark.parametrize("lone_surrogate_text", ["o\ud800", "\udfff", "\ud83d"])
def test_cryptoconf_validation_rejects_lone_surrogates(lone_surrogate_text, jsonschema_mode):
    # Like metadata, all the text of a cryptoconf is copied into cryptainers, which must hold Unicode scalar values
    trustee = dict(trustee_type="authenticator", keystore_uid=generate_uuid0(), keystore_owner="owner")
    cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"] = [
        dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=trustee)
    ]
    valid_cryptoconf = convert_to_extjson(cryptoconf) if jsonschema_mode else cryptoconf
    check_cryptoconf_sanity(cryptoconf=valid_cryptoconf, jsonschema_mode=jsonschema_mode)
    ensure_validated_cryptoconf(cryptoconf)

    trustee["keystore_owner"] = lone_surrogate_text
    if jsonschema_mode:
        cryptoconf = convert_to_extjson(cryptoconf)
    with pytest.raises(SchemaValidationError, match="not a sequence of Unicode scalar values.*'keystore_owner'"):
        check_cryptoconf_sanity(cryptoconf=cryptoconf, jsonschema_mode=jsonschema_mode)
    if not jsonschema_mode:
        with pytest.raises(SchemaValidationError, match="Unicode scalar values"):
            ensure_validated_cryptoconf(cryptoconf)
        with pytest.raises(SchemaValidationError, match="Unicode scalar values"):
            encrypt_payload_into_cryptainer(
                keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None
            )

    # Map keys are checked too, e.g. those of unknown fields that a lenient schema would let through
    with pytest.raises(SchemaValidationError, match="Unicode scalar values"):
        _check_text_strings_are_unicode_scalar_values({"a": [{lone_surrogate_text: 1}]}, description="Tree")


@pytest.mark.parametrize("jsonschema_mode", [False, True])
@pytest.mark.parametrize("payload_cipher_algo", ["RSA_OAEP", "ECIES_X25519", "ML_KEM_768"])
def test_cryptoconf_validation_rejects_asymmetric_payload_cipher_algos(payload_cipher_algo, jsonschema_mode):
    cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    cryptoconf["payload_cipher_layers"][0]["payload_cipher_algo"] = payload_cipher_algo
    if jsonschema_mode:
        cryptoconf = convert_to_extjson(cryptoconf)
    with pytest.raises(ValidationError):
        check_cryptoconf_sanity(cryptoconf=cryptoconf, jsonschema_mode=jsonschema_mode)


@pytest.mark.parametrize(
    "cryptoconf",
    [SIMPLE_CRYPTOCONF, COMPLEX_CRYPTOCONF, SIMPLE_SHAMIR_CRYPTOCONF, COMPLEX_SHAMIR_CRYPTOCONF, ECIES_SHAMIR_CRYPTOCONF,
     PQ_HYBRID_CRYPTOCONF],
)
def test_cryptainer_validation_success(cryptoconf):
    if "ML_" in str(cryptoconf):
        skip_if_fallback_backend("ML-KEM/ML-DSA")
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"stuffs", cryptoconf=cryptoconf, cryptainer_metadata=None)
    check_cryptainer_sanity(cryptainer=cryptainer, jsonschema_mode=False)

    cryptainer_json = convert_to_extjson(cryptainer)
    check_cryptainer_sanity(cryptainer=cryptainer_json, jsonschema_mode=True)


def _generate_corrupted_cryptainers(cryptoconf, include_extended_checks, is_complex_conf=False):
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"stuffs", cryptoconf=cryptoconf, cryptainer_metadata=None)

    # We can treat cryptainer as a cryptoconf sructure too!
    corrupted_cryptainers = _generate_corrupted_cryptoconfs(
        cryptainer, is_complex_conf=is_complex_conf, include_extended_checks=include_extended_checks
    )

    corrupted_cryptainer1 = copy.deepcopy(cryptainer)
    corrupted_cryptainer1["payload_cipher_layers"][0]["keychain_uid"] = ENFORCED_UID1
    corrupted_cryptainers.append(corrupted_cryptainer1)

    corrupted_cryptainer2 = copy.deepcopy(cryptainer)
    del corrupted_cryptainer2["payload_cipher_layers"][0]["payload_macs"]
    corrupted_cryptainers.append(corrupted_cryptainer2)

    corrupted_cryptainer3 = copy.deepcopy(cryptainer)
    corrupted_cryptainer3["payload_cipher_layers"][0]["key_ciphertext"] = []
    corrupted_cryptainers.append(corrupted_cryptainer3)

    return corrupted_cryptainers


def _get_simple_shamir_cryptainer_and_shared_secret():
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"stuffs", cryptoconf=SIMPLE_SHAMIR_CRYPTOCONF, cryptainer_metadata=None
    )
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, so that tests can corrupt it (validated tokens must not be mutated)
    shared_secret = cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][1]
    assert shared_secret["key_cipher_algo"] == SHARED_SECRET_ALGO_MARKER
    return cryptainer, shared_secret


def test_cryptainer_decryption_rejects_invalid_structures():
    forged_cryptainer = {
        "cryptainer_state": CRYPTAINER_STATES.FINISHED,
        "cryptainer_format": CRYPTAINER_FORMAT,
        "cryptainer_uid": uuid.uuid4(),
        "keychain_uid": uuid.uuid4(),
        "cryptainer_metadata": None,
        "payload_ciphertext_struct": {"ciphertext_location": "inline", "ciphertext_value": b"FORGED PLAINTEXT"},
        "payload_cipher_layers": [],
    }
    with pytest.raises(SchemaValidationError):
        decrypt_payload_from_cryptainer(forged_cryptainer)
    with pytest.raises(SchemaValidationError):
        gather_decryptable_symkeys([("forged", forged_cryptainer)])

    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"stuffs", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None)
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    cryptainer["payload_cipher_layers"][0]["key_cipher_layers"] = []
    with pytest.raises(SchemaValidationError):
        decrypt_payload_from_cryptainer(cryptainer)
    with pytest.raises(SchemaValidationError):
        gather_decryptable_symkeys([("corrupted", cryptainer)])

    cryptainer, shared_secret = _get_simple_shamir_cryptainer_and_shared_secret()
    assert decrypt_payload_from_cryptainer(cryptainer)[0] == b"stuffs"
    shard_count = len(shared_secret["key_shared_secret_shards"])
    assert shared_secret["key_shared_secret_threshold"] < shard_count  # Last shard is never walked by decryption

    def _corrupt_last_shard(shared_secret):
        shared_secret["key_shared_secret_shards"][-1]["key_cipher_layers"] = []

    def _set_threshold_and_shards(threshold, shards=None):
        def _corrupt(shared_secret):
            shared_secret["key_shared_secret_threshold"] = threshold
            if shards is not None:
                shared_secret["key_shared_secret_shards"] = shards
        return _corrupt

    for corrupt in [
        _corrupt_last_shard,
        _set_threshold_and_shards(0, shards=[]),
        _set_threshold_and_shards(1, shards=[]),
        _set_threshold_and_shards(0),
        _set_threshold_and_shards(-1),
        _set_threshold_and_shards(shard_count + 1),  # Shards are left non-empty
        _set_threshold_and_shards("2"),
        _set_threshold_and_shards(None),
    ]:
        corrupted_cryptainer = copy.deepcopy(cryptainer)
        corrupt(corrupted_cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][1])
        with pytest.raises(SchemaValidationError):
            decrypt_payload_from_cryptainer(corrupted_cryptainer)
        with pytest.raises(SchemaValidationError):
            gather_decryptable_symkeys([("corrupted", corrupted_cryptainer)])


def test_cryptainer_decryption_rejects_invalid_algos_and_format():
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"stuffs", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None)
    assert decrypt_payload_from_cryptainer(cryptainer)[0] == b"stuffs"

    corrupted_cryptainer = copy.deepcopy(cryptainer)
    corrupted_cryptainer["payload_cipher_layers"][0]["payload_cipher_algo"] = "RSA_OAEP"  # Not symmetric
    with pytest.raises(SchemaValidationError):
        decrypt_payload_from_cryptainer(corrupted_cryptainer)

    corrupted_cryptainer = copy.deepcopy(cryptainer)
    corrupted_cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_cipher_algo"] = "DSA_DSS"  # Signature
    with pytest.raises(SchemaValidationError):
        decrypt_payload_from_cryptainer(corrupted_cryptainer)
    with pytest.raises(SchemaValidationError):
        gather_decryptable_symkeys([("corrupted", corrupted_cryptainer)])

    corrupted_cryptainer = copy.deepcopy(cryptainer)
    del corrupted_cryptainer["cryptainer_format"]
    with pytest.raises(SchemaValidationError, match="Unknown cryptainer format"):
        decrypt_payload_from_cryptainer(corrupted_cryptainer)
    corrupted_cryptainer["cryptainer_format"] = ("x", "y")  # Must not break "%" formatting
    with pytest.raises(SchemaValidationError, match="Unknown cryptainer format"):
        decrypt_payload_from_cryptainer(corrupted_cryptainer)

    corrupted_cryptainer = copy.deepcopy(cryptainer)
    corrupted_cryptainer["payload_ciphertext_struct"] = OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER  # Not loaded
    with pytest.raises(SchemaValidationError, match="must be inline"):
        decrypt_payload_from_cryptainer(corrupted_cryptainer)

    corrupted_cryptainer = copy.deepcopy(cryptainer)
    corrupted_cryptainer["payload_ciphertext_struct"]["unexpected_key"] = 1
    with pytest.raises(SchemaValidationError):
        decrypt_payload_from_cryptainer(corrupted_cryptainer)
    with pytest.raises(SchemaValidationError):
        gather_decryptable_symkeys([("corrupted", corrupted_cryptainer)])


def test_cryptainer_validation_errors_dont_include_payload_ciphertext():
    payload = b"x" * 1_000_000
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None)
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    cryptainer["unexpected_key"] = True
    with pytest.raises(SchemaValidationError) as exc_info:
        decrypt_payload_from_cryptainer(cryptainer)
    assert len(str(exc_info.value)) < 100_000


def test_cryptainer_validation_error_messages_are_bounded():
    big_value = "y" * 1_000_000  # Validators would dump it in their raw error messages
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"x" * 1_000_000, cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata={"big": big_value},
        max_total_key_ciphertext_size=None,  # The metadata is copied into the key ciphertext
    )
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_cipher_algo"] = "BAD_ALGO"

    def _check_error(func, *args, **kwargs):
        with pytest.raises(SchemaValidationError) as exc_info:
            func(*args, **kwargs)
        exc = exc_info.value
        while exc is not None:  # Chained exceptions would show in tracebacks too, or stay alive in memory
            assert isinstance(exc, SchemaValidationError)
            assert len(str(exc)) < 2000, len(str(exc))
            assert exc.__context__ is None or exc.__context__ is exc.__cause__
            exc = exc.__cause__
        return str(exc_info.value)

    message = _check_error(check_cryptainer_sanity, cryptainer)
    assert "key_cipher_algo" in message and "BAD_ALGO" in message

    message = _check_error(check_cryptainer_sanity, convert_to_extjson(cryptainer), jsonschema_mode=True)
    assert "payload_cipher_layers/0" in message

    message = _check_error(decrypt_payload_from_cryptainer, cryptainer)
    assert "key_cipher_algo" in message

    message = _check_error(gather_decryptable_symkeys, [("my.crypt", cryptainer)])
    assert "my.crypt" in message and "key_cipher_algo" in message

    message = _check_error(check_cryptoconf_sanity, dict(SIMPLE_CRYPTOCONF, keychain_uid=big_value))
    assert "keychain_uid" in message


def test_summarize_validation_error_lines_respects_max_lines():
    from wacryptolib.utilities.validation_utils import summarize_validation_error_lines

    lines = ["line%d" % i for i in range(12)]
    summary = summarize_validation_error_lines(lines, max_lines=10).splitlines()
    assert len(summary) == 10
    assert summary[:3] == lines[:3] and summary[-6:] == lines[-6:]
    assert summary[3] == "[... 3 lines skipped]"
    assert summarize_validation_error_lines(lines[:10], max_lines=10).splitlines() == lines[:10]
    assert summarize_validation_error_lines(lines, max_lines=1) == "[... 12 lines skipped]"
    assert summarize_validation_error_lines(lines, max_lines=0) == "[... 12 lines skipped]"

    long_line = "a" * 50 + "b" * 200 + "c" * 50
    summary = summarize_validation_error_lines([long_line], max_line_length=120)
    assert len(summary) == 119 and summary.startswith("a" * 50) and summary.endswith("c" * 50)
    assert summarize_validation_error_lines([long_line], max_line_length=1) == "a [...] c"


def test_python_schema_error_summary_keeps_field_path_and_cause_of_non_last_or_alternative():
    from schema import Schema, Or, SchemaError
    from wacryptolib.utilities.validation_utils import summarize_python_schema_error

    trustee_schema = Or(
        {"trustee_type": "authenticator", "keystore_owner": str, "keystore_uid": int},
        *[{"trustee_type": "other%d" % i, "param%d" % i: str} for i in range(12)],  # Irrelevant last alternatives
    )
    data_schema = Schema({"key_cipher_trustee": trustee_schema, "key_cipher_algo": Or("RSA_OAEP", "AES_CBC")})
    data = {"key_cipher_trustee": {"trustee_type": "authenticator", "keystore_owner": "bob"}, "key_cipher_algo": "AES_CBC"}

    with pytest.raises(SchemaError) as exc_info:
        data_schema.validate(data)
    assert len(exc_info.value.code.splitlines()) > 10  # Else no summarizing happens

    for max_lines in (4, 5, 10):
        summary = summarize_python_schema_error(exc_info.value, max_lines=max_lines)
        assert len(summary.splitlines()) <= max_lines
        assert "Key 'key_cipher_trustee' error:" in summary
        assert "Missing key: 'keystore_uid'" in summary


def test_python_schema_error_summary_keeps_deepest_cause_in_deeply_nested_schema():
    from schema import Schema, Or, SchemaError
    from wacryptolib.utilities.validation_utils import summarize_python_schema_error

    innermost_schema = Or(
        {"kind": "wanted", "needed_field": int},
        *[{"kind": "other%d" % i, "param%d" % i: str} for i in range(12)],  # Irrelevant last alternatives
    )
    data_schema = innermost_schema
    data = {"kind": "wanted"}  # Missing "needed_field"
    for level in "edcba":  # 5 levels of nesting
        data_schema = {level: data_schema}
        data = {level: data}

    with pytest.raises(SchemaError) as exc_info:
        Schema(data_schema).validate(data)

    for max_lines in (5, 10):
        summary = summarize_python_schema_error(exc_info.value, max_lines=max_lines)
        assert len(summary.splitlines()) <= max_lines
        assert "Missing key: 'needed_field'" in summary
        assert "Key 'e' error:" in summary  # Deepest path line, closest to the cause


def test_cryptainer_validation_error_messages_keep_deep_causes():
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"abc", cryptoconf=COMPLEX_SHAMIR_CRYPTOCONF, cryptainer_metadata=None
    )
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    shared_secret_layer = cryptainer["payload_cipher_layers"][2]["key_cipher_layers"][0]
    shared_secret_layer["key_shared_secret_shards"][1]["key_cipher_layers"][0]["junk_field"] = 1

    with pytest.raises(SchemaValidationError) as exc_info:
        decrypt_payload_from_cryptainer(cryptainer)
    message = str(exc_info.value)
    assert "Wrong key 'junk_field'" in message  # Innermost cause comes LAST in python-schema errors
    assert len(message.splitlines()) <= 10

    # Cause in a NON-last alternative of a key cipher layer Or(), followed by the failures of other alternatives
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None)
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]["comment"] = "x"
    with pytest.raises(SchemaValidationError) as exc_info:
        decrypt_payload_from_cryptainer(cryptainer)
    message = str(exc_info.value)
    assert "Wrong key 'comment'" in message
    assert len(message.splitlines()) <= 10


def test_cryptainer_without_keychain_uid_is_refused_upfront():
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None)
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    del cryptainer["keychain_uid"]
    for func in (check_cryptainer_sanity, decrypt_payload_from_cryptainer):
        with pytest.raises(SchemaValidationError, match="keychain_uid"):
            func(cryptainer)
    with pytest.raises(SchemaValidationError, match="keychain_uid"):
        gather_decryptable_symkeys([("my.crypt", cryptainer)])
    with pytest.raises(SchemaValidationError, match="keychain_uid"):
        check_cryptainer_sanity(convert_to_extjson(cryptainer), jsonschema_mode=True)
    check_cryptoconf_sanity(SIMPLE_CRYPTOCONF)  # Still optional in cryptoconfs
    assert "keychain_uid" not in SIMPLE_CRYPTOCONF


@pytest.mark.parametrize("key_ciphertext_format", ["json", "cbor"])
def test_metadata_with_extjson_keyword_map_is_refused_upfront(key_ciphertext_format):
    for metadata, location in [
        ({"$uuid": "zz"}, "cryptainer_metadata"),
        ({"a": [1, {"$binary": {"base64": "", "subType": "00"}}]}, "cryptainer_metadata.a[1]"),
        ({"a": {"b": {"$date": "x"}}}, "cryptainer_metadata.a.b"),
    ]:
        with pytest.raises(SchemaValidationError, match=r"Extended JSON keyword map \('\$\w+'\) at %s$" % re.escape(location)):
            encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
                payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=metadata,
                key_ciphertext_format=key_ciphertext_format,
            )
    # Keywords in larger maps, or as values, are plain data, and round-trip
    metadata = {"$uuid": "zz", "other": "$date", "nested": [{"$binary": 1, "x": None}]}
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=metadata,
        key_ciphertext_format=key_ciphertext_format,
    )
    assert load_from_json_bytes(dump_to_json_bytes(cryptainer))["cryptainer_metadata"] == metadata
    assert decrypt_payload_from_cryptainer(cryptainer)[0] == b"abc"


def _get_nested_metadata(depth, container_type=dict):
    metadata = current = {}
    for _ in range(depth - 1):
        child = {} if container_type is dict else []
        if isinstance(current, dict):
            current["x"] = child
        else:
            current.append(child)
        current = child
    return metadata


@pytest.mark.parametrize("key_ciphertext_format", ["json", "cbor"])
def test_invalid_metadata_is_refused_before_any_random_draw_or_output(tmp_path, key_ciphertext_format):
    import decimal
    from datetime import timezone

    cyclic_metadata = {"a": []}
    cyclic_metadata["a"].append(cyclic_metadata)

    invalid_metadata_cases = [
        (["a"], "must be a dict or None, not list"),
        (_get_nested_metadata(64), "deeper than 63 levels"),  # The WA-CBOR limit, also applied in Extended JSON mode
        (_get_nested_metadata(64, container_type=list), "deeper than 63 levels"),
        (_get_nested_metadata(5000), "deeper than 63 levels"),  # No RecursionError
        (cyclic_metadata, "deeper than 63 levels"),
        ({1: "a"}, "non-text map key"),  # Extended JSON would silently turn this key into "1"
        ({"a": {None: 1}}, "non-text map key"),
        ({1: "a", "b": 2}, "non-text map key"),  # Extended JSON would raise a TypeError when sorting keys
        ({"a": {1, 2}}, "type set"),
        ({"a": [bytearray(b"x")]}, "type bytearray"),
        ({"a": datetime(2020, 1, 1)}, "naive datetime"),
        ({"a": decimal.Decimal("NaN")}, "decimal NaN"),
        ({"a": "\ud800"}, "lone surrogates"),
    ]

    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / "bad_metadata.crypt.json"
    with patch("wacryptolib.cryptainer._encryptor.generate_uuid0") as generate_uuid0_mock, patch(
        "wacryptolib.cryptainer._encryptor.generate_symkey"
    ) as generate_symkey_mock:
        for metadata, error_regex in invalid_metadata_cases:
            with pytest.raises(SchemaValidationError, match=error_regex):
                encrypt_payload_into_cryptainer(
                    payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=metadata,
                    keystore_pool=keystore_pool, key_ciphertext_format=key_ciphertext_format,
                )
            with pytest.raises(SchemaValidationError, match=error_regex):
                encrypt_payload_and_stream_cryptainer_to_filesystem(
                    b"abc", cryptainer_filepath=cryptainer_filepath, cryptoconf=SIMPLE_CRYPTOCONF,
                    cryptainer_metadata=metadata, keystore_pool=keystore_pool,
                    key_ciphertext_format=key_ciphertext_format,
                )
            assert not cryptainer_filepath.exists()
    assert not generate_uuid0_mock.called and not generate_symkey_mock.called
    assert not keystore_pool.get_local_keyfactory().list_keypair_identifiers()  # No keypair generated on demand

    # Every document type is accepted, at the maximal depth, and such cryptainers can be stored in both formats
    aware_datetime = datetime(2020, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    metadata = _get_nested_metadata(63)
    metadata["values"] = ["text", 12, -(2**70), 1.5, True, None, b"\x00", uuid.UUID(int=3), aware_datetime, decimal.Decimal("1.5")]
    metadata["tuple"] = (1, 2)
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=metadata,
        keystore_pool=keystore_pool, key_ciphertext_format=key_ciphertext_format,
    )
    assert cryptainer["cryptainer_metadata"] == metadata
    for document_format in DOCUMENT_FORMATS:
        other_cryptainer_filepath = tmp_path / ("good_metadata.crypt." + document_format)
        dump_cryptainer_to_filesystem(other_cryptainer_filepath, cryptainer=copy.deepcopy(cryptainer))
        reloaded_metadata = load_cryptainer_from_filesystem(other_cryptainer_filepath)["cryptainer_metadata"]
        assert reloaded_metadata == dict(metadata, tuple=[1, 2])
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"abc"


def test_locally_available_public_keys_are_checked_before_any_random_draw_or_output(tmp_path):
    from wacryptolib import _crypto_backend
    from wacryptolib.cryptainer._encryptor import FlightboxUtilitiesImpl
    from wacryptolib.exceptions import EncryptionError

    keystore_uid = generate_uuid0()
    root_keychain_uid = generate_uuid0()
    own_keychain_uid = generate_uuid0()
    authenticator_trustee = dict(trustee_type=CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE, keystore_uid=keystore_uid)

    def _build_cryptoconf(**extra_fields):
        return dict(
            payload_cipher_layers=[
                dict(  # This first layer makes the local keyfactory generate a keypair on demand
                    payload_cipher_algo="AES_CBC",
                    key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
                    payload_ciphertext_signatures=[],
                ),
                dict(
                    payload_cipher_algo="AES_EAX",
                    key_cipher_layers=[
                        dict(
                            key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                            key_shared_secret_threshold=1,
                            key_shared_secret_shards=[
                                dict(key_cipher_layers=[
                                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                                ]),
                                dict(key_cipher_layers=[
                                    dict(key_cipher_algo="AES_EAX", key_cipher_layers=[  # Authenticator key used twice
                                        dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=authenticator_trustee)
                                    ]),
                                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=authenticator_trustee),
                                    dict(
                                        key_cipher_algo="RSA_OAEP",
                                        key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                                        keychain_uid=own_keychain_uid,
                                    ),
                                ]),
                            ],
                        )
                    ],
                    payload_ciphertext_signatures=[],
                ),
            ],
            **extra_fields
        )

    cryptoconf = _build_cryptoconf(keychain_uid=root_keychain_uid)
    check_cryptoconf_sanity(cryptoconf)
    cryptainer_filepath = tmp_path / "bad_keys.crypt.json"

    def _generate_rsa_keypair_pems(key_length_bits):
        public_key, private_key = _crypto_backend.generate_rsa_keypair(key_length_bits)
        return dict(
            public_key=_crypto_backend.export_rsa_key_to_pem(public_key),
            private_key=_crypto_backend.export_rsa_key_to_pem(private_key),
        )

    weak_keypair = _generate_rsa_keypair_pems(1024)

    def _check_rejection_without_side_effect(keystore_pool, exception_class, error_regex, cryptoconf=cryptoconf):
        initial_keypair_count = len(keystore_pool.get_local_keyfactory().list_keypair_identifiers())
        with patch("wacryptolib.cryptainer._encryptor.generate_uuid0") as generate_uuid0_mock, patch(
            "wacryptolib.cryptainer._encryptor.generate_symkey"
        ) as generate_symkey_mock:
            with pytest.raises(exception_class, match=error_regex):
                encrypt_payload_into_cryptainer(
                    payload=b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
                )
            with pytest.raises(exception_class, match=error_regex):
                encrypt_payload_and_stream_cryptainer_to_filesystem(
                    b"abc", cryptainer_filepath=cryptainer_filepath, cryptoconf=cryptoconf,
                    cryptainer_metadata=None, keystore_pool=keystore_pool,
                )
        assert not generate_uuid0_mock.called and not generate_symkey_mock.called
        assert not cryptainer_filepath.exists()
        assert len(keystore_pool.get_local_keyfactory().list_keypair_identifiers()) == initial_keypair_count

    # Missing authenticator keystore
    keystore_pool = InMemoryKeystorePool()
    _check_rejection_without_side_effect(keystore_pool, KeystoreDoesNotExist, "not found")

    # Missing authenticator key
    keystore_pool._register_fake_imported_storage_uids(storage_uids=[keystore_uid])
    foreign_keystore = keystore_pool.get_foreign_keystore(keystore_uid)
    _check_rejection_without_side_effect(keystore_pool, KeyDoesNotExist, "not found")

    # Authenticator key violating the RSA_OAEP constraints
    foreign_keystore.set_keypair(keychain_uid=root_keychain_uid, key_algo="RSA_OAEP", **weak_keypair)
    _check_rejection_without_side_effect(keystore_pool, EncryptionError, "asymmetric key length")

    # Valid authenticator key, but a key already present in the local keyfactory violates the constraints
    keystore_pool = InMemoryKeystorePool()
    keystore_pool._register_fake_imported_storage_uids(storage_uids=[keystore_uid])
    foreign_keystore = keystore_pool.get_foreign_keystore(keystore_uid)
    generate_keypair_for_storage(
        key_algo="RSA_OAEP", keystore=foreign_keystore, keychain_uid=root_keychain_uid, passphrase=None
    )
    keystore_pool.get_local_keyfactory().set_keypair(keychain_uid=own_keychain_uid, key_algo="RSA_OAEP", **weak_keypair)
    _check_rejection_without_side_effect(keystore_pool, EncryptionError, "asymmetric key length")

    # Valid keys: each locally available key is fetched once, missing local ones are generated during encryption
    keystore_pool = InMemoryKeystorePool()
    keystore_pool._register_fake_imported_storage_uids(storage_uids=[keystore_uid])
    foreign_keystore = keystore_pool.get_foreign_keystore(keystore_uid)
    generate_keypair_for_storage(
        key_algo="RSA_OAEP", keystore=foreign_keystore, keychain_uid=root_keychain_uid, passphrase=None
    )
    fetch_calls = []
    original_fetch = FlightboxUtilitiesImpl._fetch_asymmetric_key_pem_from_trustee

    def _recording_fetch(self, trustee, key_algo, keychain_uid, must_exist=False):
        fetch_calls.append((trustee["trustee_type"], keychain_uid, must_exist))
        return original_fetch(self, trustee, key_algo=key_algo, keychain_uid=keychain_uid, must_exist=must_exist)

    with patch.object(FlightboxUtilitiesImpl, "_fetch_asymmetric_key_pem_from_trustee", _recording_fetch):
        cryptainer = encrypt_payload_into_cryptainer(
            payload=b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
        )
    assert sorted(fetch_calls, key=repr) == sorted(
        [
            ("authenticator", root_keychain_uid, True),  # Upfront, and reused by both layers
            ("local_keyfactory", root_keychain_uid, True),  # Upfront attempt, without generation
            ("local_keyfactory", own_keychain_uid, True),
            ("local_keyfactory", root_keychain_uid, False),  # On-demand generations during encryption
            ("local_keyfactory", root_keychain_uid, False),
            ("local_keyfactory", own_keychain_uid, False),
        ],
        key=repr,
    )
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"abc"

    # Without any keychain uid known upfront, keys are only resolved during encryption, like those of remote trustees
    with pytest.raises(KeyDoesNotExist):
        encrypt_payload_into_cryptainer(
            payload=b"abc", cryptoconf=_build_cryptoconf(), cryptainer_metadata=None, keystore_pool=keystore_pool
        )


def test_decrypt_non_dict_cryptainer_raises_schema_validation_error():
    for wrong_cryptainer in (None, 42, [{}]):
        with pytest.raises(SchemaValidationError, match="must be a dict"):
            decrypt_payload_from_cryptainer(wrong_cryptainer)


def test_gather_decryptable_symkeys_accepts_payloadless_cryptainers_and_iterators(tmp_path):
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"stuffs", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None)
    cryptainer_filepath = tmp_path.joinpath("my.crypt")
    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=True)
    payloadless_cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=False)
    assert "payload_ciphertext_struct" not in payloadless_cryptainer

    expected = gather_decryptable_symkeys([("my.crypt", cryptainer)])
    assert expected
    assert gather_decryptable_symkeys([("my.crypt", payloadless_cryptainer)]) == expected
    assert gather_decryptable_symkeys((x for x in [("my.crypt", cryptainer)])) == expected  # One-shot iterable

    for wrong_cryptainer in (None, 42, [cryptainer]):
        with pytest.raises(SchemaValidationError, match="Invalid cryptainer bad.crypt"):
            gather_decryptable_symkeys([("my.crypt", cryptainer), ("bad.crypt", wrong_cryptainer)])

    # Only an absent payload ciphertext is tolerated, not a malformed one
    for wrong_payload_ciphertext_struct in (
        42,
        None,  # Explicit None is only tolerated in unfinished cryptainers
        {"ciphertext_location": "offloaded", "junk": 1},
        {"ciphertext_location": "inline", "ciphertext_value": None},
    ):
        corrupted_cryptainer = dict(payloadless_cryptainer, payload_ciphertext_struct=wrong_payload_ciphertext_struct)
        with pytest.raises(SchemaValidationError):
            gather_decryptable_symkeys([("my.crypt", corrupted_cryptainer)])

    # Unfinished cryptainers (e.g. left by a crashed recording) have no payload MACs yet
    unfinished_cryptainer = copy.deepcopy(payloadless_cryptainer)
    unfinished_cryptainer["cryptainer_state"] = CRYPTAINER_STATES.STARTED
    unfinished_cryptainer["payload_cipher_layers"][0]["payload_macs"] = None
    assert gather_decryptable_symkeys([("my.crypt", unfinished_cryptainer)]) == expected

    macless_cryptainer = copy.deepcopy(unfinished_cryptainer)
    del macless_cryptainer["payload_cipher_layers"][0]["payload_macs"]  # Mandatory field, even if None
    with pytest.raises(SchemaValidationError):
        gather_decryptable_symkeys([("my.crypt", macless_cryptainer)])

    unfinished_cryptainer["cryptainer_state"] = CRYPTAINER_STATES.FINISHED
    with pytest.raises(SchemaValidationError):
        gather_decryptable_symkeys([("my.crypt", unfinished_cryptainer)])


@pytest.mark.parametrize("canonical", [False, True])
def test_shared_secret_threshold_lower_bound_via_json_schema(canonical):
    cryptainer, shared_secret = _get_simple_shamir_cryptainer_and_shared_secret()
    check_cryptainer_sanity(convert_to_extjson(cryptainer, canonical=canonical), jsonschema_mode=True)

    for threshold in [0, -1]:
        shared_secret["key_shared_secret_threshold"] = threshold
        with pytest.raises(SchemaValidationError):
            check_cryptainer_sanity(convert_to_extjson(cryptainer, canonical=canonical), jsonschema_mode=True)


def _get_shamir_cryptoconf_with_shard_count(shard_count, nested):
    shard_conf = dict(key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)])
    shared_secret = dict(
        key_cipher_algo=SHARED_SECRET_ALGO_MARKER, key_shared_secret_threshold=1, key_shared_secret_shards=[shard_conf] * shard_count
    )
    if nested:  # In a symmetric layer, itself in the second shard of an outer shared secret
        shared_secret = dict(
            key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
            key_shared_secret_threshold=2,
            key_shared_secret_shards=[
                shard_conf,
                dict(key_cipher_layers=[dict(key_cipher_algo="AES_EAX", key_cipher_layers=[shared_secret])]),
            ],
        )
    return dict(
        payload_cipher_layers=[
            dict(payload_cipher_algo="AES_CBC", key_cipher_layers=[shared_secret], payload_ciphertext_signatures=[])
        ]
    )


@pytest.mark.parametrize("nested", [False, True])
def test_shared_secret_shard_count_upper_bound(nested):
    assert MAX_SHARED_SECRET_SHARD_COUNT == 30

    cryptoconf = _get_shamir_cryptoconf_with_shard_count(MAX_SHARED_SECRET_SHARD_COUNT, nested=nested)
    check_cryptoconf_sanity(cryptoconf)
    check_cryptoconf_sanity(convert_to_extjson(cryptoconf), jsonschema_mode=True)
    payload = b"some payload"
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=None)
    check_cryptainer_sanity(cryptainer)
    check_cryptainer_sanity(convert_to_extjson(cryptainer), jsonschema_mode=True)
    assert decrypt_payload_from_cryptainer(cryptainer)[0] == payload

    too_many_shards_cryptoconf = _get_shamir_cryptoconf_with_shard_count(MAX_SHARED_SECRET_SHARD_COUNT + 1, nested=nested)
    with pytest.raises(SchemaValidationError, match="more than 30 shards"):
        check_cryptoconf_sanity(too_many_shards_cryptoconf)
    with pytest.raises(SchemaValidationError, match="with json-schema"):
        check_cryptoconf_sanity(convert_to_extjson(too_many_shards_cryptoconf), jsonschema_mode=True)
    with patch.object(FlightboxUtilitiesImpl, "generate_uuid0", side_effect=AssertionError("UUID generated")), \
            patch.object(FlightboxUtilitiesImpl, "generate_symkey", side_effect=AssertionError("Key generated")):
        with pytest.raises(SchemaValidationError, match="more than 30 shards"):
            encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=too_many_shards_cryptoconf, cryptainer_metadata=None)

    # Cryptainers can't have more shards either, conforming writers never produce them
    cryptainer = copy.deepcopy(cryptainer)  # A plain dict, no more a validated cryptainer
    shared_secret = cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]
    if nested:
        shared_secret = shared_secret["key_shared_secret_shards"][1]["key_cipher_layers"][0]["key_cipher_layers"][0]
    shared_secret["key_shared_secret_shards"].append(shared_secret["key_shared_secret_shards"][0])
    with pytest.raises(SchemaValidationError, match="more than 30 shards"):
        check_cryptainer_sanity(cryptainer)
    with pytest.raises(SchemaValidationError, match="with json-schema"):
        check_cryptainer_sanity(convert_to_extjson(cryptainer), jsonschema_mode=True)
    with pytest.raises(SchemaValidationError, match="more than 30 shards"):
        decrypt_payload_from_cryptainer(cryptainer)


@pytest.mark.parametrize("canonical", [False, True])
def test_shared_secret_threshold_upper_bound_via_json_schema(canonical):
    cryptainer, shared_secret = _get_simple_shamir_cryptainer_and_shared_secret()
    shard_count = len(shared_secret["key_shared_secret_shards"])
    shared_secret["key_shared_secret_threshold"] = shard_count  # Still valid
    check_cryptainer_sanity(convert_to_extjson(cryptainer, canonical=canonical), jsonschema_mode=True)
    shared_secret["key_shared_secret_threshold"] = shard_count + 1
    with pytest.raises(SchemaValidationError, match="threshold can't be greater than number of shards"):
        check_cryptainer_sanity(convert_to_extjson(cryptainer, canonical=canonical), jsonschema_mode=True)

    def _build_shared_secret(threshold, key_cipher_layers):
        return dict(
            key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
            key_shared_secret_threshold=threshold,
            key_shared_secret_shards=[dict(key_cipher_layers=key_cipher_layers)],
        )

    asymmetric_layers = [dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)]
    for threshold, is_valid in [(1, True), (2, False)]:
        for key_cipher_layers in (
            [_build_shared_secret(threshold, asymmetric_layers)],
            # Nested in a shard, and in a symmetric key cipher layer
            [_build_shared_secret(1, [_build_shared_secret(threshold, asymmetric_layers)])],
            asymmetric_layers
            + [dict(key_cipher_algo="AES_EAX", key_cipher_layers=[_build_shared_secret(threshold, asymmetric_layers)])],
        ):
            cryptoconf = dict(
                payload_cipher_layers=[
                    dict(payload_cipher_algo="AES_CBC", key_cipher_layers=key_cipher_layers, payload_ciphertext_signatures=[])
                ]
            )
            cryptoconf_json = convert_to_extjson(cryptoconf, canonical=canonical)
            for jsonschema_mode, checked_cryptoconf in [(False, cryptoconf), (True, cryptoconf_json)]:  # Both modes agree
                if is_valid:
                    check_cryptoconf_sanity(checked_cryptoconf, jsonschema_mode=jsonschema_mode)
                else:
                    with pytest.raises(SchemaValidationError, match="threshold"):
                        check_cryptoconf_sanity(checked_cryptoconf, jsonschema_mode=jsonschema_mode)


@pytest.mark.parametrize("canonical", [False, True])
def test_empty_payload_cryptainer_validation_via_json_schema(canonical):
    cryptoconf = dict(  # A stream cipher, since AES_CBC would pad the empty payload
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_EAX",
                key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"", cryptoconf=cryptoconf, keystore_pool=InMemoryKeystorePool(), cryptainer_metadata=None
    )
    cryptainer_json = convert_to_extjson(cryptainer, canonical=canonical)
    assert cryptainer_json["payload_ciphertext_struct"]["ciphertext_value"]["$binary"]["base64"] == ""
    check_cryptainer_sanity(cryptainer_json, jsonschema_mode=True)  # Empty bytes are an empty base64 string

    for corrupted_base64 in ["=", "A", "AB=", "AB C"]:
        cryptainer_json["payload_ciphertext_struct"]["ciphertext_value"]["$binary"]["base64"] = corrupted_base64
        with pytest.raises(SchemaValidationError):
            check_cryptainer_sanity(cryptainer_json, jsonschema_mode=True)


@pytest.mark.parametrize(
    "cryptoconf, is_complex_conf", [(SIMPLE_CRYPTOCONF, False), (COMPLEX_SHAMIR_CRYPTOCONF, True)]
)
def test_cryptainer_validation_error_via_python_schema(cryptoconf, is_complex_conf):
    corrupted_cryptainers = _generate_corrupted_cryptainers(
        cryptoconf, include_extended_checks=True, is_complex_conf=is_complex_conf
    )

    for corrupted_cryptainer in corrupted_cryptainers:
        with pytest.raises(ValidationError):
            check_cryptainer_sanity(cryptainer=corrupted_cryptainer, jsonschema_mode=False)


@pytest.mark.parametrize(
    "cryptoconf, is_complex_conf", [(SIMPLE_CRYPTOCONF, False), (COMPLEX_SHAMIR_CRYPTOCONF, True)]
)
def test_cryptainer_validation_error_via_json_schema(cryptoconf, is_complex_conf):
    corrupted_cryptainers = _generate_corrupted_cryptainers(
        cryptoconf, include_extended_checks=False, is_complex_conf=is_complex_conf
    )

    for corrupted_cryptainer in corrupted_cryptainers:
        with pytest.raises(ValidationError):
            # Use RELAXED format (the default) for extjson representation
            corrupted_cryptainer_json = convert_to_extjson(corrupted_cryptainer, canonical=False)
            check_cryptainer_sanity(cryptainer=corrupted_cryptainer_json, jsonschema_mode=True)


def test_sigainer_sanity_and_plaintext_signature_dependencies():
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"stuffs", cryptoconf=COMPLEX_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=InMemoryKeystorePool()
    )

    # Plaintext signature trustees are dependencies too
    plaintext_signature_conf = cryptainer["payload_plaintext_signatures"][0]
    plaintext_trustee_id = get_trustee_id(plaintext_signature_conf["payload_signature_trustee"])
    signature_dependencies = gather_trustee_dependencies([cryptainer])["signature"]
    assert dict(
        keychain_uid=plaintext_signature_conf.get("keychain_uid") or cryptainer["keychain_uid"],
        key_algo=plaintext_signature_conf["payload_signature_algo"],
    ) in signature_dependencies[plaintext_trustee_id][1]

    sigainer = {
        k: cryptainer[k]
        for k in ["cryptainer_state", "cryptainer_format", "cryptainer_uid", "cryptainer_metadata",
                  "payload_plaintext_signatures"]
    }
    check_sigainer_sanity(sigainer)
    check_sigainer_sanity(convert_to_extjson(sigainer, canonical=False), jsonschema_mode=True)

    for jsonschema_mode in (False, True):
        empty_sigainer = dict(sigainer, payload_plaintext_signatures=[])
        empty_sigconf = {"payload_plaintext_signatures": []}
        if jsonschema_mode:
            empty_sigainer = convert_to_extjson(empty_sigainer, canonical=False)
        with pytest.raises(SchemaValidationError):
            check_sigainer_sanity(empty_sigainer, jsonschema_mode=jsonschema_mode)
        with pytest.raises(SchemaValidationError):
            check_sigconf_sanity(empty_sigconf, jsonschema_mode=jsonschema_mode)

    del sigainer["cryptainer_uid"]  # Mandatory field
    with pytest.raises(SchemaValidationError):
        check_sigainer_sanity(sigainer)


def _to_legacy_payload_signatures(cryptostruct, layer_indices=None):
    for idx, layer_dict in enumerate(cryptostruct["payload_cipher_layers"]):
        if layer_indices is None or idx in layer_indices:
            layer_dict["payload_signatures"] = layer_dict.pop("payload_ciphertext_signatures")  # OLD naming


@pytest.mark.parametrize(
    "cryptoconf", [SIMPLE_CRYPTOCONF, COMPLEX_CRYPTOCONF, SIMPLE_SHAMIR_CRYPTOCONF, COMPLEX_SHAMIR_CRYPTOCONF]
)
@pytest.mark.parametrize("legacy_layer_indices", [None, (0,)])  # All layers, or mixed namings
def test_retrocompatibility_for_payload_ciphertext_signatures_field(cryptoconf, legacy_layer_indices):

    keystore_pool = InMemoryKeystorePool()

    legacy_cryptoconf = copy.deepcopy(cryptoconf)
    _to_legacy_payload_signatures(legacy_cryptoconf, layer_indices=legacy_layer_indices)
    legacy_cryptoconf_before = copy.deepcopy(legacy_cryptoconf)
    check_cryptoconf_sanity(legacy_cryptoconf)
    check_cryptoconf_sanity(convert_to_extjson(legacy_cryptoconf, canonical=False), jsonschema_mode=True)
    assert legacy_cryptoconf == legacy_cryptoconf_before  # Validation must NOT mutate input
    assert get_cryptoconf_summary(legacy_cryptoconf) == get_cryptoconf_summary(cryptoconf)

    # Legacy cryptoconfs still work, and produce new-style cryptainers
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"stuffs", cryptoconf=legacy_cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
    )
    assert legacy_cryptoconf == legacy_cryptoconf_before  # Encryption must NOT mutate input
    for payload_cipher_layer, payload_cipher_layer_conf in zip(
        cryptainer["payload_cipher_layers"], cryptoconf["payload_cipher_layers"]
    ):
        assert "payload_signatures" not in payload_cipher_layer
        assert len(payload_cipher_layer["payload_ciphertext_signatures"]) == len(
            payload_cipher_layer_conf["payload_ciphertext_signatures"]
        )
    trustee_dependencies = gather_trustee_dependencies([cryptainer])
    cryptainer_summary = get_cryptoconf_summary(cryptainer)

    # Old cryptainers are still valid, analysable and decryptable, without needing validation first
    cryptainer = copy.deepcopy(cryptainer)  # Plain dict, validated tokens must not be mutated
    _to_legacy_payload_signatures(cryptainer, layer_indices=legacy_layer_indices)
    cryptainer_before = copy.deepcopy(cryptainer)
    assert gather_trustee_dependencies([cryptainer]) == trustee_dependencies
    assert get_cryptoconf_summary(cryptainer) == cryptainer_summary
    result_payload, error_report = decrypt_payload_from_cryptainer(
        cryptainer=cryptainer, keystore_pool=keystore_pool
    )
    assert result_payload == b"stuffs"
    assert not error_report.has_errors()
    check_cryptainer_sanity(cryptainer)
    check_cryptainer_sanity(convert_to_extjson(cryptainer, canonical=False), jsonschema_mode=True)
    assert cryptainer == cryptainer_before

    # Legacy ciphertext signatures are really verified
    for payload_cipher_layer in cryptainer["payload_cipher_layers"]:
        for signature in get_payload_ciphertext_signatures(payload_cipher_layer):
            signature_value = signature["payload_signature_struct"]["signature_value"]
            signature["payload_signature_struct"]["signature_value"] = bytes([signature_value[0] ^ 1]) + signature_value[1:]
    corrupted_signature_count = sum(
        len(get_payload_ciphertext_signatures(layer)) for layer in cryptainer["payload_cipher_layers"]
    )
    result_payload, error_report = decrypt_payload_from_cryptainer(
        cryptainer=cryptainer, keystore_pool=keystore_pool
    )
    assert result_payload == b"stuffs"  # Signature errors are only reported
    signature_errors = [
        entry for entry in error_report.get_error_entries()
        if entry["entry_type"] == DecryptionErrorType.SIGNATURE_ERROR
        and entry["entry_criticity"] == DecryptionErrorCriticity.ERROR
    ]
    assert len(signature_errors) == corrupted_signature_count


def test_retrocompatibility_for_payload_ciphertext_signatures_field_in_cryptainer_storage(tmp_path):
    legacy_cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    _to_legacy_payload_signatures(legacy_cryptoconf)

    # Streaming encryption pipeline handles legacy cryptoconfs too
    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=legacy_cryptoconf, cryptainer_dir=tmp_path)
    storage.enqueue_file_for_encryption("animals.dat", b"dogs\ncats\n", cryptainer_metadata=None)
    storage.wait_for_idle_state()

    cryptainer = storage.load_cryptainer_from_storage("animals.dat.crypt.json")
    assert cryptainer["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0]["payload_signature_struct"]

    result_payload, error_report = storage.decrypt_cryptainer_from_storage("animals.dat.crypt.json")
    assert result_payload == b"dogs\ncats\n"
    assert not error_report.has_errors()


def test_retrocompatibility_for_payload_ciphertext_signatures_field_with_both_namings():
    keystore_pool = InMemoryKeystorePool()

    cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    cryptoconf["payload_cipher_layers"][0]["payload_signatures"] = []  # Leftover legacy field

    # Validation refuses such ambiguous layers
    with pytest.raises(SchemaValidationError):
        check_cryptoconf_sanity(cryptoconf)
    with pytest.raises(SchemaValidationError):
        check_cryptoconf_sanity(convert_to_extjson(cryptoconf, canonical=False), jsonschema_mode=True)

    # But runtime helpers consistently give precedence to the new naming
    payload_ciphertext_signatures = cryptoconf["payload_cipher_layers"][0]["payload_ciphertext_signatures"]
    assert get_payload_ciphertext_signatures(cryptoconf["payload_cipher_layers"][0]) == payload_ciphertext_signatures
    assert "Ciphertext signatures: None" not in get_cryptoconf_summary(cryptoconf)

    # Encryption validates the cryptoconf upfront, so it refuses such ambiguous layers too
    with pytest.raises(SchemaValidationError):
        encrypt_payload_into_cryptainer(
            payload=b"stuffs", cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
        )


@pytest.mark.parametrize(
    "cryptoconf",
    [SIMPLE_CRYPTOCONF_WITH_BAD_PLAINTEXT_SIGNING, SIMPLE_CRYPTOCONF_WITH_BAD_CIPHERTEXT_SIGNING],
)
def test_encryption_signature_policy_with_error_cases(cryptoconf):
    keystore_pool = InMemoryKeystorePool()

    def _build_normal_cryptainer_with_signature_policy(signature_policy):
        return encrypt_payload_into_cryptainer(
            payload=b"stuffs",
            cryptoconf=cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=keystore_pool,
            signature_policy=signature_policy,
        )

    def _build_streamed_cryptainer_with_signature_policy(signature_policy):
        _cryptainer_filepath = Path(tempfile.mktemp() + ".crypt")
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload=b"stuffs",
            cryptoconf=cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=keystore_pool,
            signature_policy=signature_policy,
            cryptainer_filepath=_cryptainer_filepath
        )
        cryptainer = load_cryptainer_from_filesystem(_cryptainer_filepath)
        return cryptainer

    for _build_cryptainer_with_signature_policy in [
        _build_normal_cryptainer_with_signature_policy, _build_streamed_cryptainer_with_signature_policy
    ]:
        with mock.patch(
            "wacryptolib.cryptainer._do_get_message_signature",
            wraps=_do_get_message_signature,
        ) as patched_do_get_message_signature:
            cryptainer = _build_cryptainer_with_signature_policy(signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING)
            check_cryptainer_sanity(cryptainer)
            assert patched_do_get_message_signature.call_count == 0

        with mock.patch(
            "wacryptolib.cryptainer._do_get_message_signature", wraps=_do_get_message_signature
        ) as patched_do_get_message_signature:
            cryptainer = _build_cryptainer_with_signature_policy(signature_policy=SIGNATURE_POLICIES.ATTEMPT_SIGNING)
            check_cryptainer_sanity(cryptainer)
            assert patched_do_get_message_signature.call_count == 1

        with pytest.raises(KeystoreDoesNotExist):
            _build_cryptainer_with_signature_policy(signature_policy=SIGNATURE_POLICIES.REQUIRE_SIGNING)


def test_encryption_signature_policy_with_success_cases():
    keystore_pool = InMemoryKeystorePool()

    cryptoconf = None  # Placeholder

    def _build_cryptainer_with_signature_policy(signature_policy):
        return encrypt_payload_into_cryptainer(
            payload=b"stuffs",
            cryptoconf=cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=keystore_pool,
            signature_policy=signature_policy,
        )

    for cryptoconf, signature_conf_cb in [
        (SIMPLE_CRYPTOCONF, lambda _cryptainer: _cryptainer["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0]),
        (COMPLEX_CRYPTOCONF, lambda _cryptainer: _cryptainer["payload_plaintext_signatures"][0]),
    ]:

        for signature_policy in [SIGNATURE_POLICIES.REQUIRE_SIGNING, SIGNATURE_POLICIES.ATTEMPT_SIGNING]:
            cryptainer = _build_cryptainer_with_signature_policy(signature_policy=signature_policy)
            check_cryptainer_sanity(cryptainer)
            signature_conf = signature_conf_cb(cryptainer)
            assert signature_conf["payload_digest_value"]  # Properly updated
            assert signature_conf["payload_signature_struct"]  # SUCCESS

        cryptainer = _build_cryptainer_with_signature_policy(signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING)
        check_cryptainer_sanity(cryptainer)
        signature_conf = signature_conf_cb(cryptainer)
        assert signature_conf["payload_digest_value"]  # Properly updated
        assert "payload_signature_struct" not in signature_conf  # SKIPPED


def test_load_legacy_canonical_extjson_cryptainer(tmp_path):
    """Test that cryptainers saved in canonical extjson format can still be loaded."""
    from wacryptolib.utilities import convert_to_extjson, convert_from_extjson, dump_to_json_file, load_from_json_file
    
    # Create a cryptainer
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"test data", 
        cryptoconf=SIMPLE_CRYPTOCONF, 
        cryptainer_metadata=None
    )
    
    # Convert to canonical extjson format (legacy format with $binary for UUIDs)
    cryptainer_canonical = convert_to_extjson(cryptainer, canonical=True)
    
    # Save to file
    temp_file = tmp_path / "legacy_cryptainer.json"
    dump_to_json_file(temp_file, cryptainer_canonical, canonical=True)
    
    # Load back from file (should work with relaxed mode by default, but handle both formats)
    loaded_cryptainer_json = load_from_json_file(temp_file)
    
    # Convert from extjson to Python objects
    loaded_cryptainer = convert_from_extjson(loaded_cryptainer_json)
    
    # Verify it's valid
    check_cryptainer_sanity(loaded_cryptainer, jsonschema_mode=False)
    
    # Decrypt to verify it works
    decrypted, operation_report = decrypt_payload_from_cryptainer(loaded_cryptainer)
    assert decrypted == b"test data"
    assert not operation_report.has_errors()


def test_save_and_load_relaxed_extjson_cryptainer(tmp_path):
    """Test that cryptainers can be saved and loaded in RELAXED extjson format (the default)."""
    from wacryptolib.utilities import convert_to_extjson, convert_from_extjson, dump_to_json_file, load_from_json_file
    
    # Create a cryptainer
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"test data", 
        cryptoconf=SIMPLE_CRYPTOCONF, 
        cryptainer_metadata=None
    )
    
    # Convert to RELAXED extjson format (default format with $uuid for UUIDs and plain ints)
    cryptainer_relaxed = convert_to_extjson(cryptainer, canonical=False)
    
    # Save to file (RELAXED is the default)
    temp_file = tmp_path / "relaxed_cryptainer.json"
    dump_to_json_file(temp_file, cryptainer_relaxed)
    
    # Load back from file
    loaded_cryptainer_json = load_from_json_file(temp_file)
    
    # Convert from extjson to Python objects
    loaded_cryptainer = convert_from_extjson(loaded_cryptainer_json)
    
    # Verify it's valid
    check_cryptainer_sanity(loaded_cryptainer, jsonschema_mode=False)
    
    # Decrypt to verify it works
    decrypted, operation_report = decrypt_payload_from_cryptainer(loaded_cryptainer)
    assert decrypted == b"test data"
    assert not operation_report.has_errors()


def test_encryptor_validates_cryptoconf_upfront():
    # Cases which the flightbox alone would NOT refuse, so only the upfront validation catches them
    unexpected_field_cryptoconf = copy.deepcopy(SIMPLE_CRYPTOCONF)
    unexpected_field_cryptoconf["payload_cipher_layers"][0]["comment"] = "unexpected"
    none_keychain_uid_cryptoconf = dict(copy.deepcopy(SIMPLE_CRYPTOCONF), keychain_uid=None)

    encryptor = CryptainerEncryptor(
        signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING, keystore_pool=InMemoryKeystorePool()
    )
    for cryptoconf in (unexpected_field_cryptoconf, none_keychain_uid_cryptoconf):
        with pytest.raises(SchemaValidationError):
            encryptor.encrypt_data(b"stuffs", cryptoconf=cryptoconf)


PQ_FIXTURE_KEYCHAIN_UID = UUID("7d1b9c2e-5a4f-4e3d-8b6a-1f2e3d4c5b6a")
PQ_FIXTURE_PAYLOAD = b"Witness Angel post-quantum fixture payload"


def _build_pq_hybrid_cryptainer(keystore_pool):
    cryptoconf = _get_enriched_cryptoconf(PQ_HYBRID_CRYPTOCONF, keychain_uid=PQ_FIXTURE_KEYCHAIN_UID)
    return encrypt_payload_into_cryptainer(
        payload=PQ_FIXTURE_PAYLOAD, cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
    )


@pytest.mark.parametrize("removed_key_algo", ["ML_KEM_768", "RSA_OAEP"])
def test_pq_hybrid_cryptainer_decryption_with_missing_private_key(removed_key_algo):
    skip_if_fallback_backend("ML-KEM/ML-DSA")
    keystore_pool = InMemoryKeystorePool()
    cryptainer = _build_pq_hybrid_cryptainer(keystore_pool)

    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
    assert result_payload == PQ_FIXTURE_PAYLOAD
    assert not operation_report.has_errors()

    # Removing EITHER private key of the hybrid stack breaks decryption
    local_keystore = keystore_pool.get_local_keyfactory()
    del local_keystore._cached_keypairs[(PQ_FIXTURE_KEYCHAIN_UID, removed_key_algo)]["private_key"]

    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
    assert result_payload is None
    assert operation_report.has_errors()
    error_entries = operation_report.get_error_entries()
    assert any(entry["entry_type"] == DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR for entry in error_entries)
    assert any(removed_key_algo in entry["entry_message"] for entry in error_entries)


def test_pq_hybrid_cryptainer_with_corrupted_ml_dsa_signature():
    skip_if_fallback_backend("ML-KEM/ML-DSA")
    keystore_pool = InMemoryKeystorePool()
    cryptainer = copy.deepcopy(_build_pq_hybrid_cryptainer(keystore_pool))  # Plain dict, validated tokens must not be mutated

    signature_conf = cryptainer["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0]
    assert signature_conf["payload_signature_algo"] == "ML_DSA_65"
    assert len(signature_conf["payload_signature_struct"]["signature_value"]) == 3309
    signature_conf["payload_signature_struct"]["signature_value"] = get_random_bytes(3309)

    result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
    assert result_payload == PQ_FIXTURE_PAYLOAD  # Payload still returned, signature failure is non-fatal

    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.SIGNATURE_ERROR,
        entry_criticity=DecryptionErrorCriticity.ERROR,  # Signature failures are errors, but non-fatal
        entry_msg_match="Failed signature verification ML_DSA_65",
        exception_class=SignatureVerificationError,
    )
    assert operation_report.get_error_count() == 1


def test_encryption_refuses_upfront_key_algos_unsupported_by_crypto_backend(tmp_path):
    """On the fallback backend, ML_KEM_768 and ML_DSA_65 used to fail after the first random draws (CPY-10)."""
    from conftest import import_crypto_backend
    from wacryptolib import _crypto_backend

    assert import_crypto_backend("fallback").UNSUPPORTED_KEY_ALGOS == {"ML_KEM_768", "ML_DSA_65"}

    def _get_cryptoconf(key_cipher_algo, signature_algo):
        return dict(
            payload_cipher_layers=[
                dict(
                    payload_cipher_algo="CHACHA20_POLY1305",
                    key_cipher_layers=[
                        dict(
                            key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                            key_shared_secret_threshold=1,
                            key_shared_secret_shards=[
                                dict(key_cipher_layers=[dict(key_cipher_algo=key_cipher_algo, key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)])
                            ],
                        )
                    ],
                    payload_ciphertext_signatures=[
                        dict(
                            payload_digest_algo="SHA256",
                            payload_signature_algo=signature_algo,
                            payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                        )
                    ],
                )
            ]
        )

    with mock.patch.object(_crypto_backend, "UNSUPPORTED_KEY_ALGOS", frozenset({"ML_KEM_768", "ML_DSA_65"})), \
            mock.patch("wacryptolib.cryptainer._flightbox.FlightBox.generate_cryptainer_base_and_secrets") as step1_mock:
        for key_cipher_algo, signature_algo, signature_policy, expected_algos in [
            ("ML_KEM_768", "ECC_DSS", None, "ML_KEM_768"),
            ("RSA_OAEP", "ML_DSA_65", None, "ML_DSA_65"),
            ("ML_KEM_768", "ML_DSA_65", SIGNATURE_POLICIES.ATTEMPT_SIGNING, "ML_DSA_65, ML_KEM_768"),
        ]:
            with pytest.raises(AlgorithmNotSupported, match="Key algorithm\\(s\\) %s of the cryptoconf" % expected_algos):
                encrypt_payload_into_cryptainer(
                    b"abc",
                    cryptoconf=_get_cryptoconf(key_cipher_algo, signature_algo),
                    cryptainer_metadata=None,
                    keystore_pool=InMemoryKeystorePool(),
                    signature_policy=signature_policy,
                )
        step1_mock.assert_not_called()  # Refused before any random draw

        # Signatures are not needed when skipped
        step1_mock.side_effect = RuntimeError("Step 1 reached")
        with pytest.raises(RuntimeError, match="Step 1 reached"):
            encrypt_payload_into_cryptainer(
                b"abc",
                cryptoconf=_get_cryptoconf("RSA_OAEP", "ML_DSA_65"),
                cryptainer_metadata=None,
                keystore_pool=InMemoryKeystorePool(),
                signature_policy=SIGNATURE_POLICIES.SKIP_SIGNING,
            )


@pytest.mark.requires_pycryptodome
def test_post_quantum_branches_are_only_lost_on_fallback_crypto_backend():
    """A backend lacking post-quantum algorithms (the fallback one) only loses the shards and signatures using them."""
    from conftest import import_crypto_backend
    import wacryptolib.keygen

    skip_if_fallback_backend("ML-KEM/ML-DSA")  # To build the cryptainer
    fallback = import_crypto_backend("fallback")
    keystore_pool = InMemoryKeystorePool()

    def _shard(key_cipher_algo):
        return dict(key_cipher_layers=[dict(key_cipher_algo=key_cipher_algo, key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)])

    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=2,
                        key_shared_secret_shards=[_shard("ML_KEM_768"), _shard("RSA_OAEP"), _shard("RSA_OAEP")],
                    )
                ],
                payload_signatures=[
                    dict(
                        payload_digest_algo="SHA256",
                        payload_signature_algo="ML_DSA_65",
                        payload_signature_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER,
                    )
                ],
            )
        ]
    )
    cryptainer = encrypt_payload_into_cryptainer(
        b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
    )
    keychain_uid = cryptainer["keychain_uid"]

    registry = wacryptolib.keygen.ASYMMETRIC_KEY_ALGOS_REGISTRY
    with mock.patch.dict(
        registry["ML_KEM_768"], pem_import_function=functools.partial(fallback.import_pq_key_from_pem, "ML_KEM_768")
    ), mock.patch.dict(
        registry["ML_DSA_65"], pem_import_function=functools.partial(fallback.import_pq_key_from_pem, "ML_DSA_65")
    ):
        result_payload, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
        assert result_payload == b"abc"  # The 2 RSA shards suffice
        error_messages = [entry["entry_message"] for entry in operation_report.get_error_entries()]
        assert "Algorithm not supported by trustee (ML_KEM_768)" in error_messages
        assert "Failed loading signature key from pem bytestring (ML_DSA_65)" in error_messages

        trustee_api = TrusteeApi(keystore=keystore_pool.get_local_keyfactory())
        keypair_identifiers = [
            dict(keychain_uid=keychain_uid, key_algo="ML_KEM_768"),
            dict(keychain_uid=keychain_uid, key_algo="RSA_OAEP"),
        ]
        result = trustee_api.request_decryption_authorization(keypair_identifiers, request_message="")
        assert result["keypair_statuses"]["missing_private_key"] == keypair_identifiers[:1]
        assert result["keypair_statuses"]["accepted"] == keypair_identifiers[1:]


def test_cryptainer_suffix_helpers():
    assert CRYPTAINER_SUFFIX == ".crypt"
    assert CRYPTAINER_JSON_SUFFIX == ".crypt.json"
    assert CRYPTAINER_CBOR_SUFFIX == ".crypt.cbor"
    assert set(CRYPTAINER_SUFFIXES) == {".crypt", ".crypt.json", ".crypt.cbor", ".flightbox"}

    assert get_cryptainer_suffix(DocumentFormat.JSON) == ".crypt.json"
    assert get_cryptainer_suffix(DocumentFormat.CBOR) == ".crypt.cbor"
    with pytest.raises(ValueError, match="Unknown cryptainer file format"):
        get_cryptainer_suffix("yaml")
    with pytest.raises(ValueError, match="Unknown cryptainer file format"):
        get_cryptainer_suffix("JSON")

    for name, expected in [
        # The three suffixes
        ("x.crypt.json", ("x", DocumentFormat.JSON)),
        ("x.crypt.cbor", ("x", DocumentFormat.CBOR)),
        ("x.crypt", ("x", DocumentFormat.JSON)),
        ("video.mp4.crypt.cbor", ("video.mp4", DocumentFormat.CBOR)),
        # Temporary names are split according to their final name
        ("x.crypt.json~", ("x", DocumentFormat.JSON)),
        ("x.crypt.cbor~", ("x", DocumentFormat.CBOR)),
        ("x.crypt~", ("x", DocumentFormat.JSON)),
        # Other letter cases, the basename keeping its spelling
        ("x.CRYPT.JSON", ("x", DocumentFormat.JSON)),
        ("x.Crypt.Cbor~", ("x", DocumentFormat.CBOR)),
        ("Clip.MP4.CRYPT", ("Clip.MP4", DocumentFormat.JSON)),
        ("Clip.MP4.crypt.JSON", ("Clip.MP4", DocumentFormat.JSON)),
        ("x.Json.CRYPT", ("x.Json", DocumentFormat.JSON)),
        # Paths keep their directory in the basename
        (os.path.join("some", "Dir", "x.crypt.cbor"), (os.path.join("some", "Dir", "x"), DocumentFormat.CBOR)),
        (Path("some") / "x.crypt", (str(Path("some") / "x"), DocumentFormat.JSON)),
        # Unrelated names
        ("x", None),
        ("x.json", None),
        ("x.cbor", None),
        ("x.crypt.payload", None),
        ("x.crypt.json.payload", None),
        ("x.crypt.yaml", None),
        ("x.crypto", None),
        ("x.json.crypt.txt", None),
        ("x.crypt~~", None),
        ("x.CRYPT.JSON.payload", None),
    ]:
        assert split_cryptainer_suffix(name) == expected, name
        expected_format = expected[1] if expected else None
        assert get_cryptainer_file_format_from_filename(name) == expected_format, name

    # Only the filename is examined
    assert get_cryptainer_file_format_from_filename(os.path.join("dir.crypt.cbor", "x.txt")) is None
    assert get_cryptainer_file_format_from_filename(Path("dir.crypt") / "X.CRYPT.CBOR~") == DocumentFormat.CBOR


@pytest.mark.parametrize(
    "cryptainer_filename, expected_format",
    [
        ("x.crypt", DocumentFormat.JSON),
        ("x.crypt.json", DocumentFormat.JSON),
        ("x.crypt.cbor", DocumentFormat.CBOR),
        ("x.crypt.json~", DocumentFormat.JSON),
        ("x.crypt.cbor~", DocumentFormat.CBOR),
        ("x.crypt~", DocumentFormat.JSON),
        ("x.CRYPT.CBOR", DocumentFormat.CBOR),
        ("x.dat", DocumentFormat.JSON),  # Suffix-less names stay Extended JSON
        ("x", DocumentFormat.JSON),
        ("x.cbor", DocumentFormat.CBOR),
        ("x.json", DocumentFormat.JSON),
    ],
)
def test_filesystem_cryptainer_formats_by_filename(tmp_path, cryptainer_filename, expected_format):
    payload = b"abcd" * 100
    cryptoconf = _get_enriched_cryptoconf(SIMPLE_CRYPTOCONF, keychain_uid=None)
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=payload, cryptoconf=cryptoconf, cryptainer_metadata=dict(a=[123])
    )
    ciphertext_value = cryptainer["payload_ciphertext_struct"]["ciphertext_value"]

    cryptainer_filepath = tmp_path / cryptainer_filename
    final_filename = cryptainer_filename.rstrip(CRYPTAINER_TEMP_SUFFIX)
    offloaded_filepath = tmp_path / (final_filename + ".payload")

    def _load_raw_tree():
        raw_bytes = cryptainer_filepath.read_bytes()
        if expected_format == DocumentFormat.CBOR:
            assert raw_bytes[0] == 0xBF or 0xA0 <= raw_bytes[0] <= 0xBB  # A CBOR map
            return load_from_cbor_bytes(raw_bytes)
        assert raw_bytes.startswith(b"{")
        return load_from_json_bytes(raw_bytes)

    # Inline payload ciphertext

    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=False)
    assert sorted(p.name for p in tmp_path.iterdir()) == [cryptainer_filename]  # Written at the exact path given
    assert _load_raw_tree()["payload_ciphertext_struct"]["ciphertext_value"] == ciphertext_value
    assert load_cryptainer_from_filesystem(cryptainer_filepath) == cryptainer
    decrypted, _operation_report = decrypt_payload_from_cryptainer(load_cryptainer_from_filesystem(cryptainer_filepath))
    assert decrypted == payload
    os.remove(cryptainer_filepath)

    # Offloaded payload ciphertext

    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer)
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted([cryptainer_filename, offloaded_filepath.name])
    assert _load_raw_tree()["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER
    assert offloaded_filepath.read_bytes() == ciphertext_value
    assert load_cryptainer_from_filesystem(cryptainer_filepath) == cryptainer
    truncated_cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=False)
    assert "payload_ciphertext_struct" not in truncated_cryptainer
    assert get_cryptainer_size_on_filesystem(cryptainer_filepath) == (
        cryptainer_filepath.stat().st_size + len(ciphertext_value)
    )

    delete_cryptainer_from_filesystem(cryptainer_filepath)
    assert list(tmp_path.iterdir()) == []


def test_filesystem_cryptainer_explicit_legacy_path(tmp_path):
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"xyz", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
    )
    cryptainer_filepath = tmp_path / "x.crypt"
    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.crypt", "x.crypt.payload"]
    assert load_from_json_file(cryptainer_filepath)["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER
    assert load_cryptainer_from_filesystem(cryptainer_filepath) == cryptainer


def test_filesystem_cryptainer_format_contradicting_its_name(tmp_path):
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"xyz", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
    )
    dump_cryptainer_to_filesystem(tmp_path / "x.crypt.json", cryptainer=cryptainer)
    os.rename(tmp_path / "x.crypt.json", tmp_path / "x.crypt.cbor")
    os.rename(tmp_path / "x.crypt.json.payload", tmp_path / "x.crypt.cbor.payload")
    with pytest.raises(DocumentFormatError, match="should be WA-CBOR from its name"):
        load_cryptainer_from_filesystem(tmp_path / "x.crypt.cbor")

    # Temporary names are read in the format of their final name
    os.rename(tmp_path / "x.crypt.cbor", tmp_path / "x.crypt.cbor~")
    with pytest.raises(DocumentFormatError, match="should be WA-CBOR from its name"):
        load_cryptainer_from_filesystem(tmp_path / "x.crypt.cbor~")

    # Unsupported values fail before anything gets written
    cryptainer["cryptainer_metadata"] = dict(naive_datetime=datetime(2020, 1, 1))
    with pytest.raises(WaCborEncodingError):
        dump_cryptainer_to_filesystem(tmp_path / "y.crypt.cbor", cryptainer=cryptainer)
    assert not (tmp_path / "y.crypt.cbor").exists()
    assert not (tmp_path / "y.crypt.cbor.payload").exists()


def _get_cryptainer_file_format(cryptainer_filepath):
    """Detect the format of a cryptainer file from its content only."""
    first_byte = Path(cryptainer_filepath).read_bytes()[:1]
    if first_byte == b"{":
        return DocumentFormat.JSON
    assert first_byte and (first_byte[0] == 0xBF or 0xA0 <= first_byte[0] <= 0xBB), first_byte  # A CBOR map
    return DocumentFormat.CBOR


def _get_sorted_filenames(directory):
    return sorted(path.name for path in Path(directory).iterdir())


@pytest.mark.parametrize("cryptainer_file_format", [None, DocumentFormat.JSON, DocumentFormat.CBOR])
def test_cryptainer_storage_format_setting(tmp_path, cryptainer_file_format):
    extra_kwargs = dict(cryptainer_file_format=cryptainer_file_format) if cryptainer_file_format else {}
    expected_format = cryptainer_file_format or DocumentFormat.JSON  # Extended JSON by default
    suffix = ".crypt.cbor" if expected_format == DocumentFormat.CBOR else ".crypt.json"

    storage = CryptainerStorage(
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path, keystore_pool=DUMMY_KEYSTORE_POOL, **extra_kwargs
    )

    # Synchronous encryption, streamed to the storage
    cryptainer_name = storage.encrypt_file("video.mp4", payload=b"abc", cryptainer_metadata=None)
    assert cryptainer_name == "video.mp4" + suffix

    # Enqueued encryption, with the caller's basename kept as is
    storage.enqueue_file_for_encryption("Clip.MP4", b"def", cryptainer_metadata=dict(a=1))
    storage.wait_for_idle_state()

    # Encryption stream, with a temporary cryptainer named after the final one
    cryptainer_encryption_stream = storage.create_cryptainer_encryption_stream(
        "stream.dat", cryptainer_metadata=None, signature_policy=None, cryptoconf=SIMPLE_CRYPTOCONF
    )
    temporary_name = "stream.dat" + suffix + "~"
    assert storage.list_cryptainer_names(finished=False) == [Path(temporary_name)]
    assert Path(temporary_name) not in storage.list_cryptainer_names(finished=True)
    assert _get_cryptainer_file_format(tmp_path / temporary_name) == expected_format
    assert storage.load_cryptainer_from_storage(temporary_name)["cryptainer_state"] == "STARTED"
    cryptainer_encryption_stream.encrypt_chunk(b"ghi")
    cryptainer_encryption_stream.finalize_cryptainer()
    assert storage.list_cryptainer_names(finished=False) == []

    # Non-streamed encryption, with an inline payload ciphertext
    storage_without_offloading = CryptainerStorage(
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path, offload_payload_ciphertext=False,
        keystore_pool=DUMMY_KEYSTORE_POOL, **extra_kwargs
    )
    storage_without_offloading.encrypt_file("inline.txt", payload=b"jkl", cryptainer_metadata=None)

    expected_names = sorted(["Clip.MP4" + suffix, "inline.txt" + suffix, "stream.dat" + suffix, "video.mp4" + suffix])
    assert sorted(str(name) for name in storage.list_cryptainer_names()) == expected_names
    assert _get_sorted_filenames(tmp_path) == sorted(
        expected_names + [name + ".payload" for name in expected_names if not name.startswith("inline")]
    )
    for name, payload in zip(expected_names, [b"def", b"jkl", b"ghi", b"abc"]):
        assert _get_cryptainer_file_format(tmp_path / name) == expected_format
        result, _operation_report = storage.decrypt_cryptainer_from_storage(name)
        assert result == payload

    # Storages of every format read cryptainers of every format
    for other_format in DOCUMENT_FORMATS:
        other_storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, cryptainer_dir=tmp_path, cryptainer_file_format=other_format)
        assert sorted(str(name) for name in other_storage.list_cryptainer_names()) == expected_names
        result, _operation_report = other_storage.decrypt_cryptainer_from_storage("Clip.MP4" + suffix)
        assert result == b"def"

    with pytest.raises(ValueError, match="Unknown cryptainer file format"):
        CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, cryptainer_dir=tmp_path, cryptainer_file_format="yaml")


def test_cryptainer_storage_listing_of_mixed_storage(tmp_path):
    for filename in [
        "a.crypt",
        "a.crypt.payload",
        "b.crypt.json",
        "c.crypt.cbor",
        "c.crypt.cbor.payload",
        "notes.txt",
        "d.crypt.json.payload",
        "e.json",
        "f.cbor",
        "g.crypt.yaml",
    ]:
        (tmp_path / filename).touch()

    storage = ReadonlyCryptainerStorage(cryptainer_dir=tmp_path)
    expected_names = [Path("a.crypt"), Path("b.crypt.json"), Path("c.crypt.cbor")]
    assert storage.list_cryptainer_names(as_sorted_list=True) == expected_names
    assert sorted(storage.list_cryptainer_names()) == expected_names
    assert storage.list_cryptainer_names(as_sorted_list=True, as_absolute_paths=True) == [
        tmp_path / name for name in expected_names
    ]
    assert storage.list_cryptainer_names(finished=False) == []
    assert storage.get_cryptainer_count() == 3

    # Unfinished cryptainers of all suffixes
    for filename in ["a.crypt~", "b.crypt.json~", "x.crypt.cbor~", "y.crypt.cbor~~", "z.payload~"]:
        (tmp_path / filename).touch()
    expected_unfinished_names = [Path("a.crypt~"), Path("b.crypt.json~"), Path("x.crypt.cbor~")]
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=False) == expected_unfinished_names
    assert storage.list_cryptainer_names(as_sorted_list=True) == expected_names
    assert storage.list_cryptainer_names(as_sorted_list=True, finished=None) == sorted(
        expected_names + expected_unfinished_names
    )


def test_cryptainer_storage_listing_of_suffixes_in_another_letter_case(tmp_path):
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
    )
    dump_cryptainer_to_filesystem(tmp_path / "a.CRYPT.JSON", cryptainer=cryptainer)  # Offloaded payload
    dump_cryptainer_to_filesystem(tmp_path / "b.crypt.json", cryptainer=cryptainer, offload_payload_ciphertext=False)
    dump_cryptainer_to_filesystem(tmp_path / "C.Crypt.Cbor", cryptainer=cryptainer)
    (tmp_path / "D.CRYPT~").touch()
    assert _get_sorted_filenames(tmp_path) == [
        "C.Crypt.Cbor",
        "C.Crypt.Cbor.payload",
        "D.CRYPT~",
        "a.CRYPT.JSON",
        "a.CRYPT.JSON.payload",
        "b.crypt.json",
    ]
    assert _get_cryptainer_file_format(tmp_path / "a.CRYPT.JSON") == DocumentFormat.JSON
    assert _get_cryptainer_file_format(tmp_path / "C.Crypt.Cbor") == DocumentFormat.CBOR

    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, cryptainer_dir=tmp_path)
    assert sorted(str(name) for name in storage.list_cryptainer_names()) == [  # Actual names, on every platform
        "C.Crypt.Cbor",
        "a.CRYPT.JSON",
        "b.crypt.json",
    ]
    assert storage.list_cryptainer_names(finished=False) == [Path("D.CRYPT~")]

    for cryptainer_name in ["a.CRYPT.JSON", "b.crypt.json", "C.Crypt.Cbor"]:
        result, _operation_report = storage.decrypt_cryptainer_from_storage(cryptainer_name)
        assert result == b"abc"

    properties = storage.list_cryptainer_properties(with_size=True, with_offloaded=True)
    properties = sorted(properties, key=lambda entry: str(entry["name"]))
    assert [(str(entry["name"]), entry["offloaded"]) for entry in properties] == [
        ("C.Crypt.Cbor", True),
        ("a.CRYPT.JSON", True),
        ("b.crypt.json", False),
    ]
    assert properties[1]["size"] == (
        (tmp_path / "a.CRYPT.JSON").stat().st_size + (tmp_path / "a.CRYPT.JSON.payload").stat().st_size
    )

    storage.delete_cryptainer("a.CRYPT.JSON")
    assert _get_sorted_filenames(tmp_path) == ["C.Crypt.Cbor", "C.Crypt.Cbor.payload", "D.CRYPT~", "b.crypt.json"]


def test_cryptainer_storage_same_basename_in_two_formats(tmp_path):
    json_storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path)
    cbor_storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path, cryptainer_file_format=DocumentFormat.CBOR
    )
    json_storage.encrypt_file("a", payload=b"json payload", cryptainer_metadata=None)
    cbor_storage.encrypt_file("a", payload=b"cbor payload", cryptainer_metadata=None)
    assert _get_sorted_filenames(tmp_path) == ["a.crypt.cbor", "a.crypt.cbor.payload", "a.crypt.json", "a.crypt.json.payload"]

    for storage in (json_storage, cbor_storage):
        assert storage.list_cryptainer_names(as_sorted_list=True) == [Path("a.crypt.cbor"), Path("a.crypt.json")]
        assert storage.decrypt_cryptainer_from_storage("a.crypt.json")[0] == b"json payload"
        assert storage.decrypt_cryptainer_from_storage("a.crypt.cbor")[0] == b"cbor payload"

    json_storage.delete_cryptainer("a.crypt.cbor")
    assert _get_sorted_filenames(tmp_path) == ["a.crypt.json", "a.crypt.json.payload"]
    assert cbor_storage.decrypt_cryptainer_from_storage("a.crypt.json")[0] == b"json payload"

    cbor_storage.encrypt_file("a", payload=b"cbor payload", cryptainer_metadata=None)
    cbor_storage.delete_cryptainer("a.crypt.json")
    assert _get_sorted_filenames(tmp_path) == ["a.crypt.cbor", "a.crypt.cbor.payload"]
    assert json_storage.decrypt_cryptainer_from_storage("a.crypt.cbor")[0] == b"cbor payload"


class _LogRecordCollector(logging.Handler):
    """Equivalent of the caplog fixture, which is unavailable since the pytest logging plugin is disabled."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def clear(self):
        self.records = []


@pytest.fixture
def log_records():
    collector = _LogRecordCollector()
    cryptainer_logger = logging.getLogger("wacryptolib.cryptainer")
    cryptainer_logger.addHandler(collector)
    try:
        yield collector
    finally:
        cryptainer_logger.removeHandler(collector)


def _get_same_basename_warnings(caplog):
    return [
        record.getMessage()
        for record in caplog.records
        if record.levelname == "WARNING" and "same basename in another format" in record.getMessage()
    ]


def test_cryptainer_storage_warning_on_same_basename_in_another_format(tmp_path, log_records):
    caplog = log_records
    cryptainer = encrypt_payload_into_cryptainer(keystore_pool=DUMMY_KEYSTORE_POOL,
        payload=b"old", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
    )
    dump_cryptainer_to_filesystem(tmp_path / "video.mp4.crypt", cryptainer=cryptainer)  # Legacy cryptainer
    legacy_snapshot = {name: (tmp_path / name).read_bytes() for name in _get_sorted_filenames(tmp_path)}
    assert sorted(legacy_snapshot) == ["video.mp4.crypt", "video.mp4.crypt.payload"]

    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path)

    caplog.clear()
    storage.encrypt_file("other.mp4", payload=b"other", cryptainer_metadata=None)
    assert _get_same_basename_warnings(caplog) == []

    caplog.clear()
    storage.encrypt_file("video.mp4", payload=b"new", cryptainer_metadata=None)
    (warning,) = _get_same_basename_warnings(caplog)
    assert "video.mp4.crypt.json" in warning
    assert "existing cryptainer video.mp4.crypt," in warning

    for name, content in legacy_snapshot.items():
        assert (tmp_path / name).read_bytes() == content  # Untouched sibling and payload
    assert storage.decrypt_cryptainer_from_storage("video.mp4.crypt")[0] == b"old"
    assert storage.decrypt_cryptainer_from_storage("video.mp4.crypt.json")[0] == b"new"

    json_snapshot = {name: (tmp_path / name).read_bytes() for name in _get_sorted_filenames(tmp_path)}

    # Enqueued encryption into a CBOR storage, next to both the legacy and the JSON cryptainers
    cbor_storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path, cryptainer_file_format=DocumentFormat.CBOR
    )
    caplog.clear()
    cbor_storage.enqueue_file_for_encryption("video.mp4", b"newer", cryptainer_metadata=None)
    cbor_storage.wait_for_idle_state()
    warnings = _get_same_basename_warnings(caplog)
    assert len(warnings) == 2
    assert all("video.mp4.crypt.cbor" in warning for warning in warnings)
    assert any("existing cryptainer video.mp4.crypt," in warning for warning in warnings)
    assert any("existing cryptainer video.mp4.crypt.json," in warning for warning in warnings)

    # Encryption stream, overwriting its own format on request, but warning about the other ones
    caplog.clear()
    cryptainer_encryption_stream = storage.create_cryptainer_encryption_stream(
        "video.mp4", cryptainer_metadata=None, signature_policy=None, cryptoconf=SIMPLE_CRYPTOCONF, overwrite=True
    )
    cryptainer_encryption_stream.encrypt_chunk(b"newest")
    cryptainer_encryption_stream.finalize_cryptainer()
    warnings = _get_same_basename_warnings(caplog)
    assert len(warnings) == 2
    assert any("existing cryptainer video.mp4.crypt," in warning for warning in warnings)
    assert any("existing cryptainer video.mp4.crypt.cbor," in warning for warning in warnings)

    for name, content in json_snapshot.items():
        if name.startswith("video.mp4.crypt.json"):
            continue  # Overwritten by the stream of the same format
        assert (tmp_path / name).read_bytes() == content
    assert storage.decrypt_cryptainer_from_storage("video.mp4.crypt")[0] == b"old"
    assert storage.decrypt_cryptainer_from_storage("video.mp4.crypt.cbor")[0] == b"newer"
    assert storage.decrypt_cryptainer_from_storage("video.mp4.crypt.json")[0] == b"newest"



# Names whose NFC and NFD forms differ: "Cafe" with an acute accent ends with U+00E9 in NFC, with "e" and U+0301 in NFD
_NFC_CAFE = "Caf\u00e9"
_NFD_CAFE = "Cafe\u0301"


def _filesystem_distinguishes_normalization_forms(directory):
    """True if the filesystem of this directory can hold two files whose names differ only by their Unicode
    normalization form (e.g. ext4 and NTFS, unlike APFS and HFS+ which resolve both forms to the same file)."""
    probe_dir = Path(directory) / "nfc_probe"
    probe_dir.mkdir()
    try:
        (probe_dir / _NFC_CAFE).write_bytes(b"")
        (probe_dir / _NFD_CAFE).write_bytes(b"")
        return len(os.listdir(probe_dir)) == 2
    finally:
        shutil.rmtree(probe_dir)


def _has_decomposed_name(directory):
    return any("\u0301" in name for name in os.listdir(directory))


def test_cryptainer_storage_creates_nfc_names(tmp_path):
    assert _NFC_CAFE != _NFD_CAFE and unicodedata.normalize("NFC", _NFD_CAFE) == _NFC_CAFE

    storage = CryptainerStorage(
        keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path
    )
    cryptainer_name = storage.encrypt_file(_NFD_CAFE + ".mp4", payload=b"sync", cryptainer_metadata=None)
    assert cryptainer_name == _NFC_CAFE + ".mp4.crypt.json"
    assert _get_sorted_filenames(tmp_path) == [_NFC_CAFE + ".mp4.crypt.json", _NFC_CAFE + ".mp4.crypt.json.payload"]

    storage.enqueue_file_for_encryption(_NFD_CAFE + ".wav", payload=b"async", cryptainer_metadata=None)
    storage.wait_for_idle_state()
    assert _NFC_CAFE + ".wav.crypt.json" in _get_sorted_filenames(tmp_path)

    # The temporary name of an encryption stream is in NFC too, for every storage format
    for cryptainer_file_format, suffix in [(DocumentFormat.JSON, ".crypt.json"), (FLIGHTBOX_FILE_FORMAT, ".flightbox")]:
        stream_storage = CryptainerStorage(
            keystore_pool=DUMMY_KEYSTORE_POOL,
            default_cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_dir=tmp_path,
            cryptainer_file_format=cryptainer_file_format,
        )
        cryptainer_encryption_stream = stream_storage.create_cryptainer_encryption_stream(
            _NFD_CAFE + ".avi", cryptainer_metadata=None, signature_policy=None
        )
        cryptainer_encryption_stream.encrypt_chunk(b"stream")
        assert _NFC_CAFE + ".avi" + suffix + CRYPTAINER_TEMP_SUFFIX in _get_sorted_filenames(tmp_path)
        cryptainer_encryption_stream.finalize_cryptainer()
        assert _NFC_CAFE + ".avi" + suffix in _get_sorted_filenames(tmp_path)

    assert not _has_decomposed_name(tmp_path)
    assert storage.decrypt_cryptainer_from_storage(_NFC_CAFE + ".mp4.crypt.json")[0] == b"sync"
    assert storage.decrypt_cryptainer_from_storage(_NFC_CAFE + ".wav.crypt.json")[0] == b"async"
    assert storage.decrypt_cryptainer_from_storage(_NFC_CAFE + ".avi.flightbox")[0] == b"stream"

    # NFC, not NFKC: compatibility characters are kept in names
    assert storage.encrypt_file("\ufb01le\xb2", payload=b"x", cryptainer_metadata=None) == "\ufb01le\xb2.crypt.json"


@pytest.mark.skipif(sys.platform == "darwin", reason="APFS and HFS+ don't accept names which aren't valid UTF-8")
def test_cryptainer_storage_keeps_undecodable_names(tmp_path):
    latin1_basename = b"Caf\xe9".decode("utf8", "surrogateescape")  # Lone surrogate, kept as given
    if sys.platform == "win32":
        latin1_basename = "Caf\udce9"  # Unpaired UTF-16 code unit, which NTFS accepts too
    storage = CryptainerStorage(
        keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path
    )
    cryptainer_name = storage.encrypt_file(latin1_basename, payload=b"latin1", cryptainer_metadata=None)
    assert cryptainer_name == latin1_basename + ".crypt.json"
    if sys.platform != "win32":
        assert b"Caf\xe9.crypt.json" in os.listdir(os.fsencode(tmp_path))  # Raw byte 0xE9, as before
    assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"latin1"


def test_cryptainer_storage_keeps_and_finds_nfd_names(tmp_path):
    cryptainer = encrypt_payload_into_cryptainer(
        keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"copied", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
    )
    nfd_name = _NFD_CAFE + ".crypt.json"
    nfc_name = _NFC_CAFE + ".crypt.json"
    dump_cryptainer_to_filesystem(tmp_path / nfd_name, cryptainer=cryptainer)  # E.g. copied from another system
    snapshot = {name: (tmp_path / name).read_bytes() for name in _get_sorted_filenames(tmp_path)}
    assert sorted(snapshot) == [nfd_name, nfd_name + ".payload"]

    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, cryptainer_dir=tmp_path)

    # Listings return the actual names
    assert storage.list_cryptainer_names() == [Path(nfd_name)]
    assert [entry["name"] for entry in storage.list_cryptainer_properties(with_size=True)] == [Path(nfd_name)]

    # Lookups find the NFD cryptainer under both forms
    for name in (nfd_name, nfc_name, Path(nfc_name)):
        assert storage.is_valid_cryptainer_name(name)
        assert storage.load_cryptainer_from_storage(name, include_payload_ciphertext=False)["cryptainer_uid"]
        assert storage.decrypt_cryptainer_from_storage(name)[0] == b"copied"
        storage.check_cryptainer_sanity(name)

    # Nothing got created, renamed or modified
    assert {name: (tmp_path / name).read_bytes() for name in _get_sorted_filenames(tmp_path)} == snapshot

    # An absent name keeps the usual error
    assert not storage.is_valid_cryptainer_name("Caf\xe8.crypt.json")
    with pytest.raises(FileNotFoundError):
        storage.load_cryptainer_from_storage("Caf\xe8.crypt.json")

    # Deletion under the NFC name removes the NFD cryptainer and its payload file
    storage.delete_cryptainer(nfc_name)
    assert _get_sorted_filenames(tmp_path) == []


def test_cryptainer_storage_ambiguous_nfc_lookup(tmp_path):
    if not _filesystem_distinguishes_normalization_forms(tmp_path):
        pytest.skip("This filesystem can't hold two names which differ only by their normalization form")

    # "\xc9t\xe9" in NFD, in NFC, and with its "\xc9" precomposed and its "\xe9" decomposed
    nfd_name = unicodedata.normalize("NFD", "\xc9t\xe9.crypt.json")
    nfc_name = unicodedata.normalize("NFC", nfd_name)
    mixed_name = "\xc9te\u0301.crypt.json"
    assert len({nfd_name, nfc_name, mixed_name}) == 3

    for name, payload in [(nfd_name, b"nfd"), (nfc_name, b"nfc")]:
        cryptainer = encrypt_payload_into_cryptainer(
            keystore_pool=DUMMY_KEYSTORE_POOL, payload=payload, cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
        )
        dump_cryptainer_to_filesystem(tmp_path / name, cryptainer=cryptainer, offload_payload_ciphertext=False)
    snapshot = {name: (tmp_path / name).read_bytes() for name in _get_sorted_filenames(tmp_path)}

    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, cryptainer_dir=tmp_path)
    assert sorted(storage.list_cryptainer_names()) == sorted([Path(nfd_name), Path(nfc_name)])

    # Exact names keep their fast path
    assert storage.decrypt_cryptainer_from_storage(nfd_name)[0] == b"nfd"
    assert storage.decrypt_cryptainer_from_storage(nfc_name)[0] == b"nfc"

    # A name matching neither exactly fails, naming both files
    for lookup in (
        lambda: storage.load_cryptainer_from_storage(mixed_name),
        lambda: storage.decrypt_cryptainer_from_storage(mixed_name),
        lambda: storage.delete_cryptainer(mixed_name),
        lambda: storage.is_valid_cryptainer_name(mixed_name),
    ):
        with pytest.raises(AmbiguousCryptainerNameError) as exc_info:
            lookup()
        assert repr(nfd_name) in str(exc_info.value)
        assert repr(nfc_name) in str(exc_info.value)

    assert {name: (tmp_path / name).read_bytes() for name in _get_sorted_filenames(tmp_path)} == snapshot


def test_cryptainer_storage_warning_on_same_basename_in_another_normalization_form(tmp_path, log_records):
    caplog = log_records
    cryptainer = encrypt_payload_into_cryptainer(
        keystore_pool=DUMMY_KEYSTORE_POOL, payload=b"old", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None
    )
    nfd_legacy_name = _NFD_CAFE + ".crypt"
    dump_cryptainer_to_filesystem(tmp_path / nfd_legacy_name, cryptainer=cryptainer)  # Legacy cryptainer, in NFD
    legacy_snapshot = {name: (tmp_path / name).read_bytes() for name in _get_sorted_filenames(tmp_path)}

    storage = CryptainerStorage(
        keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=tmp_path
    )
    caplog.clear()
    assert storage.encrypt_file(_NFC_CAFE, payload=b"new", cryptainer_metadata=None) == _NFC_CAFE + ".crypt.json"
    (warning,) = _get_same_basename_warnings(caplog)
    assert "Cryptainer %s.crypt.json " % _NFC_CAFE in warning
    assert "existing cryptainer %s," % nfd_legacy_name in warning  # Its actual name

    for name, content in legacy_snapshot.items():
        assert (tmp_path / name).read_bytes() == content  # Both files remain, untouched
    assert storage.decrypt_cryptainer_from_storage(nfd_legacy_name)[0] == b"old"
    assert storage.decrypt_cryptainer_from_storage(_NFC_CAFE + ".crypt.json")[0] == b"new"

    # An NFD basename gives the same warning, once
    caplog.clear()
    with pytest.raises(FileExistsError):  # Its NFC name is the one of the cryptainer written above
        storage.encrypt_file(_NFD_CAFE, payload=b"newer", cryptainer_metadata=None, cryptoconf=SIMPLE_CRYPTOCONF)
    caplog.clear()
    storage.encrypt_file(
        _NFD_CAFE, payload=b"newer", cryptainer_metadata=None, cryptoconf=SIMPLE_CRYPTOCONF, overwrite=True
    )
    (warning,) = _get_same_basename_warnings(caplog)
    assert "existing cryptainer %s," % nfd_legacy_name in warning


def test_cryptainer_storage_in_nfd_named_directory(tmp_path):
    if not _filesystem_distinguishes_normalization_forms(tmp_path):
        pytest.skip("This filesystem resolves both normalization forms of a name to the same directory")
    nfd_dir = tmp_path / _NFD_CAFE
    nfd_dir.mkdir()

    storage = CryptainerStorage(
        keystore_pool=DUMMY_KEYSTORE_POOL, default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=nfd_dir
    )
    cryptainer_name = storage.encrypt_file("clip.mp4", payload=b"inside", cryptainer_metadata=None)
    assert os.listdir(tmp_path) == [_NFD_CAFE]  # No directory created in NFC
    assert sorted(os.listdir(nfd_dir)) == ["clip.mp4.crypt.json", "clip.mp4.crypt.json.payload"]
    assert storage.list_cryptainer_names() == [Path(cryptainer_name)]
    assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"inside"



@pytest.mark.parametrize("cryptainer_file_format", [DocumentFormat.JSON, DocumentFormat.CBOR, FLIGHTBOX_FILE_FORMAT])
def test_cryptainer_storage_keeps_nfd_metadata(tmp_path, cryptainer_file_format):
    # Names are converted to NFC, never the strings stored inside cryptainers
    nfd_metadata = {"place": _NFD_CAFE, _NFD_CAFE: [_NFD_CAFE + " cr\xe8me"]}
    storage = CryptainerStorage(
        keystore_pool=DUMMY_KEYSTORE_POOL,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_dir=tmp_path,
        cryptainer_file_format=cryptainer_file_format,
    )
    cryptainer_name = storage.encrypt_file(_NFD_CAFE, payload=b"data", cryptainer_metadata=nfd_metadata)
    assert _NFC_CAFE in cryptainer_name

    cryptainer = storage.load_cryptainer_from_storage(cryptainer_name, include_payload_ciphertext=False)
    assert cryptainer["cryptainer_metadata"] == nfd_metadata
    assert cryptainer["cryptainer_metadata"]["place"] == "Cafe\u0301"  # Not in NFC
    assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"data"


def _seed_storage_with_legacy_corpus_cryptainer(tmp_path):
    from _compatibility_corpus import CORPUS_DIR, copy_keystore_pool

    corpus_cryptainer_dir = CORPUS_DIR / "cryptainers" / "2026_current"
    sidecar_path = corpus_cryptainer_dir / "03_multiple_layers_offloaded_with_metadata.crypt.json"
    sidecar = load_from_json_file(sidecar_path)
    assert sidecar["payload_offloaded"]

    cryptainer_dir = tmp_path / "cryptainers"
    cryptainer_dir.mkdir()
    for suffix in ("", ".payload"):
        shutil.copyfile(
            corpus_cryptainer_dir / ("03_multiple_layers_offloaded_with_metadata.crypt" + suffix),
            cryptainer_dir / ("old.crypt" + suffix),
        )
    keystore_pool = copy_keystore_pool(sidecar_path, sidecar["keystore_pool"], tmp_path)
    plaintext = (sidecar_path.parent / sidecar["plaintext"]).resolve().read_bytes()
    return cryptainer_dir, keystore_pool, plaintext, sidecar["cryptainer_metadata"]


def test_cryptainer_storage_with_legacy_cryptainer_of_corpus(tmp_path):
    cryptainer_dir, keystore_pool, plaintext, cryptainer_metadata = _seed_storage_with_legacy_corpus_cryptainer(
        tmp_path
    )
    total_size = sum(path.stat().st_size for path in cryptainer_dir.iterdir())

    for StorageClass in (ReadonlyCryptainerStorage, CryptainerStorage):
        storage = StorageClass(cryptainer_dir=cryptainer_dir, keystore_pool=keystore_pool)
        assert storage.list_cryptainer_names() == [Path("old.crypt")]
        assert storage.list_cryptainer_names(finished=False) == []
        cryptainer = storage.load_cryptainer_from_storage("old.crypt")
        assert cryptainer["cryptainer_metadata"] == cryptainer_metadata
        assert storage.load_cryptainer_from_storage(0) == cryptainer
        storage.check_cryptainer_sanity("old.crypt")
        result, operation_report = storage.decrypt_cryptainer_from_storage("old.crypt")
        assert result == plaintext
        assert not operation_report.has_errors()
        (properties,) = storage.list_cryptainer_properties(with_size=True, with_offloaded=True)
        assert properties == dict(name=Path("old.crypt"), size=total_size, offloaded=True)

    # Storages of both formats write next to it with a warning, without touching it
    for cryptainer_file_format in DOCUMENT_FORMATS:
        storage = CryptainerStorage(
            default_cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_dir=cryptainer_dir,
            keystore_pool=keystore_pool,
            cryptainer_file_format=cryptainer_file_format,
        )
        storage.encrypt_file("old", payload=b"new", cryptainer_metadata=None)
    assert _get_sorted_filenames(cryptainer_dir) == [
        "old.crypt",
        "old.crypt.cbor",
        "old.crypt.cbor.payload",
        "old.crypt.json",
        "old.crypt.json.payload",
        "old.crypt.payload",
    ]
    assert storage.decrypt_cryptainer_from_storage("old.crypt")[0] == plaintext

    storage.delete_cryptainer("old.crypt")
    assert _get_sorted_filenames(cryptainer_dir) == [
        "old.crypt.cbor",
        "old.crypt.cbor.payload",
        "old.crypt.json",
        "old.crypt.json.payload",
    ]


@pytest.mark.parametrize("purge_setting", ["max_cryptainer_age", "max_cryptainer_count", "max_cryptainer_quota"])
def test_cryptainer_storage_purge_of_legacy_cryptainer_of_corpus(tmp_path, purge_setting):
    cryptainer_dir, keystore_pool, _plaintext, _cryptainer_metadata = _seed_storage_with_legacy_corpus_cryptainer(
        tmp_path
    )
    os.utime(cryptainer_dir / "old.crypt", (1000, 1000))  # Oldest cryptainer, by its file time

    purge_kwargs = dict(
        max_cryptainer_age=dict(max_cryptainer_age=timedelta(days=1)),
        max_cryptainer_count=dict(max_cryptainer_count=1),
        max_cryptainer_quota=dict(max_cryptainer_quota=20000),  # The legacy cryptainer alone exceeds it
    )[purge_setting]
    storage = CryptainerStorage(
        default_cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_dir=cryptainer_dir, keystore_pool=keystore_pool, **purge_kwargs
    )
    storage.encrypt_file("recent", payload=b"abc", cryptainer_metadata=None)
    assert (cryptainer_dir / "old.crypt").stat().st_size + (cryptainer_dir / "old.crypt.payload").stat().st_size > 20000
    assert storage.purge_exceeding_cryptainers() == 1
    assert _get_sorted_filenames(cryptainer_dir) == ["recent.crypt.json", "recent.crypt.json.payload"]


def _get_nested_key_cipher_layers(levels, shared_secrets=False):
    key_cipher_layers = [dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)]
    for _ in range(levels - 1):
        if shared_secrets:
            key_cipher_layer = dict(
                key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                key_shared_secret_threshold=1,
                key_shared_secret_shards=[dict(key_cipher_layers=key_cipher_layers)],
            )
        else:
            key_cipher_layer = dict(key_cipher_algo="AES_EAX", key_cipher_layers=key_cipher_layers)
        key_cipher_layers = [key_cipher_layer]
    return key_cipher_layers


def _get_cryptoconf_with_nested_key_cipher_layers(levels, shared_secrets=False):
    return dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                payload_ciphertext_signatures=[],
                key_cipher_layers=_get_nested_key_cipher_layers(levels, shared_secrets=shared_secrets),
            )
        ]
    )


@pytest.mark.parametrize("shared_secrets, max_wacbor_levels", [(False, 30), (True, 15)])
def test_cryptoconf_too_deep_for_cryptainer_file_format_is_refused_upfront(shared_secrets, max_wacbor_levels):
    from wacryptolib.cryptainer import check_cryptoconf_fits_cryptainer_file_format
    import io
    from wacryptolib.utilities.wacbor import WaCborEncodingError, dump_to_cbor_bytes

    storable_cryptoconf = _get_cryptoconf_with_nested_key_cipher_layers(max_wacbor_levels, shared_secrets)
    too_deep_cryptoconf = _get_cryptoconf_with_nested_key_cipher_layers(max_wacbor_levels + 1, shared_secrets)
    check_cryptoconf_sanity(storable_cryptoconf)
    check_cryptoconf_sanity(too_deep_cryptoconf)  # Extended JSON files can hold it

    for cryptoconf in (storable_cryptoconf, too_deep_cryptoconf):
        check_cryptoconf_fits_cryptainer_file_format(cryptoconf, "json")
    check_cryptoconf_fits_cryptainer_file_format(storable_cryptoconf, "cbor")
    with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
        check_cryptoconf_fits_cryptainer_file_format(too_deep_cryptoconf, "cbor")
    with pytest.raises(ValueError, match="Unknown cryptainer file format"):
        check_cryptoconf_fits_cryptainer_file_format(storable_cryptoconf, "yaml")
    with pytest.raises(ValueError, match="Unknown cryptainer file format"):
        CryptainerEncryptor(keystore_pool=DUMMY_KEYSTORE_POOL, signature_policy=None, cryptainer_file_format="yaml")

    # These cryptoconfs are deeper than the default nesting cap, which is disabled here (see the tests of the cap)
    with pytest.raises(SchemaValidationError, match="nesting depth %d exceeds the limit of 8" % max_wacbor_levels):
        CryptainerEncryptor(
            signature_policy=None, keystore_pool=InMemoryKeystorePool(), cryptainer_file_format="cbor"
        ).encrypt_data(b"abc", cryptoconf=storable_cryptoconf, cryptainer_metadata=None)

    # The check is the exact bound of the WA-CBOR encoder, for cryptainers as for their cryptoconfs
    keystore_pool = InMemoryKeystorePool()
    encryptor = CryptainerEncryptor(
        signature_policy=None,
        keystore_pool=keystore_pool,
        key_ciphertext_format="cbor",
        cryptainer_file_format="cbor",
        max_key_cipher_nesting_depth=None,
    )
    cryptainer = encryptor.encrypt_data(b"abc", cryptoconf=storable_cryptoconf, cryptainer_metadata={"a": 1})
    assert load_from_cbor_bytes(dump_to_cbor_bytes(cryptainer)) == cryptainer
    dump_to_cbor_bytes(storable_cryptoconf)
    with pytest.raises(WaCborEncodingError):
        dump_to_cbor_bytes(too_deep_cryptoconf)

    # An encryptor knowing its target file format refuses the cryptoconf before any random draw or key generation
    keystore_pool = InMemoryKeystorePool()
    with patch("wacryptolib.cryptainer._encryptor.generate_uuid0") as generate_uuid0_mock, patch(
        "wacryptolib.cryptainer._encryptor.generate_symkey"
    ) as generate_symkey_mock:
        encryptor = CryptainerEncryptor(
            signature_policy=None,
            keystore_pool=keystore_pool,
            key_ciphertext_format="cbor",
            cryptainer_file_format="cbor",
            max_key_cipher_nesting_depth=None,
        )
        with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
            encryptor.encrypt_data(b"abc", cryptoconf=too_deep_cryptoconf, cryptainer_metadata=None)
        with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
            encryptor.build_cryptainer_and_encryption_pipeline(
                cryptoconf=too_deep_cryptoconf, output_stream=io.BytesIO(), cryptainer_metadata=None
            )
    assert not generate_uuid0_mock.called and not generate_symkey_mock.called
    assert not keystore_pool.get_local_keyfactory().list_keypair_identifiers()

    # Without a target file format, or for Extended JSON files, the cryptoconf is still accepted
    for cryptainer_file_format in (None, "json"):
        encryptor = CryptainerEncryptor(
            signature_policy=None,
            keystore_pool=keystore_pool,
            key_ciphertext_format="cbor",
            cryptainer_file_format=cryptainer_file_format,
            max_key_cipher_nesting_depth=None,
        )
        cryptainer = encryptor.encrypt_data(b"abc", cryptoconf=too_deep_cryptoconf, cryptainer_metadata=None)
        with pytest.raises(WaCborEncodingError):
            dump_to_cbor_bytes(cryptainer)
        dump_to_json_bytes(cryptainer)


@pytest.mark.parametrize("cryptainer_file_format", ["cbor", "flightbox"])
def test_cryptoconf_too_deep_for_cryptainer_file_format_is_refused_upfront_by_pipeline_and_storage(
    tmp_path, cryptainer_file_format
):
    # CPY-7: the streaming pipeline and the storage give their target file format to the encryptor
    too_deep_cryptoconf = _get_cryptoconf_with_nested_key_cipher_layers(31)
    storable_cryptoconf = _get_cryptoconf_with_nested_key_cipher_layers(30)
    suffix = {"cbor": ".crypt.cbor", "flightbox": ".flightbox"}[cryptainer_file_format]
    keystore_pool = InMemoryKeystorePool()
    (tmp_path / "storage").mkdir()
    (tmp_path / "json_storage").mkdir()

    with patch("wacryptolib.cryptainer._encryptor.generate_symkey") as generate_symkey_mock:
        with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
            CryptainerEncryptionPipeline(
                tmp_path / ("pipeline" + suffix),
                cryptoconf=too_deep_cryptoconf,
                cryptainer_metadata=None,
                signature_policy=None,
                keystore_pool=keystore_pool,
                max_key_cipher_nesting_depth=None,  # Else refused by the nesting cap, as are the cryptoconfs below
            )

        storage = CryptainerStorage(
            tmp_path / "storage",
            keystore_pool=keystore_pool,
            cryptainer_file_format=cryptainer_file_format,
            offload_payload_ciphertext=random_bool(),
            max_key_cipher_nesting_depth=None,
        )
        for encrypt in (
            lambda: storage.encrypt_file("a", payload=b"abc", cryptainer_metadata=None, cryptoconf=too_deep_cryptoconf),
            lambda: storage.enqueue_file_for_encryption(
                "b", payload=b"abc", cryptainer_metadata=None, cryptoconf=too_deep_cryptoconf
            ),
            lambda: storage.create_cryptainer_encryption_stream(
                "c", cryptainer_metadata=None, signature_policy=None, cryptoconf=too_deep_cryptoconf
            ),
        ):
            with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
                encrypt()
        with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
            CryptainerStorage(  # Refused at construction, as are default cryptoconfs above the nesting cap
                tmp_path / "storage",
                keystore_pool=keystore_pool,
                cryptainer_file_format=cryptainer_file_format,
                default_cryptoconf=too_deep_cryptoconf,
                max_key_cipher_nesting_depth=None,
            )

    assert not generate_symkey_mock.called
    assert not keystore_pool.get_local_keyfactory().list_keypair_identifiers()
    assert not list(tmp_path.glob("pipeline*"))
    storage.wait_for_idle_state()
    assert not storage.list_cryptainer_names()
    assert not any((tmp_path / "storage").iterdir())

    # The deepest cryptoconf which fits is still accepted, and gives decryptable cryptainers
    storage.encrypt_file("e", payload=b"abc", cryptainer_metadata=None, cryptoconf=storable_cryptoconf)
    assert storage.list_cryptainer_names(as_sorted_list=True) == [Path("e" + suffix)]
    assert storage.decrypt_cryptainer_from_storage("e" + suffix)[0] == b"abc"

    # Extended JSON storages still accept the cryptoconf, as before
    json_storage = CryptainerStorage(
        tmp_path / "json_storage", keystore_pool=keystore_pool, max_key_cipher_nesting_depth=None
    )
    json_storage.encrypt_file("f", payload=b"abc", cryptainer_metadata=None, cryptoconf=too_deep_cryptoconf)
    assert json_storage.decrypt_cryptainer_from_storage("f.crypt.json")[0] == b"abc"


def test_too_deeply_nested_cryptoconf_is_a_validation_error_via_json_schema():
    # No raw RecursionError, as with python-schema
    cryptoconf = _get_cryptoconf_with_nested_key_cipher_layers(1500)
    with pytest.raises(SchemaValidationError):
        check_cryptoconf_sanity(cryptoconf)
    with pytest.raises(SchemaValidationError, match="nested too deeply"):
        check_cryptoconf_sanity(cryptoconf, jsonschema_mode=True)  # No Extended JSON specific value in this tree


# --- Refusal of existing targets (refuse-cryptainer-overwrite) ---


def _get_target_names(cryptainer_name):
    """Names whose existence blocks the writing of this cryptainer by default (here offloaded, or streamed)"""
    if cryptainer_name.endswith(".flightbox"):
        return [cryptainer_name, cryptainer_name + "~"]
    return [cryptainer_name, cryptainer_name + ".payload"]


def _get_directory_contents(directory):
    return {path.name: path.read_bytes() for path in sorted(Path(directory).iterdir())}


@pytest.mark.parametrize("cryptainer_name", ["x.crypt.json", "x.crypt.cbor", "x.flightbox"])
def test_dump_cryptainer_to_filesystem_refuses_existing_targets(tmp_path, cryptainer_name):
    from wacryptolib.cryptainer import _filesystem, _flightbox_file

    keystore_pool = InMemoryKeystorePool()
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"new payload", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=keystore_pool
    )
    cryptainer_filepath = tmp_path / cryptainer_name

    # Each existing target (or leftover) is refused, left byte-identical, and no other file is created
    for existing_name in _get_target_names(cryptainer_name):
        (tmp_path / existing_name).write_bytes(b"existing " + existing_name.encode())
        snapshot = _get_directory_contents(tmp_path)
        with pytest.raises(FileExistsError) as exc_info:
            dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer)
        assert exc_info.value.filename == str(tmp_path / existing_name)
        assert _get_directory_contents(tmp_path) == snapshot
        (tmp_path / existing_name).unlink()

    # A dangling symlink is an existing target too, and its destination isn't created (POSIX)
    if os.name != "nt":
        os.symlink(tmp_path / "nowhere", cryptainer_filepath)
        with pytest.raises(FileExistsError):
            dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer)
        assert sorted(os.listdir(tmp_path)) == [cryptainer_name]
        assert os.path.islink(cryptainer_filepath) and not (tmp_path / "nowhere").exists()
        cryptainer_filepath.unlink()

    # A target created between the check and the write is refused without being touched, the files written by this
    # call being deleted
    if cryptainer_name.endswith(".flightbox"):
        patched_module, patched_name = _flightbox_file, "_ensure_paths_not_existing"
    else:
        patched_module, patched_name = _filesystem, "_ensure_cryptainer_targets_not_existing"
    original_check = getattr(patched_module, patched_name)

    def _check_then_create_cryptainer_file(*args, **kwargs):
        original_check(*args, **kwargs)
        cryptainer_filepath.write_bytes(b"concurrent")

    with patch.object(patched_module, patched_name, _check_then_create_cryptainer_file):
        with pytest.raises(FileExistsError):
            dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer)
    assert _get_directory_contents(tmp_path) == {cryptainer_name: b"concurrent"}

    # With overwrite=True, the existing files are replaced
    for existing_name in _get_target_names(cryptainer_name):
        (tmp_path / existing_name).write_bytes(b"existing")
    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, overwrite=True)
    if cryptainer_name.endswith(".flightbox"):
        assert sorted(os.listdir(tmp_path)) == [cryptainer_name]  # The leftover was replaced, then renamed
    else:
        assert sorted(os.listdir(tmp_path)) == _get_target_names(cryptainer_name)
    result, _operation_report = decrypt_payload_from_cryptainer(
        load_cryptainer_from_filesystem(cryptainer_filepath), keystore_pool=keystore_pool
    )
    assert result == b"new payload"

    # Without offloading, a lone leftover payload file doesn't block a document cryptainer, and is kept
    if not cryptainer_name.endswith(".flightbox"):
        cryptainer_filepath.unlink()
        (tmp_path / (cryptainer_name + ".payload")).write_bytes(b"existing")
        dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, offload_payload_ciphertext=False)
        assert (tmp_path / (cryptainer_name + ".payload")).read_bytes() == b"existing"


def _build_pipeline_for_overwrite_tests(cryptainer_filepath, keystore_pool=None, **kwargs):
    kwargs.setdefault("dump_initial_cryptainer", True)
    return CryptainerEncryptionPipeline(
        cryptainer_filepath,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        signature_policy=None,
        keystore_pool=keystore_pool or InMemoryKeystorePool(),
        **kwargs,
    )


@pytest.mark.parametrize("cryptainer_name", ["x.crypt.json", "x.crypt.cbor", "x.flightbox"])
def test_cryptainer_encryption_stream_refuses_existing_targets_before_any_work(tmp_path, cryptainer_name):
    from wacryptolib.cryptainer import CryptainerEncryptor

    cryptainer_filepath = tmp_path / cryptainer_name
    existing_names = _get_target_names(cryptainer_name) + [cryptainer_name + "~"]
    for existing_name in dict.fromkeys(existing_names):  # Cryptainer, payload or flightbox leftover, savegame
        (tmp_path / existing_name).write_bytes(b"existing")
        snapshot = _get_directory_contents(tmp_path)
        keystore_pool = mock.Mock()  # Any trustee call or keystore access would show up in its calls
        with patch.object(FlightboxUtilitiesImpl, "generate_symkey", side_effect=AssertionError("Key generated")), \
                patch.object(CryptainerEncryptor, "__init__", side_effect=AssertionError("Encryptor built")):
            for dump_initial_cryptainer in (True, False):
                with pytest.raises(FileExistsError) as exc_info:
                    _build_pipeline_for_overwrite_tests(
                        cryptainer_filepath, keystore_pool=keystore_pool, dump_initial_cryptainer=dump_initial_cryptainer
                    )
                assert exc_info.value.filename == str(tmp_path / existing_name)
            with pytest.raises(FileExistsError):
                encrypt_payload_and_stream_cryptainer_to_filesystem(
                    payload=mock.Mock(**{"read.side_effect": AssertionError("Payload read")}),
                    cryptainer_filepath=cryptainer_filepath,
                    cryptoconf=SIMPLE_CRYPTOCONF,
                    cryptainer_metadata=None,
                    keystore_pool=keystore_pool,
                )
        assert keystore_pool.mock_calls == []
        assert _get_directory_contents(tmp_path) == snapshot
        (tmp_path / existing_name).unlink()


@pytest.mark.parametrize("cryptainer_name", ["x.crypt.json", "x.crypt.cbor", "x.flightbox"])
def test_cryptainer_encryption_streams_to_the_same_name(tmp_path, cryptainer_name):
    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / cryptainer_name

    for dump_initial_cryptainer in (True, False):
        first_pipeline = _build_pipeline_for_overwrite_tests(
            cryptainer_filepath, keystore_pool=keystore_pool, dump_initial_cryptainer=dump_initial_cryptainer
        )
        first_pipeline.encrypt_chunk(b"first")
        snapshot = _get_directory_contents(tmp_path)
        with pytest.raises(FileExistsError) as exc_info:  # Its payload file or temporary file is there
            _build_pipeline_for_overwrite_tests(cryptainer_filepath, keystore_pool=keystore_pool)
        assert exc_info.value.filename == str(tmp_path / _get_target_names(cryptainer_name)[1])
        assert _get_directory_contents(tmp_path) == snapshot
        first_pipeline.finalize_cryptainer()  # Unharmed
        cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
        assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"first"

        with pytest.raises(FileExistsError):  # Once finished too
            _build_pipeline_for_overwrite_tests(cryptainer_filepath, keystore_pool=keystore_pool)
        delete_cryptainer_from_filesystem(cryptainer_filepath)
        assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("cryptainer_name", ["x.crypt.json", "x.crypt.cbor"])
def test_cryptainer_encryption_stream_with_final_cryptainer_appearing_during_recording(tmp_path, cryptainer_name):
    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / cryptainer_name
    payload_filepath = tmp_path / (cryptainer_name + ".payload")
    savegame_filepath = tmp_path / (cryptainer_name + "~")

    pipeline = _build_pipeline_for_overwrite_tests(cryptainer_filepath, keystore_pool=keystore_pool)
    pipeline.encrypt_chunk(b"recorded" * 100)
    cryptainer_filepath.write_bytes(b"concurrent")
    with pytest.raises(FileExistsError) as exc_info:
        pipeline.finalize_cryptainer()
    assert exc_info.value.filename == str(cryptainer_filepath)
    assert pipeline._output_data_stream.closed

    # The appeared file is untouched, and the recording is kept for recovery, as after any failure
    assert sorted(os.listdir(tmp_path)) == sorted([cryptainer_name, payload_filepath.name, savegame_filepath.name])
    assert cryptainer_filepath.read_bytes() == b"concurrent"
    cryptainer = load_cryptainer_from_filesystem(savegame_filepath, include_payload_ciphertext=True)
    assert cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    result, _operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, allow_unfinished=True
    )
    assert result.startswith(b"recorded" * 100)  # Here with the final padding of the cipher, not removed


@pytest.mark.parametrize("cryptainer_name", ["x.crypt.json", "x.crypt.cbor", "x.flightbox"])
def test_cryptainer_encryption_stream_with_overwrite(tmp_path, cryptainer_name):
    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / cryptainer_name
    encrypt_payload_and_stream_cryptainer_to_filesystem(
        payload=b"old",
        cryptainer_filepath=cryptainer_filepath,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        keystore_pool=keystore_pool,
    )
    (tmp_path / (cryptainer_name + "~")).write_bytes(b"leftover savegame")
    old_contents = _get_directory_contents(tmp_path)

    pipeline = _build_pipeline_for_overwrite_tests(cryptainer_filepath, keystore_pool=keystore_pool, overwrite=True)
    pipeline.encrypt_chunk(b"new")
    if cryptainer_name.endswith(".flightbox"):  # Only replaced by the final rename
        assert cryptainer_filepath.read_bytes() == old_contents[cryptainer_name]
    pipeline.finalize_cryptainer()
    expected_names = [cryptainer_name] if cryptainer_name.endswith(".flightbox") else _get_target_names(cryptainer_name)
    assert sorted(os.listdir(tmp_path)) == expected_names
    cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"new"

    encrypt_payload_and_stream_cryptainer_to_filesystem(
        payload=b"newer",
        cryptainer_filepath=cryptainer_filepath,
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata=None,
        keystore_pool=keystore_pool,
        overwrite=True,
    )
    cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"newer"


def _skip_if_permissions_are_ignored():
    if os.name == "posix" and os.geteuid() == 0:
        pytest.skip("Root ignores the file modes")


def _make_read_only(path):
    import stat

    os.chmod(path, stat.S_IREAD)  # The read-only attribute on Windows, the mode 0444 on POSIX systems


def _make_writable(path):
    import stat

    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


@pytest.mark.parametrize("writer", ["pipeline", "dump"])
@pytest.mark.parametrize("read_only_name", ["x.crypt.json", "x.crypt.json.payload"])
def test_overwriting_refuses_unwritable_document_targets_before_any_work(tmp_path, writer, read_only_name):
    _skip_if_permissions_are_ignored()
    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / "x.crypt.json"
    old_cryptainer = encrypt_payload_into_cryptainer(
        payload=b"old payload", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=keystore_pool
    )
    dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=old_cryptainer, offload_payload_ciphertext=True)
    new_cryptainer = encrypt_payload_into_cryptainer(
        payload=b"new payload", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=keystore_pool
    )
    snapshot = _get_directory_contents(tmp_path)
    assert sorted(snapshot) == ["x.crypt.json", "x.crypt.json.payload"]

    read_only_path = tmp_path / read_only_name
    _make_read_only(read_only_path)
    try:
        with pytest.raises(PermissionError) as exc_info:
            if writer == "pipeline":
                with patch.object(FlightboxUtilitiesImpl, "generate_symkey", side_effect=AssertionError("Key drawn")):
                    _build_pipeline_for_overwrite_tests(
                        cryptainer_filepath, keystore_pool=keystore_pool, overwrite=True
                    )
            else:
                dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=new_cryptainer, overwrite=True)
        assert exc_info.value.filename == str(read_only_path)
        assert _get_directory_contents(tmp_path) == snapshot
    finally:
        _make_writable(read_only_path)

    # The previous cryptainer still decrypts
    cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"old payload"


@pytest.mark.skipif(sys.platform != "win32", reason="A rename replaces a read-only file on POSIX systems")
@pytest.mark.parametrize("writer", ["pipeline", "dump"])
def test_overwriting_refuses_a_read_only_flightbox_file_on_windows(tmp_path, writer):
    keystore_pool = InMemoryKeystorePool()
    cryptainer_filepath = tmp_path / "x.flightbox"
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"payload", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=keystore_pool
    )
    cryptainer_filepath.write_bytes(b"old flightbox file")
    _make_read_only(cryptainer_filepath)
    try:
        with pytest.raises(PermissionError) as exc_info:
            if writer == "pipeline":
                with patch.object(FlightboxUtilitiesImpl, "generate_symkey", side_effect=AssertionError("Key drawn")):
                    _build_pipeline_for_overwrite_tests(
                        cryptainer_filepath, keystore_pool=keystore_pool, overwrite=True
                    )
            else:
                dump_cryptainer_to_filesystem(cryptainer_filepath, cryptainer=cryptainer, overwrite=True)
        assert exc_info.value.filename == str(cryptainer_filepath)
        assert _get_directory_contents(tmp_path) == {"x.flightbox": b"old flightbox file"}  # No "x.flightbox~"
    finally:
        _make_writable(cryptainer_filepath)


def _symlink_or_skip(target, link):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:  # E.g. Windows without the privilege of creating symbolic links
        pytest.skip("Symbolic links can't be created here: %s" % exc)


@pytest.mark.parametrize("cryptainer_name", ["x.flightbox", "x.crypt.json"])
def test_overwriting_deletes_a_leftover_temporary_link_without_following_it(tmp_path, cryptainer_name):
    keystore_pool = InMemoryKeystorePool()
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir()
    victim_path = tmp_path / "victim.txt"
    victim_path.write_bytes(b"victim content")
    cryptainer_filepath = storage_dir / cryptainer_name
    temporary_filepath = storage_dir / (cryptainer_name + "~")
    _symlink_or_skip(victim_path, temporary_filepath)

    pipeline = _build_pipeline_for_overwrite_tests(
        cryptainer_filepath, keystore_pool=keystore_pool, overwrite=True, dump_initial_cryptainer=True
    )
    assert victim_path.read_bytes() == b"victim content"
    assert not temporary_filepath.is_symlink() and temporary_filepath.is_file()
    if not cryptainer_name.endswith(".flightbox"):  # The savegame holds the initial cryptainer
        savegame = load_cryptainer_from_filesystem(temporary_filepath, include_payload_ciphertext=False)
        assert savegame["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    pipeline.encrypt_chunk(b"new")
    pipeline.finalize_cryptainer()

    assert victim_path.read_bytes() == b"victim content"
    assert not cryptainer_filepath.is_symlink() and cryptainer_filepath.is_file()
    assert not os.path.lexists(temporary_filepath)
    cryptainer = load_cryptainer_from_filesystem(cryptainer_filepath, include_payload_ciphertext=True)
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"new"


def test_overwriting_refuses_a_directory_at_the_temporary_flightbox_name(tmp_path):
    cryptainer_filepath = tmp_path / "x.flightbox"
    temporary_filepath = tmp_path / "x.flightbox~"
    temporary_filepath.mkdir()
    (temporary_filepath / "inside").write_bytes(b"inside")
    with pytest.raises(OSError) as exc_info:
        _build_pipeline_for_overwrite_tests(cryptainer_filepath, overwrite=True)
    assert exc_info.value.filename == str(temporary_filepath)
    assert sorted(os.listdir(tmp_path)) == ["x.flightbox~"]
    assert _get_directory_contents(temporary_filepath) == {"inside": b"inside"}


@pytest.mark.parametrize("cryptainer_file_format", [DocumentFormat.JSON, DocumentFormat.CBOR, FLIGHTBOX_FILE_FORMAT])
@pytest.mark.parametrize("offload_payload_ciphertext", [True, False])
def test_cryptainer_storage_refuses_existing_cryptainers(tmp_path, cryptainer_file_format, offload_payload_ciphertext):
    keystore_pool = InMemoryKeystorePool()
    storage = CryptainerStorage(
        tmp_path,
        keystore_pool=keystore_pool,
        default_cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_file_format=cryptainer_file_format,
        offload_payload_ciphertext=offload_payload_ciphertext,
    )
    cryptainer_name = storage.encrypt_file("clip.mp4", payload=b"first", cryptainer_metadata=None)
    snapshot = _get_directory_contents(tmp_path)

    def _check_first_cryptainer_kept():
        assert _get_directory_contents(tmp_path) == snapshot
        assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"first"

    # Synchronous encryption
    with pytest.raises(FileExistsError) as exc_info:
        storage.encrypt_file("clip.mp4", payload=b"second", cryptainer_metadata=None)
    assert exc_info.value.filename == str(tmp_path / cryptainer_name)
    _check_first_cryptainer_kept()

    # Enqueued encryption, whose failure is logged
    with patch("wacryptolib.utilities.workflow_utils.logger") as logger_mock:
        storage.enqueue_file_for_encryption("clip.mp4", payload=b"second", cryptainer_metadata=None)
        storage.wait_for_idle_state()
    (critical_call,) = logger_mock.critical.call_args_list
    assert isinstance(critical_call[0][2], FileExistsError)
    _check_first_cryptainer_kept()

    # Encryption stream
    with pytest.raises(FileExistsError):
        storage.create_cryptainer_encryption_stream("clip.mp4", cryptainer_metadata=None, signature_policy=None)
    _check_first_cryptainer_kept()

    # A lone leftover payload file blocks the name too, for offloaded and streamed document cryptainers
    payload_filepath = tmp_path / (cryptainer_name + ".payload")
    if payload_filepath.exists():
        (tmp_path / cryptainer_name).unlink()
        with pytest.raises(FileExistsError) as exc_info:
            storage.encrypt_file("clip.mp4", payload=b"second", cryptainer_metadata=None)
        assert exc_info.value.filename == str(payload_filepath)
        payload_filepath.unlink()
        assert not list(tmp_path.iterdir())
        storage.encrypt_file("clip.mp4", payload=b"first", cryptainer_metadata=None)

    # With overwrite=True, each method replaces the cryptainer
    assert storage.encrypt_file("clip.mp4", payload=b"second", cryptainer_metadata=None, overwrite=True) == (
        cryptainer_name
    )
    assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"second"
    storage.enqueue_file_for_encryption("clip.mp4", payload=b"third", cryptainer_metadata=None, overwrite=True)
    storage.wait_for_idle_state()
    assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"third"
    stream = storage.create_cryptainer_encryption_stream(
        "clip.mp4", cryptainer_metadata=None, signature_policy=None, overwrite=True
    )
    stream.encrypt_chunk(b"fourth")
    stream.finalize_cryptainer()
    assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"fourth"
    assert storage.list_cryptainer_names() == [Path(cryptainer_name)]


def test_cryptainer_storage_with_stream_class_unaware_of_overwrite(tmp_path):
    class LegacyCryptainerEncryptionPipeline(CryptainerEncryptionPipeline):
        def __init__(  # Explicit signature of older releases
            self, cryptainer_filepath, *, cryptoconf, cryptainer_metadata, signature_policy, keystore_pool=None,
            dump_initial_cryptainer=True
        ):
            super().__init__(
                cryptainer_filepath,
                cryptoconf=cryptoconf,
                cryptainer_metadata=cryptainer_metadata,
                signature_policy=signature_policy,
                keystore_pool=keystore_pool,
                dump_initial_cryptainer=dump_initial_cryptainer,
            )

    storage = CryptainerStorage(tmp_path, keystore_pool=InMemoryKeystorePool(), default_cryptoconf=SIMPLE_CRYPTOCONF)
    create_stream = functools.partial(
        storage.create_cryptainer_encryption_stream,
        "stream.mp4",
        cryptainer_metadata=None,
        signature_policy=None,
        cryptainer_encryption_stream_class=LegacyCryptainerEncryptionPipeline,
    )
    stream = create_stream()  # Still working by default
    stream.encrypt_chunk(b"streamed video")
    stream.finalize_cryptainer()
    assert storage.decrypt_cryptainer_from_storage("stream.mp4.crypt.json")[0] == b"streamed video"

    with pytest.raises(FileExistsError):  # Its base class refuses the existing name
        create_stream()
    with pytest.raises(TypeError, match="overwrite"):  # Not silently ignored
        create_stream(overwrite=True)
    assert storage.decrypt_cryptainer_from_storage("stream.mp4.crypt.json")[0] == b"streamed video"


# --- Key cipher nesting cap (limit-cryptoconf-nesting-and-size) ---


def _get_alternating_nested_cryptoconf(level_count, leaf_algo="RSA_OAEP"):
    """Cryptoconf whose single payload layer nests `level_count` key cipher layer lists, alternating symmetric key
    layers and shared secret shards, as the cryptoconfs of the Rust test key_cipher_nesting_depth_is_limited."""
    key_cipher_layers = [dict(key_cipher_algo=leaf_algo, key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)]
    for level in reversed(range(2, level_count + 1)):
        if level % 2 == 0:
            key_cipher_layer = dict(key_cipher_algo="AES_EAX", key_cipher_layers=key_cipher_layers)
        else:
            key_cipher_layer = dict(
                key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                key_shared_secret_threshold=1,
                key_shared_secret_shards=[dict(key_cipher_layers=key_cipher_layers)],
            )
        key_cipher_layers = [key_cipher_layer]
    return dict(
        payload_cipher_layers=[
            dict(payload_cipher_algo="AES_CBC", payload_ciphertext_signatures=[], key_cipher_layers=key_cipher_layers)
        ]
    )


_INVALID_LIMIT_VALUES = (0, -1, True, False, 2.0, "8")


def test_key_cipher_nesting_depth_is_counted_like_other_encryptors():
    from wacryptolib.cryptainer import (
        DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH,
        check_cryptoconf_key_cipher_nesting_depth,
        get_key_cipher_nesting_depth,
    )

    assert DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH == 8

    for level_count in range(1, 11):
        cryptoconf = ensure_validated_cryptoconf(_get_alternating_nested_cryptoconf(level_count))
        assert get_key_cipher_nesting_depth(cryptoconf) == level_count
    for levels in (1, 9, 30):
        assert get_key_cipher_nesting_depth(_get_cryptoconf_with_nested_key_cipher_layers(levels)) == levels
        assert get_key_cipher_nesting_depth(_get_cryptoconf_with_nested_key_cipher_layers(levels, True)) == levels

    rsa_layer = dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
    chained_cryptoconf = dict(
        payload_cipher_layers=[
            dict(payload_cipher_algo="AES_CBC", payload_ciphertext_signatures=[], key_cipher_layers=[rsa_layer] * 12)
        ]
    )
    assert get_key_cipher_nesting_depth(chained_cryptoconf) == 1  # Chained layers are not nested
    check_cryptoconf_key_cipher_nesting_depth(chained_cryptoconf)

    shared_secret_cryptoconf = copy.deepcopy(chained_cryptoconf)
    shared_secret_cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"] = [
        dict(
            key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
            key_shared_secret_threshold=2,
            key_shared_secret_shards=[dict(key_cipher_layers=[rsa_layer, rsa_layer]), dict(key_cipher_layers=[rsa_layer])],
        )
    ]
    assert get_key_cipher_nesting_depth(shared_secret_cryptoconf) == 2  # A shared secret adds one level

    # The deepest list of any payload layer counts
    two_payload_layers_cryptoconf = dict(
        payload_cipher_layers=chained_cryptoconf["payload_cipher_layers"]
        + _get_alternating_nested_cryptoconf(5)["payload_cipher_layers"]
        + shared_secret_cryptoconf["payload_cipher_layers"]
    )
    assert get_key_cipher_nesting_depth(two_payload_layers_cryptoconf) == 5

    for cryptoconf, expected_depth in [
        (SIMPLE_CRYPTOCONF, 1),
        (COMPLEX_CRYPTOCONF, 2),
        (SIMPLE_SHAMIR_CRYPTOCONF, 2),
        (COMPLEX_SHAMIR_CRYPTOCONF, 4),
    ]:  # Those of the corpus are checked in test_compatibility_fixtures.py
        assert get_key_cipher_nesting_depth(cryptoconf) == expected_depth

    check_cryptoconf_key_cipher_nesting_depth(_get_alternating_nested_cryptoconf(8))
    with pytest.raises(SchemaValidationError) as exc_info:
        check_cryptoconf_key_cipher_nesting_depth(_get_alternating_nested_cryptoconf(9))
    assert str(exc_info.value) == (
        "Cryptoconf key cipher nesting depth 9 exceeds the limit of 8 (max_key_cipher_nesting_depth)"
    )
    check_cryptoconf_key_cipher_nesting_depth(_get_alternating_nested_cryptoconf(9), 9)
    with pytest.raises(SchemaValidationError, match="depth 10 exceeds the limit of 9"):
        check_cryptoconf_key_cipher_nesting_depth(_get_alternating_nested_cryptoconf(10), 9)
    with pytest.raises(SchemaValidationError, match="depth 2 exceeds the limit of 1"):
        check_cryptoconf_key_cipher_nesting_depth(shared_secret_cryptoconf, 1)
    check_cryptoconf_key_cipher_nesting_depth(_get_alternating_nested_cryptoconf(40), None)

    for invalid_value in _INVALID_LIMIT_VALUES:
        with pytest.raises(ValueError, match="max_key_cipher_nesting_depth must be a strictly positive integer"):
            check_cryptoconf_key_cipher_nesting_depth(chained_cryptoconf, invalid_value)


def test_invalid_encryption_limits_are_refused_before_any_work(tmp_path):
    keystore_pool = InMemoryKeystorePool()
    common_kwargs = dict(cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=keystore_pool)
    for limit_name in ("max_key_cipher_nesting_depth", "max_total_key_ciphertext_size"):
        for invalid_value in _INVALID_LIMIT_VALUES:
            limit_kwargs = {limit_name: invalid_value}
            match = "%s must be a strictly positive integer or None, not %r" % (limit_name, invalid_value)
            for build in (
                lambda: CryptainerEncryptor(signature_policy=None, keystore_pool=keystore_pool, **limit_kwargs),
                lambda: CryptainerStorage(tmp_path, keystore_pool=keystore_pool, **limit_kwargs),
                lambda: CryptainerEncryptionPipeline(
                    tmp_path / "a.crypt.json", signature_policy=None, **common_kwargs, **limit_kwargs
                ),
                lambda: encrypt_payload_into_cryptainer(b"abc", **common_kwargs, **limit_kwargs),
                lambda: encrypt_payload_and_stream_cryptainer_to_filesystem(
                    b"abc", cryptainer_filepath=tmp_path / "b.crypt.json", **common_kwargs, **limit_kwargs
                ),
            ):
                with pytest.raises(ValueError, match=re.escape(match)):
                    build()
    assert not any(tmp_path.iterdir())
    assert not keystore_pool.get_local_keyfactory().list_keypair_identifiers()


def test_too_deep_cryptoconf_is_refused_by_every_entry_point_before_any_work(tmp_path):
    too_deep_cryptoconf = _get_alternating_nested_cryptoconf(9, leaf_algo="ECIES_X25519")
    validated_too_deep_cryptoconf = ensure_validated_cryptoconf(too_deep_cryptoconf)
    keystore_pool = InMemoryKeystorePool()
    (tmp_path / "storage").mkdir()
    storage = CryptainerStorage(tmp_path / "storage", keystore_pool=keystore_pool)
    expected_message = "nesting depth 9 exceeds the limit of 8 (max_key_cipher_nesting_depth)"

    with patch("wacryptolib.cryptainer._encryptor.generate_symkey") as generate_symkey_mock, patch(
        "wacryptolib.cryptainer._encryptor.generate_uuid0"
    ) as generate_uuid0_mock:
        for cryptoconf in (too_deep_cryptoconf, validated_too_deep_cryptoconf):  # Checked even if validated
            for encrypt in (
                lambda: CryptainerEncryptor(signature_policy=None, keystore_pool=keystore_pool).encrypt_data(
                    b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None
                ),
                lambda: CryptainerEncryptor(
                    signature_policy=None, keystore_pool=keystore_pool
                ).build_cryptainer_and_encryption_pipeline(
                    cryptoconf=cryptoconf, output_stream=io.BytesIO(), cryptainer_metadata=None
                ),
                lambda: encrypt_payload_into_cryptainer(
                    b"abc", cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
                ),
                lambda: encrypt_payload_and_stream_cryptainer_to_filesystem(
                    b"abc",
                    cryptainer_filepath=tmp_path / "a.crypt.json",
                    cryptoconf=cryptoconf,
                    cryptainer_metadata=None,
                    keystore_pool=keystore_pool,
                ),
                lambda: CryptainerEncryptionPipeline(
                    tmp_path / "b.flightbox",
                    cryptoconf=cryptoconf,
                    cryptainer_metadata=None,
                    signature_policy=None,
                    keystore_pool=keystore_pool,
                ),
                lambda: storage.encrypt_file("c", payload=b"abc", cryptainer_metadata=None, cryptoconf=cryptoconf),
                lambda: storage.create_cryptainer_encryption_stream(
                    "d", cryptainer_metadata=None, signature_policy=None, cryptoconf=cryptoconf
                ),
                # Refused in the caller's thread, with nothing enqueued
                lambda: storage.enqueue_file_for_encryption(
                    "e", payload=b"abc", cryptainer_metadata=None, cryptoconf=cryptoconf
                ),
                lambda: CryptainerStorage(
                    tmp_path / "storage", keystore_pool=keystore_pool, default_cryptoconf=cryptoconf
                ),
            ):
                with pytest.raises(SchemaValidationError, match=re.escape(expected_message)):
                    encrypt()
        assert not storage._pending_executor_futures

    assert not generate_symkey_mock.called and not generate_uuid0_mock.called
    assert not keystore_pool.get_local_keyfactory().list_keypair_identifiers()
    storage.wait_for_idle_state()
    assert sorted(path.name for path in tmp_path.iterdir()) == ["storage"]
    assert not any((tmp_path / "storage").iterdir())

    # Eight levels are accepted by default, a raised cap accepts more
    cryptainer = encrypt_payload_into_cryptainer(
        b"abc",
        cryptoconf=_get_alternating_nested_cryptoconf(8, leaf_algo="ECIES_X25519"),
        cryptainer_metadata=None,
        keystore_pool=keystore_pool,
    )
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"abc"
    cryptainer = encrypt_payload_into_cryptainer(
        b"abc",
        cryptoconf=_get_alternating_nested_cryptoconf(12, leaf_algo="ECIES_X25519"),
        cryptainer_metadata=None,
        keystore_pool=keystore_pool,
        max_key_cipher_nesting_depth=12,
    )
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"abc"
    storage_with_raised_cap = CryptainerStorage(
        tmp_path / "storage",
        keystore_pool=keystore_pool,
        default_cryptoconf=too_deep_cryptoconf,
        max_key_cipher_nesting_depth=9,
    )
    storage_with_raised_cap.encrypt_file("f", payload=b"abc", cryptainer_metadata=None)
    storage_with_raised_cap.enqueue_file_for_encryption("g", payload=b"abc", cryptainer_metadata=None)
    storage_with_raised_cap.wait_for_idle_state()
    for name in ("f.crypt.json", "g.crypt.json"):
        assert storage_with_raised_cap.decrypt_cryptainer_from_storage(name)[0] == b"abc"

    # Without cap, as with wacryptolib 0.11, for Extended JSON cryptainers
    encrypt_payload_and_stream_cryptainer_to_filesystem(
        b"abc",
        cryptainer_filepath=tmp_path / "deep.crypt.json",
        cryptoconf=_get_alternating_nested_cryptoconf(20, leaf_algo="ECIES_X25519"),
        cryptainer_metadata=None,
        keystore_pool=keystore_pool,
        max_key_cipher_nesting_depth=None,
    )
    cryptainer = load_cryptainer_from_filesystem(tmp_path / "deep.crypt.json", include_payload_ciphertext=True)
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"abc"


def test_cryptainer_storage_with_stream_class_unaware_of_encryption_limits(tmp_path):
    class LegacyCryptainerEncryptionPipeline(CryptainerEncryptionPipeline):
        def __init__(  # Explicit signature of older releases
            self, cryptainer_filepath, *, cryptoconf, cryptainer_metadata, signature_policy, keystore_pool=None,
            dump_initial_cryptainer=True
        ):
            super().__init__(
                cryptainer_filepath,
                cryptoconf=cryptoconf,
                cryptainer_metadata=cryptainer_metadata,
                signature_policy=signature_policy,
                keystore_pool=keystore_pool,
                dump_initial_cryptainer=dump_initial_cryptainer,
            )

    def _create_stream(storage, name):
        return storage.create_cryptainer_encryption_stream(
            name,
            cryptainer_metadata=None,
            signature_policy=None,
            cryptainer_encryption_stream_class=LegacyCryptainerEncryptionPipeline,
        )

    keystore_pool = InMemoryKeystorePool()
    storage = CryptainerStorage(tmp_path, keystore_pool=keystore_pool, default_cryptoconf=SIMPLE_CRYPTOCONF)
    stream = _create_stream(storage, "stream.mp4")  # Still working with the default limits
    stream.encrypt_chunk(b"streamed video")
    stream.finalize_cryptainer()
    assert storage.decrypt_cryptainer_from_storage("stream.mp4.crypt.json")[0] == b"streamed video"

    for limit_name, limit in [("max_key_cipher_nesting_depth", 9), ("max_total_key_ciphertext_size", None)]:
        storage = CryptainerStorage(
            tmp_path, keystore_pool=keystore_pool, default_cryptoconf=SIMPLE_CRYPTOCONF, **{limit_name: limit}
        )
        with pytest.raises(TypeError, match=limit_name):  # Not silently ignored
            _create_stream(storage, "other.mp4")
    assert not list(tmp_path.glob("other*"))


@pytest.mark.parametrize("shared_secrets, max_wacbor_levels", [(False, 30), (True, 15)])
def test_cryptoconf_fit_for_wacbor_with_nesting_cap_disabled(tmp_path, shared_secrets, max_wacbor_levels):
    from wacryptolib.utilities.wacbor import WaCborEncodingError, dump_to_cbor_bytes

    storable_cryptoconf = _get_cryptoconf_with_nested_key_cipher_layers(max_wacbor_levels, shared_secrets)
    too_deep_cryptoconf = _get_cryptoconf_with_nested_key_cipher_layers(max_wacbor_levels + 1, shared_secrets)
    keystore_pool = InMemoryKeystorePool()
    no_cap = dict(max_key_cipher_nesting_depth=None)

    cryptainer = encrypt_payload_into_cryptainer(
        b"abc",
        cryptoconf=storable_cryptoconf,
        cryptainer_metadata=None,
        keystore_pool=keystore_pool,
        key_ciphertext_format="cbor",
        cryptainer_file_format="cbor",
        **no_cap,
    )
    dump_cryptainer_to_filesystem(tmp_path / "storable.crypt.cbor", cryptainer, offload_payload_ciphertext=False)
    cryptainer = load_cryptainer_from_filesystem(tmp_path / "storable.crypt.cbor", include_payload_ciphertext=True)
    assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"abc"

    (tmp_path / "flightboxes").mkdir()
    flightbox_storage = CryptainerStorage(
        tmp_path / "flightboxes", keystore_pool=keystore_pool, cryptainer_file_format="flightbox", **no_cap
    )
    with patch("wacryptolib.cryptainer._encryptor.generate_symkey") as generate_symkey_mock:
        with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
            encrypt_payload_into_cryptainer(
                b"abc",
                cryptoconf=too_deep_cryptoconf,
                cryptainer_metadata=None,
                keystore_pool=keystore_pool,
                cryptainer_file_format="cbor",
                **no_cap,
            )
        with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
            CryptainerEncryptionPipeline(
                tmp_path / "too_deep.crypt.cbor",
                cryptoconf=too_deep_cryptoconf,
                cryptainer_metadata=None,
                signature_policy=None,
                keystore_pool=keystore_pool,
                **no_cap,
            )
        with pytest.raises(SchemaValidationError, match="can't be stored in a WA-CBOR cryptainer file"):
            flightbox_storage.encrypt_file("a", payload=b"abc", cryptainer_metadata=None, cryptoconf=too_deep_cryptoconf)
    assert not generate_symkey_mock.called
    assert not list(tmp_path.glob("too_deep*")) and not any((tmp_path / "flightboxes").iterdir())

    # Extended JSON has no such bound (Extended JSON key ciphertexts of 16 nested shared secrets would exceed the
    # default size bound, by growing at each level)
    for cryptainer_file_format in ("json", None):
        cryptainer = encrypt_payload_into_cryptainer(
            b"abc",
            cryptoconf=too_deep_cryptoconf,
            cryptainer_metadata=None,
            keystore_pool=keystore_pool,
            key_ciphertext_format="cbor",
            cryptainer_file_format=cryptainer_file_format,
            **no_cap,
        )
        with pytest.raises(WaCborEncodingError):
            dump_to_cbor_bytes(cryptainer)
        assert decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)[0] == b"abc"
    with pytest.raises(ValueError, match="Unknown cryptainer file format"):
        encrypt_payload_into_cryptainer(
            b"abc", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, cryptainer_file_format="flightbox"
        )


# --- Strict Extended JSON reading (strict-extended-json-reading) ---


def _get_cryptainer_bytes_with_duplicate_metadata_key(document_format):
    """Bytes of a cryptainer whose metadata holds the key "device" twice, in Extended JSON or WA-CBOR."""
    from wacryptolib.utilities import dump_to_document_bytes

    cryptainer = encrypt_payload_into_cryptainer(
        b"strict payload",
        cryptoconf=SIMPLE_CRYPTOCONF,
        cryptainer_metadata={"device": "first", "devicf": "second"},
        keystore_pool=DUMMY_KEYSTORE_POOL,
    )
    cryptainer_bytes = dump_to_document_bytes(cryptainer, format=document_format)
    if document_format == DocumentFormat.JSON:
        old, new = b'"devicf"', b'"device"'
    else:
        old, new = b"\x66devicf", b"\x66device"  # Same length, so the WA-CBOR item stays well-formed
    assert cryptainer_bytes.count(old) == 1
    return cryptainer_bytes.replace(old, new)


def test_cryptainers_with_duplicate_key_are_refused_when_loaded(tmp_path):
    from wacryptolib.utilities import ExtendedJsonDecodingError, WaCborDecodingError

    json_cryptainer_bytes = _get_cryptainer_bytes_with_duplicate_metadata_key(DocumentFormat.JSON)
    assert load_from_json_bytes(json_cryptainer_bytes)["cryptainer_metadata"] == {"device": "second"}  # Lax

    cryptainer_dir = tmp_path / "cryptainers"
    cryptainer_dir.mkdir()
    for filename in ["strict.crypt.json", "legacy.crypt", "unfinished.crypt.json" + CRYPTAINER_TEMP_SUFFIX]:
        (cryptainer_dir / filename).write_bytes(json_cryptainer_bytes)
        with pytest.raises(ExtendedJsonDecodingError, match="Duplicate key 'device' in an Extended JSON object"):
            load_cryptainer_from_filesystem(cryptainer_dir / filename)
    (cryptainer_dir / "strict.crypt.cbor").write_bytes(
        _get_cryptainer_bytes_with_duplicate_metadata_key(DocumentFormat.CBOR)
    )
    with pytest.raises(WaCborDecodingError, match="Duplicate map key 'device'"):
        load_cryptainer_from_filesystem(cryptainer_dir / "strict.crypt.cbor")

    storage = CryptainerStorage(keystore_pool=DUMMY_KEYSTORE_POOL, cryptainer_dir=cryptainer_dir)
    for cryptainer_name, exception_class in [
        ("strict.crypt.json", ExtendedJsonDecodingError),
        ("legacy.crypt", ExtendedJsonDecodingError),
        ("strict.crypt.cbor", WaCborDecodingError),
    ]:
        with pytest.raises(exception_class, match="Duplicate"):
            storage.load_cryptainer_from_storage(cryptainer_name)
        with pytest.raises(exception_class, match="Duplicate"):
            storage.decrypt_cryptainer_from_storage(cryptainer_name)


def test_cryptainer_with_nan_metadata_float_is_written_and_loaded(tmp_path):
    import math

    for cryptainer_file_format in [DocumentFormat.JSON, DocumentFormat.CBOR]:
        (tmp_path / cryptainer_file_format).mkdir()
        storage = CryptainerStorage(
            keystore_pool=DUMMY_KEYSTORE_POOL,
            default_cryptoconf=SIMPLE_CRYPTOCONF,
            cryptainer_dir=tmp_path / cryptainer_file_format,
            cryptainer_file_format=cryptainer_file_format,
        )
        cryptainer_name = storage.encrypt_file(
            filename_base="nan", payload=b"abc", cryptainer_metadata={"value": float("nan"), "limit": float("inf")}
        )
        cryptainer_bytes = (tmp_path / cryptainer_file_format / cryptainer_name).read_bytes()
        if cryptainer_file_format == DocumentFormat.JSON:
            assert b'{"$numberDouble": "NaN"}' in cryptainer_bytes  # Not a bare constant
        cryptainer = storage.load_cryptainer_from_storage(cryptainer_name)
        assert math.isnan(cryptainer["cryptainer_metadata"]["value"])
        assert cryptainer["cryptainer_metadata"]["limit"] == math.inf
        assert storage.decrypt_cryptainer_from_storage(cryptainer_name)[0] == b"abc"


def test_key_structures_with_duplicate_key_are_refused():
    from wacryptolib.trustee import check_key_struct_metadata
    from wacryptolib.utilities.document_utils import ExtendedJsonDecodingError

    cryptainer = encrypt_payload_into_cryptainer(
        b"strict payload", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=DUMMY_KEYSTORE_POOL
    )
    check_cryptainer_sanity(cryptainer)

    # A readable Extended JSON cipherdict holding a key twice
    payload_cipher_layer = cryptainer["payload_cipher_layers"][0]
    key_ciphertext = payload_cipher_layer["key_ciphertext"]
    first_key, first_value = next(iter(load_from_json_bytes(key_ciphertext).items()))
    forged_cryptainer = copy.deepcopy(cryptainer)
    forged_cryptainer["payload_cipher_layers"][0]["key_ciphertext"] = (
        b"{" + dump_to_json_bytes({first_key: first_value})[1:-1] + b", " + key_ciphertext[1:]
    )
    with pytest.raises(SchemaValidationError, match="Duplicate key %r" % first_key):
        check_cryptainer_sanity(forged_cryptainer)

    # An inner key struct holding a key twice, as an encryptor could serialize it
    original_dump_to_json_bytes = FlightboxUtilitiesImpl.dump_to_json_bytes

    def _dump_to_json_bytes_with_duplicate_key(self, data):
        data_bytes = original_dump_to_json_bytes(self, data)
        if isinstance(data, dict) and set(data) == {"key_bytes", "cryptainer_metadata"}:
            data_bytes = b'{"cryptainer_metadata": null, ' + data_bytes[1:]
        return data_bytes

    with patch.object(FlightboxUtilitiesImpl, "dump_to_json_bytes", _dump_to_json_bytes_with_duplicate_key):
        forged_cryptainer = encrypt_payload_into_cryptainer(
            b"strict payload", cryptoconf=SIMPLE_CRYPTOCONF, cryptainer_metadata=None, keystore_pool=DUMMY_KEYSTORE_POOL
        )
    check_cryptainer_sanity(forged_cryptainer)  # The key struct is encrypted
    operation_report = OperationReport()
    payload = decrypt_payload_from_cryptainer(
        forged_cryptainer, keystore_pool=DUMMY_KEYSTORE_POOL, operation_report=operation_report
    )[0]
    assert payload is None
    error_entry = operation_report.get_error_entries()[0]
    assert error_entry["entry_type"] == DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR
    assert "Unparseable key struct, in format 'json' (ExtendedJsonDecodingError" in str(error_entry["entry_exception"])

    key_struct_bytes = (
        b'{"cryptainer_metadata": null, ' + dump_to_json_bytes(dict(key_bytes=b"x" * 32, cryptainer_metadata=None))[1:]
    )
    with pytest.raises(DecryptionIntegrityError, match="Malformed key struct") as exc_info:
        check_key_struct_metadata(key_struct_bytes, cryptainer_metadata=None)
    assert isinstance(exc_info.value.__cause__, ExtendedJsonDecodingError)
    check_key_struct_metadata(
        dump_to_json_bytes(dict(key_bytes=b"x" * 32, cryptainer_metadata=None)), cryptainer_metadata=None
    )


# --- Unlocked key cache per decryption (cache-unlocked-keys-per-decryption) ---


@pytest.fixture
def key_unlocking_counters():
    """Count the private key loads of trustees, and the PBKDF2 derivations of both crypto backends."""
    import hashlib
    import weakref

    from wacryptolib import trustee as trustee_module

    counters = dict(loads=0, derivations=0, key_refs=[])
    original_pbkdf2_hmac = hashlib.pbkdf2_hmac
    original_loader = trustee_module.load_asymmetric_key_from_pem_bytestring

    def _counting_pbkdf2_hmac(*args, **kwargs):
        counters["derivations"] += 1
        return original_pbkdf2_hmac(*args, **kwargs)

    def _counting_loader(*args, **kwargs):
        counters["loads"] += 1
        key = original_loader(*args, **kwargs)
        try:
            counters["key_refs"].append(weakref.ref(key))
        except TypeError:  # Key objects of the fallback backend may not support weak references
            pass
        return key

    with mock.patch("hashlib.pbkdf2_hmac", _counting_pbkdf2_hmac), mock.patch.object(
        trustee_module, "load_asymmetric_key_from_pem_bytestring", _counting_loader
    ):
        yield counters


def _reset_key_unlocking_counters(counters):
    counters.update(loads=0, derivations=0, key_refs=[])


def _get_shared_secret_cryptainer_under_one_protected_key(passphrase, payload_cipher_layer_count=3):
    keystore_uid = generate_uuid0()
    keychain_uid = generate_uuid0()
    keystore_pool, _foreign_keystore, key_cipher_trustee = (
        _create_keystore_and_keypair_protected_by_passphrase_in_foreign_keystore(
            keystore_uid=keystore_uid, keychain_uid=keychain_uid, passphrase=passphrase
        )
    )
    shard = dict(
        key_cipher_layers=[
            dict(key_cipher_algo="RSA_OAEP", keychain_uid=keychain_uid, key_cipher_trustee=key_cipher_trustee)
        ]
    )
    payload_cipher_layer = dict(
        payload_cipher_algo="CHACHA20_POLY1305",
        key_cipher_layers=[
            dict(
                key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                key_shared_secret_threshold=2,
                key_shared_secret_shards=[shard, copy.deepcopy(shard)],
            )
        ],
        payload_ciphertext_signatures=[],
    )
    cryptoconf = dict(
        payload_cipher_layers=[copy.deepcopy(payload_cipher_layer) for _ in range(payload_cipher_layer_count)]
    )
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"protected payload", cryptoconf=cryptoconf, keystore_pool=keystore_pool, cryptainer_metadata=None
    )
    return cryptainer, keystore_pool, get_trustee_id(key_cipher_trustee)


def test_decryption_unlocks_each_protected_key_once(key_unlocking_counters):
    cryptainer, keystore_pool, trustee_id = _get_shared_secret_cryptainer_under_one_protected_key(passphrase="good")

    # 6 key ciphertexts under one key, 3 passphrases, the right one last
    _reset_key_unlocking_counters(key_unlocking_counters)
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={trustee_id: ["bad1", "bad2", "good"]}
    )
    assert result_payload == b"protected payload", operation_report.format_entries()
    assert key_unlocking_counters["loads"] == 4  # Without passphrase, then with each one; 24 before
    assert key_unlocking_counters["derivations"] == 3  # 18 before

    # Local trustees accept any number of passphrases, common ones included
    _reset_key_unlocking_counters(key_unlocking_counters)
    common_passphrases = ["good"] + ["common%d" % idx for idx in range(29)]
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={None: common_passphrases}
    )
    assert result_payload == b"protected payload", operation_report.format_entries()
    assert key_unlocking_counters["derivations"] == 1


def test_decryption_reports_each_failed_unlock(key_unlocking_counters):
    cryptainer, keystore_pool, trustee_id = _get_shared_secret_cryptainer_under_one_protected_key(passphrase="good")

    _reset_key_unlocking_counters(key_unlocking_counters)
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={trustee_id: ["bad1", "bad2"]}
    )
    assert result_payload is None
    assert key_unlocking_counters["derivations"] == 2  # One per passphrase, whatever the key ciphertexts

    key_loading_entries = [
        entry for entry in operation_report.get_error_entries() if "Could not load private key" in entry["entry_message"]
    ]
    assert len(key_loading_entries) == 2  # One per shard of the first decrypted payload layer, as before the cache
    assert len({entry["entry_message"] for entry in key_loading_entries}) == 1
    assert len({str(entry["entry_exception"]) for entry in key_loading_entries}) == 1
    assert "passphrases provided: 2" in str(key_loading_entries[0]["entry_exception"])
    entry_messages = [entry["entry_message"] for entry in operation_report.get_all_entries()]
    shared_secret_failure_indices = [
        idx for idx, message in enumerate(entry_messages) if message.startswith("Shared secret failure! 2 valid shard")
    ]
    assert len(shared_secret_failure_indices) == 1, entry_messages
    assert shared_secret_failure_indices[0] > entry_messages.index(key_loading_entries[-1]["entry_message"])


def test_decryption_caches_keys_per_trustee(key_unlocking_counters):
    # Two authenticators hold keys of the same keychain uid and algo, protected by distinct passphrases
    keychain_uid = generate_uuid0()
    keystore_pool = InMemoryKeystorePool()
    trustees = []
    for passphrase in ["first passphrase", "second passphrase"]:
        keystore_uid = generate_uuid0()
        keystore_pool._register_fake_imported_storage_uids(storage_uids=[keystore_uid])
        generate_keypair_for_storage(
            key_algo="RSA_OAEP",
            keystore=keystore_pool.get_foreign_keystore(keystore_uid),
            keychain_uid=keychain_uid,
            passphrase=passphrase,
        )
        trustees.append(dict(trustee_type="authenticator", keystore_uid=keystore_uid, keystore_owner="owner"))
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(
                        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
                        key_shared_secret_threshold=2,
                        key_shared_secret_shards=[
                            dict(
                                key_cipher_layers=[
                                    dict(key_cipher_algo="RSA_OAEP", keychain_uid=keychain_uid, key_cipher_trustee=trustee)
                                ]
                            )
                            for trustee in trustees
                        ],
                    )
                ],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    cryptainer = encrypt_payload_into_cryptainer(
        payload=b"two keys", cryptoconf=cryptoconf, keystore_pool=keystore_pool, cryptainer_metadata=None
    )
    result_payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, passphrase_mapper={None: ["first passphrase", "second passphrase"]}
    )
    assert result_payload == b"two keys", operation_report.format_entries()


def test_decryption_keeps_no_unlocked_key(key_unlocking_counters):
    import gc

    from wacryptolib.cryptainer import _decryptor
    from wacryptolib.trustee import UnlockedKeyCache

    cryptainer, keystore_pool, trustee_id = _get_shared_secret_cryptainer_under_one_protected_key(
        passphrase="good", payload_cipher_layer_count=1
    )
    created_caches = []

    class _RecordedUnlockedKeyCache(UnlockedKeyCache):
        def __init__(self):
            super().__init__()
            created_caches.append(self)

    def _check_nothing_kept(decryptor):
        assert created_caches
        assert all(len(cache) == 0 for cache in created_caches)
        assert not any(isinstance(value, UnlockedKeyCache) for value in vars(decryptor).values())
        gc.collect()
        if _crypto_backend.BACKEND_NAME != "fallback":  # Only the caches are checked on the fallback backend
            assert key_unlocking_counters["key_refs"]
            assert all(key_ref() is None for key_ref in key_unlocking_counters["key_refs"])

    passphrase_mapper = {trustee_id: ["good"]}
    with mock.patch.object(_decryptor, "UnlockedKeyCache", _RecordedUnlockedKeyCache):
        # Successful decryption
        _reset_key_unlocking_counters(key_unlocking_counters)
        decryptor = CryptainerDecryptor(keystore_pool=keystore_pool, passphrase_mapper=passphrase_mapper)
        payload, operation_report = decryptor.decrypt_payload(cryptainer)
        assert payload == b"protected payload", operation_report.format_entries()
        assert key_unlocking_counters["loads"] == 2
        del payload, operation_report
        _check_nothing_kept(decryptor)

        # Second decryption with the same decryptor: the key is unlocked again
        _reset_key_unlocking_counters(key_unlocking_counters)
        payload, operation_report = decryptor.decrypt_payload(cryptainer)
        assert payload == b"protected payload", operation_report.format_entries()
        assert key_unlocking_counters["loads"] == 2
        del payload, operation_report
        _check_nothing_kept(decryptor)

        # Decryption raising after the keys were unlocked
        _reset_key_unlocking_counters(key_unlocking_counters)
        original_decrypt_bytestring = _decryptor.decrypt_bytestring

        def _failing_decrypt_bytestring(*args, **kwargs):
            if kwargs.get("cipher_algo") == "CHACHA20_POLY1305":  # The payload cipher
                raise RuntimeError("Unexpected failure")
            return original_decrypt_bytestring(*args, **kwargs)

        decryptor = CryptainerDecryptor(keystore_pool=keystore_pool, passphrase_mapper=passphrase_mapper)
        with mock.patch.object(_decryptor, "decrypt_bytestring", _failing_decrypt_bytestring):
            with pytest.raises(RuntimeError, match="Unexpected failure"):
                decryptor.decrypt_payload(cryptainer)
        assert key_unlocking_counters["loads"] == 2
        _check_nothing_kept(decryptor)


def test_decryption_reports_remote_refusal_of_too_many_passphrases():
    from wacryptolib.exceptions import TooManyPassphrasesError

    payload = b"some secret payload"
    cryptainer = encrypt_payload_into_cryptainer(
        payload=payload,
        cryptoconf=_get_one_of_two_shards_cryptoconf(),
        cryptainer_metadata=None,
        keystore_pool=DUMMY_KEYSTORE_POOL,
    )
    remote_cryptainer = copy.deepcopy(cryptainer)
    remote_trustee = dict(trustee_type="jsonrpc_api", jsonrpc_url="http://127.0.0.1:9/")
    remote_cryptainer["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_shared_secret_shards"][0][
        "key_cipher_layers"][0]["key_cipher_trustee"] = remote_trustee
    remote_trustee_id = get_trustee_id(remote_trustee)

    def _refusing_remote_method(name):
        return mock.Mock(side_effect=TooManyPassphrasesError("Too many passphrases (11), at most 10 are accepted"))

    with patch.object(JsonRpcProxy, "__getattr__", side_effect=_refusing_remote_method):
        result_payload, operation_report = decrypt_payload_from_cryptainer(
            remote_cryptainer, passphrase_mapper={remote_trustee_id: ["passphrase%d" % idx for idx in range(11)]}
        )
    assert result_payload == payload  # Through the other shard
    _check_operation_report_entry(
        operation_report=operation_report,
        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_msg_match="Trustee %s refused the request: too many passphrases (11 given)" % remote_trustee_id,
        exception_class=TooManyPassphrasesError,
    )
