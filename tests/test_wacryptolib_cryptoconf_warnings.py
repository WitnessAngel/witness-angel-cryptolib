# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""Warnings about the structure of cryptoconfs: shards sharing their keys, and long RSA_OAEP chains (encryptor
specification, sections 6.2 and 6.4)."""

import copy
import uuid

import pytest

from _compatibility_corpus import CORPUS_DIR, _load_raw_sidecars, load_document_asset
from wacryptolib.cryptainer import (
    LOCAL_KEYFACTORY_TRUSTEE_MARKER,
    RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH,
    SHARED_SECRET_ALGO_MARKER,
    ensure_validated_cryptoconf,
    get_cryptoconf_structure_warnings,
)
from wacryptolib.exceptions import SchemaValidationError

ROOT_KEYCHAIN_UID = uuid.UUID("0c0c0c0c-0000-4000-8000-000000000001")
OTHER_KEYCHAIN_UID = uuid.UUID("0c0c0c0c-0000-4000-8000-000000000002")


def _authenticator(name, keystore_owner=None):
    return dict(
        trustee_type="authenticator",
        keystore_uid=uuid.uuid5(uuid.NAMESPACE_DNS, name),
        keystore_owner=keystore_owner or name,
    )


AUTHENTICATOR_A = _authenticator("a")
AUTHENTICATOR_B = _authenticator("b")
AUTHENTICATOR_C = _authenticator("c")


def _layer(key_cipher_algo="RSA_OAEP", trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER, keychain_uid=None):
    layer = dict(key_cipher_algo=key_cipher_algo, key_cipher_trustee=trustee)
    if keychain_uid:
        layer["keychain_uid"] = keychain_uid
    return layer


def _shared_secret(*shard_layer_lists, threshold=1):
    return dict(
        key_cipher_algo=SHARED_SECRET_ALGO_MARKER,
        key_shared_secret_threshold=threshold,
        key_shared_secret_shards=[dict(key_cipher_layers=list(layers)) for layers in shard_layer_lists],
    )


def _cryptoconf(*key_cipher_layers, keychain_uid=ROOT_KEYCHAIN_UID):
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_EAX",
                key_cipher_layers=copy.deepcopy(list(key_cipher_layers)),
                payload_ciphertext_signatures=[],
            )
        ]
    )
    if keychain_uid:
        cryptoconf["keychain_uid"] = keychain_uid
    return cryptoconf


def _get_shard_warnings(cryptoconf):
    return [
        warning
        for warning in get_cryptoconf_structure_warnings(cryptoconf)
        if "key_shared_secret_shards[" in warning and "only uses keys" in warning
    ]


def _get_chain_warnings(cryptoconf):
    return [
        warning
        for warning in get_cryptoconf_structure_warnings(cryptoconf)
        if "RSA_OAEP layers successively" in warning
    ]


# KEY IDENTITY #


def test_key_identity_ignores_keystore_owner():
    cryptoconf = _cryptoconf(
        _shared_secret(
            [_layer(trustee=_authenticator("a", keystore_owner="Alice"))],
            [_layer(trustee=_authenticator("a", keystore_owner="Alicia"))],
        )
    )
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert "key_shared_secret_shards[1]" in warning and "key_shared_secret_shards[0]" in warning
    assert (
        "RSA_OAEP key of keychain %s of trustee authenticator@%s" % (ROOT_KEYCHAIN_UID, AUTHENTICATOR_A["keystore_uid"])
        in warning
    )


def test_key_identity_depends_on_keychain_uid():
    cryptoconf = _cryptoconf(
        _shared_secret([_layer(keychain_uid=ROOT_KEYCHAIN_UID)], [_layer(keychain_uid=OTHER_KEYCHAIN_UID)])
    )
    assert get_cryptoconf_structure_warnings(cryptoconf) == []

    # A layer's own keychain uid equal to the root one gives the same key as a layer without keychain uid
    cryptoconf = _cryptoconf(_shared_secret([_layer()], [_layer(keychain_uid=ROOT_KEYCHAIN_UID)]))
    assert len(get_cryptoconf_structure_warnings(cryptoconf)) == 1

    # Algorithms differ
    cryptoconf = _cryptoconf(_shared_secret([_layer()], [_layer("ECIES_X25519")]))
    assert get_cryptoconf_structure_warnings(cryptoconf) == []


def test_key_identity_without_root_keychain_uid():
    cryptoconf = _cryptoconf(_shared_secret([_layer()], [_layer()]), keychain_uid=None)
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert "RSA_OAEP key of the cryptainer's keychain of trustee local_keyfactory" in warning

    # A layer with its own keychain uid differs from the one drawn at encryption
    cryptoconf = _cryptoconf(_shared_secret([_layer()], [_layer(keychain_uid=ROOT_KEYCHAIN_UID)]), keychain_uid=None)
    assert get_cryptoconf_structure_warnings(cryptoconf) == []


# SHARDS SHARING THEIR KEYS #


def test_warning_on_two_shards_on_one_key():
    cryptoconf = _cryptoconf(_layer("ECIES_X25519"), _shared_secret([_layer()], [_layer()]))
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert warning.startswith(
        "key_shared_secret_shards[1] of the shared secret at payload_cipher_layers[0].key_cipher_layers[1] "
    )
    assert "key_shared_secret_shards[0]" in warning
    assert "RSA_OAEP key of keychain %s of trustee local_keyfactory" % ROOT_KEYCHAIN_UID in warning


def test_warning_on_shard_keys_included_in_another_shard_keys():
    cryptoconf = _cryptoconf(
        _shared_secret(
            [_layer(trustee=AUTHENTICATOR_A)],
            [_layer(trustee=AUTHENTICATOR_A), _layer(trustee=AUTHENTICATOR_B)],
        )
    )
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    # Whoever can decrypt shard 1 (keys of A and B) can decrypt shard 0 (key of A)
    assert warning.startswith(
        "key_shared_secret_shards[0] of the shared secret at payload_cipher_layers[0].key_cipher_layers[0] "
    )
    assert "whoever can decrypt key_shared_secret_shards[1] can decrypt both" in warning
    assert str(AUTHENTICATOR_A["keystore_uid"]) in warning
    assert str(AUTHENTICATOR_B["keystore_uid"]) not in warning  # Only the shared keys are named

    # The same, the larger shard first
    cryptoconf = _cryptoconf(
        _shared_secret(
            [_layer(trustee=AUTHENTICATOR_A), _layer(trustee=AUTHENTICATOR_B)],
            [_layer(trustee=AUTHENTICATOR_A)],
        )
    )
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert warning.startswith("key_shared_secret_shards[1] ")
    assert "whoever can decrypt key_shared_secret_shards[0] can decrypt both" in warning

    # Keys of nested symmetric layers and shared secrets count too
    cryptoconf = _cryptoconf(
        _shared_secret(
            [dict(key_cipher_algo="AES_CBC", key_cipher_layers=[_layer(trustee=AUTHENTICATOR_A)])],
            [_shared_secret([_layer(trustee=AUTHENTICATOR_A)], [_layer(trustee=AUTHENTICATOR_B)])],
        )
    )
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert warning.startswith("key_shared_secret_shards[0] ")


def test_no_warning_on_shards_with_a_common_custodian():
    cryptoconf = _cryptoconf(
        _shared_secret(
            [_layer(trustee=AUTHENTICATOR_A), _layer(trustee=AUTHENTICATOR_B)],
            [_layer(trustee=AUTHENTICATOR_A), _layer(trustee=AUTHENTICATOR_C)],
        )
    )
    assert get_cryptoconf_structure_warnings(cryptoconf) == []


def test_no_warning_on_same_trustee_with_other_keychain_uids():
    cryptoconf = _cryptoconf(
        _shared_secret(
            [_layer(trustee=AUTHENTICATOR_A, keychain_uid=ROOT_KEYCHAIN_UID)],
            [_layer(trustee=AUTHENTICATOR_A, keychain_uid=OTHER_KEYCHAIN_UID)],
        )
    )
    assert get_cryptoconf_structure_warnings(cryptoconf) == []


def test_warnings_on_thirty_shards_on_one_key():
    cryptoconf = _cryptoconf(_shared_secret(*([_layer("ECIES_X25519")] for _ in range(30)), threshold=10))
    warnings = get_cryptoconf_structure_warnings(cryptoconf)
    assert len(warnings) == 29
    for shard_index, warning in enumerate(warnings, start=1):
        assert warning.startswith("key_shared_secret_shards[%d] of the shared secret at " % shard_index)
        assert "only uses keys that key_shared_secret_shards[0] uses too" in warning


def test_warnings_on_nested_shared_secrets():
    nested_shared_secret = _shared_secret([_layer(trustee=AUTHENTICATOR_B)], [_layer(trustee=AUTHENTICATOR_B)])
    cryptoconf = _cryptoconf(_shared_secret([_layer(trustee=AUTHENTICATOR_A)], [nested_shared_secret]))
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert warning.startswith(
        "key_shared_secret_shards[1] of the shared secret at payload_cipher_layers[0].key_cipher_layers[0]"
        ".key_shared_secret_shards[1].key_cipher_layers[0] "
    )


# LONG RSA_OAEP CHAINS #


def test_warning_on_three_chained_rsa_oaep_layers():
    assert RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH == 2
    assert get_cryptoconf_structure_warnings(_cryptoconf(_layer(), _layer())) == []
    (warning,) = get_cryptoconf_structure_warnings(_cryptoconf(_layer(), _layer(), _layer()))
    assert warning.startswith(
        "3 RSA_OAEP layers successively wrap the key at payload_cipher_layers[0].key_cipher_layers[2],"
    )
    assert "recommended maximum of 2" in warning


def test_warning_on_four_chained_rsa_oaep_layers():
    (warning,) = get_cryptoconf_structure_warnings(_cryptoconf(_layer(), _layer(), _layer(), _layer()))
    assert warning.startswith(
        "4 RSA_OAEP layers successively wrap the key at payload_cipher_layers[0].key_cipher_layers[2],"
    )


def test_warning_on_chain_continued_into_shards():
    cryptoconf = _cryptoconf(
        _layer(), _layer(), _shared_secret([_layer(trustee=AUTHENTICATOR_A)], [_layer(trustee=AUTHENTICATOR_B)])
    )
    warnings = get_cryptoconf_structure_warnings(cryptoconf)
    assert warnings == _get_chain_warnings(cryptoconf)
    assert len(warnings) == 2
    for shard_index, warning in enumerate(warnings):
        assert warning.startswith(
            "3 RSA_OAEP layers successively wrap the key at payload_cipher_layers[0].key_cipher_layers[2]"
            ".key_shared_secret_shards[%d].key_cipher_layers[0]," % shard_index
        )

    # Layers after a shared secret wrap its shards, and lengthen the chains through them
    cryptoconf = _cryptoconf(
        _layer(),
        _shared_secret([_layer(trustee=AUTHENTICATOR_A)], [_layer("ECIES_X25519", trustee=AUTHENTICATOR_B)]),
        _layer(),
        _layer(),
    )
    warnings = get_cryptoconf_structure_warnings(cryptoconf)
    assert len(warnings) == 1
    assert warnings[0].startswith(
        "4 RSA_OAEP layers successively wrap the key at payload_cipher_layers[0].key_cipher_layers[2],"
    )


def test_no_warning_on_symmetric_layer_sub_chain():
    cryptoconf = _cryptoconf(
        _layer(), _layer(), dict(key_cipher_algo="AES_EAX", key_cipher_layers=[_layer(), _layer()])
    )
    assert get_cryptoconf_structure_warnings(cryptoconf) == []

    # The one-shot cipherdict of a symmetric layer continues the enclosing chain
    cryptoconf = _cryptoconf(
        _layer(), _layer(), dict(key_cipher_algo="AES_EAX", key_cipher_layers=[_layer("ECIES_X25519")]), _layer()
    )
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert warning.startswith(
        "3 RSA_OAEP layers successively wrap the key at payload_cipher_layers[0].key_cipher_layers[3],"
    )

    # The sub-chain itself may be too long
    cryptoconf = _cryptoconf(dict(key_cipher_algo="AES_EAX", key_cipher_layers=[_layer(), _layer(), _layer()]))
    (warning,) = get_cryptoconf_structure_warnings(cryptoconf)
    assert warning.startswith(
        "3 RSA_OAEP layers successively wrap the key at payload_cipher_layers[0].key_cipher_layers[0]"
        ".key_cipher_layers[2],"
    )


def test_no_warning_on_other_asymmetric_algorithms():
    cryptoconf = _cryptoconf(_layer(), _layer("ECIES_X25519"), _layer("ECIES_X25519"), _layer())
    assert get_cryptoconf_structure_warnings(cryptoconf) == []


def test_warnings_in_tree_order():
    cryptoconf = _cryptoconf(_layer(), _layer(), _shared_secret([_layer()], [_layer()]))
    cryptoconf["payload_cipher_layers"].append(copy.deepcopy(cryptoconf["payload_cipher_layers"][0]))
    warnings = get_cryptoconf_structure_warnings(cryptoconf)
    assert len(warnings) == 6
    for payload_index in range(2):
        shard_warning, *chain_warnings = warnings[payload_index * 3 : payload_index * 3 + 3]
        prefix = "payload_cipher_layers[%d].key_cipher_layers[2]" % payload_index
        assert shard_warning.startswith("key_shared_secret_shards[1] of the shared secret at %s " % prefix)
        assert [warning.split(" at ")[1].split(",")[0] for warning in chain_warnings] == [
            "%s.key_shared_secret_shards[%d].key_cipher_layers[0]" % (prefix, shard_index) for shard_index in range(2)
        ]


# VALIDATION AND CORPUS #


def test_invalid_cryptoconf_raises_schema_validation_error():
    cryptoconf = _cryptoconf(_shared_secret([_layer()], [_layer()]))
    cryptoconf["payload_cipher_layers"][0]["key_cipher_layers"][0]["key_shared_secret_threshold"] = 3
    with pytest.raises(SchemaValidationError):
        get_cryptoconf_structure_warnings(cryptoconf)
    with pytest.raises(SchemaValidationError):
        get_cryptoconf_structure_warnings(dict(payload_cipher_layers=[]))


def test_validated_cryptoconf_token_is_accepted():
    cryptoconf = ensure_validated_cryptoconf(_cryptoconf(_shared_secret([_layer()], [_layer()])))
    assert len(get_cryptoconf_structure_warnings(cryptoconf)) == 1


def test_no_warning_for_valid_corpus_cryptoconfs():
    checked_count = 0
    for sidecar_path, sidecar in _load_raw_sidecars(CORPUS_DIR):
        if sidecar.get("fixture_kind") != "cryptoconf" or not sidecar.get("expected_valid"):
            continue
        cryptoconf = load_document_asset(sidecar_path)
        assert get_cryptoconf_structure_warnings(cryptoconf) == [], sidecar_path
        checked_count += 1
    assert checked_count >= 45  # Valid cryptoconf fixtures of the corpus when this test was written
