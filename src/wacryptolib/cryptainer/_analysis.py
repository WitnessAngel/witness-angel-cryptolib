# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

from typing import Sequence

from wacryptolib.cipher import STREAMABLE_CIPHER_ALGOS
from wacryptolib.cryptainer import get_trustee_id, SHARED_SECRET_ALGO_MARKER, get_payload_ciphertext_signatures, \
    get_key_ciphertext_format, load_key_structure_bytes, get_revelation_request_data
from wacryptolib.keygen import SUPPORTED_SYMMETRIC_KEY_ALGOS, SUPPORTED_ASYMMETRIC_KEY_ALGOS
from wacryptolib.exceptions import SchemaValidationError


def is_cryptainer_cryptoconf_streamable(cryptoconf):  # FIXME rename and add to docs?
    for payload_cipher_layer in cryptoconf["payload_cipher_layers"]:
        if payload_cipher_layer["payload_cipher_algo"] not in STREAMABLE_CIPHER_ALGOS:
            return False
    return True


def gather_trustee_dependencies(cryptainers: Sequence) -> dict:
    """Analyse a cryptainer and return the trustees (and their keypairs) used by it.

    :return: dict with lists of keypair identifiers in fields "encryption" and "signature".
    """

    signature_dependencies = {}
    cipher_dependencies = {}

    def _add_keypair_identifiers_to_mapper_for_trustee(mapper, trustee_conf, keychain_uid, key_algo):
        trustee_id = get_trustee_id(trustee_conf=trustee_conf)
        keypair_identifiers = dict(keychain_uid=keychain_uid, key_algo=key_algo)
        mapper.setdefault(trustee_id, (trustee_conf, []))
        keypair_identifiers_list = mapper[trustee_id][1]
        if keypair_identifiers not in keypair_identifiers_list:
            keypair_identifiers_list.append(keypair_identifiers)

    def _grab_key_cipher_layers_dependencies(key_cipher_layers):
        for key_cipher_layer in key_cipher_layers:
            key_cipher_algo = key_cipher_layer["key_cipher_algo"]

            if key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
                shard_confs = key_cipher_layer["key_shared_secret_shards"]
                for shard_conf in shard_confs:
                    _grab_key_cipher_layers_dependencies(shard_conf["key_cipher_layers"])  # Recursive call
            elif key_cipher_algo in SUPPORTED_SYMMETRIC_KEY_ALGOS:
                _grab_key_cipher_layers_dependencies(key_cipher_layer["key_cipher_layers"])  # Recursive call
            else:
                assert key_cipher_algo in SUPPORTED_ASYMMETRIC_KEY_ALGOS, key_cipher_algo
                keychain_uid_for_encryption = key_cipher_layer.get("keychain_uid") or keychain_uid
                trustee_conf = key_cipher_layer["key_cipher_trustee"]
                _add_keypair_identifiers_to_mapper_for_trustee(
                    mapper=cipher_dependencies,
                    trustee_conf=trustee_conf,
                    keychain_uid=keychain_uid_for_encryption,
                    key_algo=key_cipher_algo,
                )

    def _grab_signature_dependencies(signature_confs):
        for signature_conf in signature_confs:
            _add_keypair_identifiers_to_mapper_for_trustee(
                mapper=signature_dependencies,
                trustee_conf=signature_conf["payload_signature_trustee"],
                keychain_uid=signature_conf.get("keychain_uid") or keychain_uid,
                key_algo=signature_conf["payload_signature_algo"],
            )

    for cryptainer in cryptainers:
        keychain_uid = cryptainer["keychain_uid"]
        for payload_cipher_layer in cryptainer["payload_cipher_layers"]:
            _grab_signature_dependencies(get_payload_ciphertext_signatures(payload_cipher_layer))
            _grab_key_cipher_layers_dependencies(payload_cipher_layer["key_cipher_layers"])
        _grab_signature_dependencies(cryptainer.get("payload_plaintext_signatures", ()))

    trustee_dependencies = {"signature": signature_dependencies, "encryption": cipher_dependencies}
    return trustee_dependencies


def gather_decryptable_symkeys(cryptainers_with_names: Sequence) -> dict:  # TODO Update this name
    """Analyse a cryptainer and returns the symkeys/shards (and their corresponding trustee) needed for decryption.

    The "symkey_decryption_request_data" of each request is the Extended JSON cipherdict of an asymmetric layer,
    transcoded from WA-CBOR if needed (see get_revelation_request_data()), so that authenticators can parse it.

    :return: dict with a tuple of the cipher key and the symkey/shard by trustee id.
    """
    from wacryptolib.cryptainer import ensure_validated_cryptainer  # LAZY import, _validation is loaded after us

    cryptainers_with_names = list(cryptainers_with_names)  # Might be a one-shot iterable, and we loop twice
    for cryptainer_name, cryptainer in cryptainers_with_names:
        # Else e.g. empty key_cipher_layers would crash below; payload ciphertext is not needed here
        try:
            ensure_validated_cryptainer(cryptainer, require_inline_payload=False)
        except SchemaValidationError as exc:  # Tell which cryptainer of the batch is faulty
            raise SchemaValidationError("Invalid cryptainer %s: %s" % (cryptainer_name, exc)) from exc

    decryptable_symkeys_per_trustee = {}

    def _add_decryptable_symkeys_for_trustee(
        cryptainer_name,
        cryptainer_uid,
        cryptainer_metadata,
        key_cipher_trustee,
        key_ciphertext,
        key_ciphertext_format,
        keychain_uid_for_encryption,
        key_algo_for_encryption,
    ):
        assert isinstance(key_ciphertext, bytes), type(key_ciphertext)

        trustee_id = get_trustee_id(trustee_conf=key_cipher_trustee)
        symkey_decryption_request = {
            "cryptainer_name": str(cryptainer_name),  # No Pathlib object
            "cryptainer_uid": cryptainer_uid,
            "cryptainer_metadata": cryptainer_metadata,
            "symkey_decryption_request_data": get_revelation_request_data(
                key_ciphertext, key_ciphertext_format=key_ciphertext_format
            ),
            "keychain_uid": keychain_uid_for_encryption,
            "key_algo": key_algo_for_encryption,
        }
        _trustee_data, _decryptable_symkeys = decryptable_symkeys_per_trustee.setdefault(
            trustee_id, (key_cipher_trustee, [])
        )
        _decryptable_symkeys.append(symkey_decryption_request)

    def _gather_decryptable_symkeys(
        cryptainer_name, cryptainer_uid, cryptainer_metadata, key_cipher_layers: list, key_ciphertext,
        key_ciphertext_format,
    ):
        assert isinstance(key_ciphertext, bytes), type(key_ciphertext)

        # Only the LAST layer of symkey ciphering allows for a remote symkey decryption request
        last_key_cipher_layer = key_cipher_layers[-1]
        last_key_cipher_algo = last_key_cipher_layer["key_cipher_algo"]

        if last_key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
            key_shared_secret_shards = last_key_cipher_layer["key_shared_secret_shards"]
            # This readable cipherdict, its shard ciphertexts and their count were validated along with the cryptainer
            key_cipherdict = load_key_structure_bytes(key_ciphertext, key_ciphertext_format=key_ciphertext_format)
            shard_ciphertexts = key_cipherdict["shard_ciphertexts"]

            for shard_ciphertext, shard_conf in zip(shard_ciphertexts, key_shared_secret_shards):
                _gather_decryptable_symkeys(
                    cryptainer_name,
                    cryptainer_uid,
                    cryptainer_metadata,
                    shard_conf["key_cipher_layers"],
                    shard_ciphertext,
                    key_ciphertext_format,  # Shard chains belong to the enclosing chain
                )

        elif last_key_cipher_algo in SUPPORTED_SYMMETRIC_KEY_ALGOS:
            subkey_ciphertext = last_key_cipher_layer["key_ciphertext"]
            _gather_decryptable_symkeys(
                cryptainer_name,
                cryptainer_uid,
                cryptainer_metadata,
                last_key_cipher_layer["key_cipher_layers"],
                subkey_ciphertext,
                get_key_ciphertext_format(last_key_cipher_layer),  # This sub-chain has its own format
            )

        else:
            assert last_key_cipher_algo in SUPPORTED_ASYMMETRIC_KEY_ALGOS, last_key_cipher_algo

            keychain_uid_for_encryption = last_key_cipher_layer.get("keychain_uid") or default_keychain_uid
            key_algo_for_encryption = last_key_cipher_layer["key_cipher_algo"]
            key_cipher_trustee = last_key_cipher_layer["key_cipher_trustee"]

            _add_decryptable_symkeys_for_trustee(
                cryptainer_name=cryptainer_name,
                cryptainer_uid=cryptainer_uid,
                cryptainer_metadata=cryptainer_metadata,
                key_cipher_trustee=key_cipher_trustee,
                key_ciphertext=key_ciphertext,
                key_ciphertext_format=key_ciphertext_format,
                keychain_uid_for_encryption=keychain_uid_for_encryption,
                key_algo_for_encryption=key_algo_for_encryption,
            )

    for cryptainer_name, cryptainer in cryptainers_with_names:
        default_keychain_uid = cryptainer["keychain_uid"]
        cryptainer_uid = cryptainer["cryptainer_uid"]
        cryptainer_metadata = cryptainer["cryptainer_metadata"]

        for payload_cipher_layer in cryptainer["payload_cipher_layers"]:
            key_ciphertext = payload_cipher_layer.get("key_ciphertext")

            _gather_decryptable_symkeys(
                cryptainer_name=cryptainer_name,
                cryptainer_uid=cryptainer_uid,
                cryptainer_metadata=cryptainer_metadata,
                key_cipher_layers=payload_cipher_layer["key_cipher_layers"],
                key_ciphertext=key_ciphertext,
                key_ciphertext_format=get_key_ciphertext_format(payload_cipher_layer),
            )

    return decryptable_symkeys_per_trustee


# Recommended maximum of RSA_OAEP layers successively wrapping the same key bytes (encryptor specification, section 6.2)
RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH = 2

_CRYPTAINER_KEYCHAIN_PLACEHOLDER = "the cryptainer's keychain"  # For a keychain uid drawn at encryption


def _get_rsa_oaep_chain_growth(key_cipher_layers, start_index=0) -> int:
    """Return the largest number of RSA_OAEP layers successively wrapping the bytes entering
    `key_cipher_layers[start_index]`, till the end of this list (through the shard giving the longest chain)."""
    growth = 0
    for key_cipher_layer in key_cipher_layers[start_index:]:
        key_cipher_algo = key_cipher_layer["key_cipher_algo"]
        if key_cipher_algo == "RSA_OAEP":
            growth += 1
        elif key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
            growth += max(
                _get_rsa_oaep_chain_growth(shard_conf["key_cipher_layers"])
                for shard_conf in key_cipher_layer["key_shared_secret_shards"]
            )
        # A symmetric layer continues the chain with its one-shot cipherdict, and other asymmetric algos grow little
    return growth


def _format_key_identity(key_identity) -> str:
    trustee_id, keychain_uid, key_algo = key_identity
    if keychain_uid is _CRYPTAINER_KEYCHAIN_PLACEHOLDER:
        keychain = _CRYPTAINER_KEYCHAIN_PLACEHOLDER
    else:
        keychain = "keychain %s" % keychain_uid
    return "%s key of %s of trustee %s" % (key_algo, keychain, trustee_id)


def get_cryptoconf_structure_warnings(cryptoconf: dict) -> list:
    """Return the warnings about the structure of a cryptoconf, which encryptors accept but which weaken it or make
    its cryptainers needlessly large (encryptor specification, sections 6.2 and 6.4):

    - two shards of one shared secret sharing their keys, i.e. the keys of one shard (those of every asymmetric layer
      of its chain, nested layers included) being all keys of the other: whoever can decrypt the latter can decrypt
      both, and the threshold counts this trustee twice; each shard is reported at most once, with the first
      earlier shard it shares its keys with;
    - more than RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH RSA_OAEP layers successively wrapping the same key bytes, each
      of them multiplying the size of the key ciphertext by 4 to 12; the count goes along a key cipher layer list
      and into each shard, a symmetric layer's sub-chain starting again from zero; one warning is given per layer
      bringing the count above this maximum, naming the length of the longest chain through it.

    A key is identified by its trustee (see get_trustee_id()), its resolved keychain uid (the layer's own one, else
    the root one, else the one drawn at encryption) and its algorithm, as in section 5.3 of the encryptor
    specification. Locations are relative to the cryptoconf root, e.g. "payload_cipher_layers[0].key_cipher_layers[1]".

    :param cryptoconf: the cryptoconf, validated first (SchemaValidationError if it is invalid)
    :return: list of warning messages (str), in the order of the cryptoconf tree, depth first
    """
    from wacryptolib.cryptainer._validation import ensure_validated_cryptoconf  # Avoids an import cycle

    cryptoconf = ensure_validated_cryptoconf(cryptoconf)
    root_keychain_uid = cryptoconf.get("keychain_uid") or _CRYPTAINER_KEYCHAIN_PLACEHOLDER
    warnings = []

    def _get_key_identities(key_cipher_layers) -> dict:  # A dict as an ordered set
        key_identities = {}
        for key_cipher_layer in key_cipher_layers:
            key_cipher_algo = key_cipher_layer["key_cipher_algo"]
            if key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
                for shard_conf in key_cipher_layer["key_shared_secret_shards"]:
                    key_identities.update(_get_key_identities(shard_conf["key_cipher_layers"]))
            elif key_cipher_algo in SUPPORTED_SYMMETRIC_KEY_ALGOS:
                key_identities.update(_get_key_identities(key_cipher_layer["key_cipher_layers"]))
            else:
                key_identity = (
                    get_trustee_id(key_cipher_layer["key_cipher_trustee"]),
                    key_cipher_layer.get("keychain_uid") or root_keychain_uid,
                    key_cipher_algo,
                )
                key_identities[key_identity] = None
        return key_identities

    def _check_shards(key_cipher_layer, location):
        shard_key_identities = [
            _get_key_identities(shard_conf["key_cipher_layers"])
            for shard_conf in key_cipher_layer["key_shared_secret_shards"]
        ]
        for shard_index, key_identities in enumerate(shard_key_identities):
            for other_index in range(shard_index):
                other_key_identities = shard_key_identities[other_index]
                if key_identities.keys() <= other_key_identities.keys():
                    smaller_index, larger_index, shared_key_identities = shard_index, other_index, key_identities
                elif other_key_identities.keys() <= key_identities.keys():
                    smaller_index, larger_index, shared_key_identities = other_index, shard_index, other_key_identities
                else:
                    continue
                warnings.append(
                    "key_shared_secret_shards[%d] of the shared secret at %s only uses keys that "
                    "key_shared_secret_shards[%d] uses too (%s), so whoever can decrypt key_shared_secret_shards[%d] "
                    "can decrypt both"
                    % (
                        smaller_index,
                        location,
                        larger_index,
                        ", ".join(_format_key_identity(key_identity) for key_identity in shared_key_identities),
                        larger_index,
                    )
                )
                break  # Each shard is reported once at most

    def _walk_key_cipher_layers(key_cipher_layers, location, chain_length, tail_growth) -> int:
        """Check these layers and return the chain length after them; `tail_growth` is the growth of the enclosing
        chains after them, to name the longest chain through each layer."""
        for index, key_cipher_layer in enumerate(key_cipher_layers):
            layer_location = "%s[%d]" % (location, index)
            key_cipher_algo = key_cipher_layer["key_cipher_algo"]
            if key_cipher_algo == "RSA_OAEP":
                chain_length += 1
                if chain_length == RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH + 1:
                    longest_chain_length = (
                        chain_length + _get_rsa_oaep_chain_growth(key_cipher_layers, index + 1) + tail_growth
                    )
                    warnings.append(
                        "%d RSA_OAEP layers successively wrap the key at %s, more than the recommended maximum of %d, "
                        "and each one multiplies the size of its key ciphertext by 4 to 12"
                        % (longest_chain_length, layer_location, RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH)
                    )
            elif key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
                _check_shards(key_cipher_layer, location=layer_location)
                shard_tail_growth = _get_rsa_oaep_chain_growth(key_cipher_layers, index + 1) + tail_growth
                chain_length = max(  # The next layers wrap the shards of every chain
                    _walk_key_cipher_layers(
                        shard_conf["key_cipher_layers"],
                        location="%s.key_shared_secret_shards[%d].key_cipher_layers" % (layer_location, shard_index),
                        chain_length=chain_length,
                        tail_growth=shard_tail_growth,
                    )
                    for shard_index, shard_conf in enumerate(key_cipher_layer["key_shared_secret_shards"])
                )
            elif key_cipher_algo in SUPPORTED_SYMMETRIC_KEY_ALGOS:
                _walk_key_cipher_layers(  # Its sub-chain wraps a fresh symkey, and its output stays in this layer
                    key_cipher_layer["key_cipher_layers"],
                    location=layer_location + ".key_cipher_layers",
                    chain_length=0,
                    tail_growth=0,
                )
        return chain_length

    for payload_index, payload_cipher_layer in enumerate(cryptoconf["payload_cipher_layers"]):
        _walk_key_cipher_layers(
            payload_cipher_layer["key_cipher_layers"],
            location="payload_cipher_layers[%d].key_cipher_layers" % payload_index,
            chain_length=0,
            tail_growth=0,
        )
    return warnings
