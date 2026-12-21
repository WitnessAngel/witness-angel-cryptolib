# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import copy
import hashlib
import os
from typing import Union, Optional

from schema import Or, Optional as OptionalKey, And, Schema

from wacryptolib.cipher import SUPPORTED_SYMMETRIC_CIPHER_ALGOS, SUPPORTED_ASYMMETRIC_CIPHER_ALGOS, \
    check_cipherdict_sanity
from wacryptolib.cryptainer import LOCAL_KEYFACTORY_TRUSTEE_MARKER, CRYPTAINER_TRUSTEE_TYPES, CRYPTAINER_STATES, \
    CRYPTAINER_FORMAT, PAYLOAD_CIPHERTEXT_LOCATIONS, OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER, SHARED_SECRET_ALGO_MARKER, \
    KEY_CIPHERTEXT_FORMATS, get_key_ciphertext_format, load_key_structure_bytes
from wacryptolib.exceptions import SchemaValidationError
from wacryptolib.hash import SUPPORTED_HASH_ALGOS
from wacryptolib.keygen import SUPPORTED_SYMMETRIC_KEY_ALGOS
from wacryptolib.signature import SUPPORTED_SIGNATURE_ALGOS
from wacryptolib.utilities import get_validation_micro_schemas, convert_from_extjson, validate_data_against_schema, \
    MAX_SHARED_SECRET_SHARD_COUNT, is_valid_shard_index, DocumentFormat, DOCUMENT_FORMATS
from wacryptolib.utilities.validation_utils import summarize_validation_error_lines
from wacryptolib.utilities.wacbor import EXTJSON_KEYWORDS, MAX_NESTING_DEPTH as WACBOR_MAX_NESTING_DEPTH, \
    WaCborEncodingError, check_document_tree


def _create_cryptostructure_schema(for_cryptainer: bool, for_cryptosig: bool, extended_json_format: bool):
    """Create validation schema for confs and cryptainers, as well as cryptosig conf/data.

    :param for_cryptainer: true to add "after processing" fields of cryptainer/cryptosig
    :param for_cryptosig: true to limit fields to those of media signatures (no ciphers are configured)
    :param extended_json_format: true if the schema validates extended-json format (with $binary, $uuid, etc.)
                                 The expected format is RELAXED mode (default), but both RELAXED and CANONICAL
                                 formats are accepted for compatibility.

    :return: a schema.
    """

    micro_schemas = get_validation_micro_schemas(extended_json_format=extended_json_format)

    extra_cryptainer = {}
    extra_payload_cipher_layer = {}
    extra_asymmetric_cipher_algo_block = {}

    trustee_schemas = Or(
        LOCAL_KEYFACTORY_TRUSTEE_MARKER,
        {
            "trustee_type": CRYPTAINER_TRUSTEE_TYPES.AUTHENTICATOR_TRUSTEE,
            "keystore_uid": micro_schemas.schema_uid,
            OptionalKey("keystore_owner"): str,
            # Optional for retrocompatibility only, may be left empty even if present!
        },
        {"trustee_type": CRYPTAINER_TRUSTEE_TYPES.JSONRPC_API_TRUSTEE, "jsonrpc_url": str},
    )

    payload_signature = {
        "payload_digest_algo": Or(*SUPPORTED_HASH_ALGOS),
        "payload_signature_algo": Or(*SUPPORTED_SIGNATURE_ALGOS),
        "payload_signature_trustee": trustee_schemas,
        OptionalKey("keychain_uid"): micro_schemas.schema_uid,
    }

    if for_cryptainer:
        extra_payload_signature = {
            OptionalKey("payload_digest_value"): micro_schemas.schema_binary,
            OptionalKey("payload_signature_struct"): {
                "signature_value": micro_schemas.schema_binary,
                "signature_timestamp_utc": micro_schemas.schema_int,
            },
        }
        payload_signature.update(extra_payload_signature)

        extra_cryptainer = {
            "cryptainer_state": Or(CRYPTAINER_STATES.STARTED, CRYPTAINER_STATES.FINISHED),
            "cryptainer_format": CRYPTAINER_FORMAT,
            "cryptainer_uid": micro_schemas.schema_uid,
            "cryptainer_metadata": Or(dict, None),
            "payload_ciphertext_struct": Or(
                {
                    "ciphertext_location": PAYLOAD_CIPHERTEXT_LOCATIONS.INLINE,
                    "ciphertext_value": micro_schemas.schema_binary,
                },
                OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER,
            ),
        }

        # Format of all the structures serialized in the chain of a key ciphertext, absent for Extended JSON
        schema_key_ciphertext_format = Or(*KEY_CIPHERTEXT_FORMATS)

        extra_payload_cipher_layer = {
            "payload_macs": {OptionalKey("tag"): micro_schemas.schema_binary},  # For now only "tag" is used
            "key_ciphertext": micro_schemas.schema_binary,
            OptionalKey("key_ciphertext_format"): schema_key_ciphertext_format,
        }

        extra_asymmetric_cipher_algo_block = {  # Actually used by SYMMETRIC key cipher layers, which store their key
            "key_ciphertext": micro_schemas.schema_binary,
            OptionalKey("key_ciphertext_format"): schema_key_ciphertext_format,
        }

    ASYMMETRIC_CIPHER_ALGO_BLOCK = {
        "key_cipher_algo": Or(*SUPPORTED_ASYMMETRIC_CIPHER_ALGOS),  # Not signature-only key algos like ML_DSA_65
        "key_cipher_trustee": trustee_schemas,
        OptionalKey("keychain_uid"): micro_schemas.schema_uid,
    }

    _ALL_POSSIBLE_CIPHER_LAYERS_LIST = [ASYMMETRIC_CIPHER_ALGO_BLOCK]  # Built for recursive schema!
    ALL_POSSIBLE_CIPHER_LAYERS_LIST_NON_EMPTY = And(_ALL_POSSIBLE_CIPHER_LAYERS_LIST, len)

    SYMMETRIC_CIPHER_ALGO_BLOCK = Schema(
        {
            "key_cipher_algo": Or(*SUPPORTED_SYMMETRIC_KEY_ALGOS),
            "key_cipher_layers": ALL_POSSIBLE_CIPHER_LAYERS_LIST_NON_EMPTY,  # Must be non-empty!
            **extra_asymmetric_cipher_algo_block,
        },
        name="recursive_symmetric_cipher",
        as_reference=True,
    )
    _ALL_POSSIBLE_CIPHER_LAYERS_LIST.append(SYMMETRIC_CIPHER_ALGO_BLOCK)

    def validate_shared_secret_threshold(shared_secret_struct):
        threshold = shared_secret_struct["key_shared_secret_threshold"]
        if not isinstance(threshold, int):  # It's an extended-json payload
            threshold = convert_from_extjson(threshold)  # TODO TEST THIS??
        if threshold < 1:
            raise ValueError("Shared secret threshold must be strictly positive")
        if threshold > len(shared_secret_struct["key_shared_secret_shards"]):
            raise ValueError("Shared secret threshold can't be greater than number of shards")
        if len(shared_secret_struct["key_shared_secret_shards"]) > MAX_SHARED_SECRET_SHARD_COUNT:
            raise ValueError("Shared secret can't have more than %d shards" % MAX_SHARED_SECRET_SHARD_COUNT)
        return True

    SHARED_SECRET_CRYPTAINER_BLOCK = Schema(
        And(
            {
                "key_cipher_algo": SHARED_SECRET_ALGO_MARKER,
                "key_shared_secret_shards": [{"key_cipher_layers": ALL_POSSIBLE_CIPHER_LAYERS_LIST_NON_EMPTY}],
                "key_shared_secret_threshold": micro_schemas.schema_int,
            },
            validate_shared_secret_threshold,
        ),
        name="recursive_shared_secret",
        as_reference=True,
    )
    _ALL_POSSIBLE_CIPHER_LAYERS_LIST.append(SHARED_SECRET_CRYPTAINER_BLOCK)

    def _build_payload_cipher_layer_schema(signatures_key):
        return {
            "payload_cipher_algo": Or(*SUPPORTED_SYMMETRIC_CIPHER_ALGOS),  # Payloads are encrypted with a new symkey
            signatures_key: [payload_signature],  # Signatures AFTER encryption
            **extra_payload_cipher_layer,
            "key_cipher_layers": ALL_POSSIBLE_CIPHER_LAYERS_LIST_NON_EMPTY,
        }

    full_schema_dict = {
        **extra_cryptainer,
        OptionalKey("payload_plaintext_signatures"): [payload_signature],  # PLAIN data signatures
        "payload_cipher_layers": And(
            [
                Or(
                    _build_payload_cipher_layer_schema("payload_ciphertext_signatures"),
                    _build_payload_cipher_layer_schema("payload_signatures"),  # Legacy naming, in old cryptainers
                )
            ],
            len,
        ),  # Must be non-empty!
        # Cryptainers always get a default keychain_uid, which decryption needs
        ("keychain_uid" if for_cryptainer else OptionalKey("keychain_uid")): micro_schemas.schema_uid,
    }

    if for_cryptosig:
        # Subset of cryptainer just for plaintext signatures (as config or as finished signature) !
        full_schema_dict = {"payload_plaintext_signatures": And([payload_signature], len)}  # MANDATORY HERE
        if for_cryptainer:
            _relevant_sig_fields = ["cryptainer_state", "cryptainer_format", "cryptainer_uid", "cryptainer_metadata"]
            full_schema_dict.update({k: v for (k, v) in extra_cryptainer.items() if k in _relevant_sig_fields})

    return Schema(full_schema_dict)


_CIPHER_LAYERS_NON_EMPTY_FIELDS = ("payload_cipher_layers", "key_cipher_layers", "key_shared_secret_shards")
_SIGNATURES_NON_EMPTY_FIELDS = ("payload_plaintext_signatures",)

_POSITIVE_INTEGER_STRING_PATTERN = r"^\+?0*[1-9]\d*$"


def _restrict_json_schema_int_to_positive(int_schema):
    """Make a micro_schemas.schema_int JSON export (plain int, $numberInt or $numberLong) only accept values >= 1."""
    for branch in int_schema["anyOf"]:
        if branch.get("type") == "integer":
            branch["minimum"] = 1
        else:
            (int_string_schema,) = branch["properties"].values()
            int_string_schema["allOf"].append({"type": "string", "pattern": _POSITIVE_INTEGER_STRING_PATTERN})


def _add_json_schema_constraints(json_schema, non_empty_fields):
    """Re-inject the constraints that the json_schema() export drops along with "len" and threshold callables.

    Only the threshold lower bound and the maximum number of shards are restored, "threshold <= number of shards"
    can't be expressed in JSON Schema: python-schema checks it, and _check_shared_secret_thresholds_of_extjson_tree()
    after a JSON-schema validation.
    """
    patched_fields = set()
    expected_patched_fields = set(non_empty_fields)
    if "key_cipher_layers" in non_empty_fields:  # Shared secrets are only possible in cipher layers
        expected_patched_fields.add("key_shared_secret_threshold")

    def _walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "properties":
                    for field_name, field_schema in value.items():
                        if field_name in non_empty_fields:
                            if field_schema.get("type") != "array":
                                raise RuntimeError("Can't add minItems to JSON schema of %s" % field_name)
                            field_schema["minItems"] = 1
                            if field_name == "key_shared_secret_shards":
                                field_schema["maxItems"] = MAX_SHARED_SECRET_SHARD_COUNT
                            patched_fields.add(field_name)
                        elif field_name == "key_shared_secret_threshold":
                            _restrict_json_schema_int_to_positive(field_schema)
                            patched_fields.add(field_name)
                _walk(value)
        elif isinstance(node, list):
            for value in node:
                _walk(value)

    _walk(json_schema)
    if patched_fields != expected_patched_fields:  # Fail loudly if the schema export format changes
        raise RuntimeError("Fields missing from JSON schema: %s" % (expected_patched_fields - patched_fields))
    return json_schema


# CONFIGURATION IN ORDER TO ENCRYPT DATA
CRYPTOCONF_SCHEMA_PYTHON = _create_cryptostructure_schema(
    for_cryptainer=False, for_cryptosig=False, extended_json_format=False
)
CRYPTOCONF_SCHEMA_JSON = _add_json_schema_constraints(
    _create_cryptostructure_schema(
        for_cryptainer=False, for_cryptosig=False, extended_json_format=True
    ).json_schema("cryptoconf_schema.json"),
    non_empty_fields=_CIPHER_LAYERS_NON_EMPTY_FIELDS,
)

# CONTAINER OF ENCRYPTED DATA
CRYPTAINER_SCHEMA_PYTHON = _create_cryptostructure_schema(
    for_cryptainer=True, for_cryptosig=False, extended_json_format=False
)
CRYPTAINER_SCHEMA_JSON = _add_json_schema_constraints(
    _create_cryptostructure_schema(
        for_cryptainer=True, for_cryptosig=False, extended_json_format=True
    ).json_schema("cryptainer_schema.json"),
    non_empty_fields=_CIPHER_LAYERS_NON_EMPTY_FIELDS,
)

# CONFIGURATION IN ORDER TO ONLY SIGN DATA
SIGCONF_SCHEMA_PYTHON = _create_cryptostructure_schema(
    for_cryptainer=False, for_cryptosig=True, extended_json_format=False
)
SIGCONF_SCHEMA_JSON = _add_json_schema_constraints(
    _create_cryptostructure_schema(
        for_cryptainer=False, for_cryptosig=True, extended_json_format=True
    ).json_schema("sig_schema.json"),
    non_empty_fields=_SIGNATURES_NON_EMPTY_FIELDS,
)

# CONTAINER OF SIGNATURES FOR DATA
SIGAINER_SCHEMA_PYTHON = _create_cryptostructure_schema(
    for_cryptainer=True, for_cryptosig=True, extended_json_format=False
)
SIGAINER_SCHEMA_JSON = _add_json_schema_constraints(
    _create_cryptostructure_schema(
        for_cryptainer=True, for_cryptosig=True, extended_json_format=True
    ).json_schema("sig_schema.json"),
    non_empty_fields=_SIGNATURES_NON_EMPTY_FIELDS,
)


def _validate_data_tree(data_tree: dict, validation_schema: Union[dict, Schema]):  # Fixme why call it "valid_schema"?
    """Allows the validation of a data_tree with a pythonschema or jsonschema

    :param data_tree: cryptainer or cryptoconf to validate
    :param valid_schema: validation scheme
    """
    # Error messages are summarized and NOT chained, since validator errors embed the (maybe huge) data tree
    if isinstance(validation_schema, Schema):
        # We use the python-schema module
        try:
            validate_data_against_schema(data_tree, schema=validation_schema)
        except RecursionError:
            pass
        else:
            return
        # Raised outside the except block, to drop the huge chain of contexts
        raise SchemaValidationError("Error validating data tree: it is nested too deeply to be validated")

    else:
        # We use the json-schema module, LAZILY LOADED
        assert isinstance(validation_schema, dict)
        from jsonschema import validate as jsonschema_validate, ValidationError as JsonschemaValidationError
        try:
            jsonschema_validate(instance=data_tree, schema=validation_schema)
        except JsonschemaValidationError as exc:
            field_path = "/".join(str(x) for x in exc.absolute_path) or "<root>"
            summary = summarize_validation_error_lines(
                ["Field '%s' failed '%s' check:" % (field_path, exc.validator), exc.message]
            )
        except RecursionError:
            summary = "Data tree is nested too deeply to be validated"
        else:
            return
        # Raised outside the except block, else the raw error (holding the whole data tree) would stay in __context__
        raise SchemaValidationError("Error validating data tree with json-schema: {}".format(summary))


def _check_shared_secret_thresholds_of_extjson_tree(data_tree: dict) -> None:
    """Check that no shared secret of a raw Extended JSON cryptoconf or cryptainer has a threshold greater than its
    number of shards: JSON Schema can't express this cross-field rule, which python-schema validation enforces.

    The tree must already have passed its JSON-schema validation."""
    pending_key_cipher_layers = [
        payload_cipher_layer["key_cipher_layers"] for payload_cipher_layer in data_tree["payload_cipher_layers"]
    ]
    while pending_key_cipher_layers:  # Iterative walk of the cipher layers only (metadata is free-form)
        for key_cipher_layer in pending_key_cipher_layers.pop():
            if key_cipher_layer["key_cipher_algo"] == SHARED_SECRET_ALGO_MARKER:
                key_shared_secret_shards = key_cipher_layer["key_shared_secret_shards"]
                threshold = key_cipher_layer["key_shared_secret_threshold"]
                if isinstance(threshold, dict):  # {"$numberInt": "2"} or {"$numberLong": "2"}
                    (threshold,) = threshold.values()
                if int(threshold) > len(key_shared_secret_shards):
                    raise SchemaValidationError(
                        "Error validating data tree with json-schema: "
                        "Shared secret threshold can't be greater than number of shards"
                    )
                pending_key_cipher_layers.extend(shard["key_cipher_layers"] for shard in key_shared_secret_shards)
            elif "key_cipher_layers" in key_cipher_layer:  # Symmetric key cipher layer
                pending_key_cipher_layers.append(key_cipher_layer["key_cipher_layers"])


def check_cryptoconf_sanity(cryptoconf: dict, jsonschema_mode=False):
    """Validate the format of an encryption config.

    :param jsonschema_mode: If True, the cryptoconf must have been loaded as raw json
           (with $binary, $numberInt and such) and will be checked using a jsonschema validator.
    """

    schema = CRYPTOCONF_SCHEMA_JSON if jsonschema_mode else CRYPTOCONF_SCHEMA_PYTHON
    _validate_data_tree(data_tree=cryptoconf, validation_schema=schema)
    if jsonschema_mode:
        _check_shared_secret_thresholds_of_extjson_tree(cryptoconf)
    _check_text_strings_are_unicode_scalar_values(cryptoconf, description="Cryptoconf")


def _check_text_strings_are_unicode_scalar_values(data_tree, description: str) -> None:
    """Reject a data tree holding, as a map key or a value at any depth, a text string which is not a sequence of
    Unicode scalar values (e.g. a lone surrogate): it can't be written as UTF-8 to a WA-CBOR document, and Extended
    JSON would write it as an escape (backslash, "udXXX") that other readers refuse."""
    pending_items = [(data_tree, "<root>")]
    seen_container_ids = set()
    while pending_items:  # Iterative, the data tree being already validated (thus bounded) by its schema
        item, location = pending_items.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                raise SchemaValidationError(
                    "%s holds a text string which is not a sequence of Unicode scalar values (e.g. a lone "
                    "surrogate), at %s" % (description, location)
                ) from None
        elif isinstance(item, (dict, list, tuple)):
            if id(item) in seen_container_ids:  # Shared sub-trees are checked once
                continue
            seen_container_ids.add(id(item))
            if isinstance(item, dict):
                for key, value in item.items():
                    key_location = "%s[%s]" % (location, ascii(key))  # Never a lone surrogate in messages
                    pending_items.append((key, location))
                    pending_items.append((value, key_location))
            else:
                pending_items.extend((value, "%s[%d]" % (location, index)) for index, value in enumerate(item))


def check_cryptoconf_fits_cryptainer_file_format(cryptoconf: dict, cryptainer_file_format: str) -> None:
    """Check that the cryptainers created from a cryptoconf can be stored in files of the given document format.

    This must be called before any random draw, key generation or output. WA-CBOR documents nest maps and arrays at
    most 64 levels deep, which bounds the key cipher nesting of a cryptoconf to 30 levels (29 symmetric key ciphers
    above an asymmetric one), or to 15 levels when each of them but the last is a shared secret; a cryptainer nests
    its key cipher layers exactly as its cryptoconf does. Extended JSON documents have no such limit.

    :param cryptoconf: cryptoconf in loaded form (not raw Extended JSON), already valid
    :param cryptainer_file_format: "json" or "cbor"

    :raises SchemaValidationError: if the cryptoconf is nested too deeply for that format
    """
    if cryptainer_file_format not in DOCUMENT_FORMATS:  # Not an assert, which vanishes under "python -O"
        raise ValueError("Unknown cryptainer file format %r" % (cryptainer_file_format,))
    if cryptainer_file_format != DocumentFormat.CBOR:
        return
    try:
        check_document_tree(cryptoconf)
    except WaCborEncodingError as exc:
        error_message = str(exc)
    else:
        return
    raise SchemaValidationError("Cryptoconf can't be stored in a WA-CBOR cryptainer file: %s" % error_message)


MAX_CRYPTAINER_METADATA_NESTING_DEPTH = WACBOR_MAX_NESTING_DEPTH - 1  # Metadata is at level 2 of its holders


def _check_metadata_nesting_and_extjson_keyword_maps(cryptainer_metadata: dict) -> None:
    """Reject metadata nested deeper than what WA-CBOR documents can hold, or holding, at any depth, a single-key
    map whose key is an Extended JSON keyword (like {"$uuid": "..."}): Extended JSON readers would load it back as
    a typed value, or fail to load the cryptainer, and WA-CBOR refuses it."""
    pending_items = [(cryptainer_metadata, "cryptainer_metadata", 1)]
    while pending_items:  # Iterative and bounded, so that deep or cyclic metadata doesn't hit the recursion limit
        item, location, depth = pending_items.pop()
        if not isinstance(item, (dict, list, tuple)):
            continue
        if depth > MAX_CRYPTAINER_METADATA_NESTING_DEPTH:
            raise SchemaValidationError(
                "Cryptainer metadata can't nest maps and arrays deeper than %d levels"
                % MAX_CRYPTAINER_METADATA_NESTING_DEPTH
            )
        if isinstance(item, dict):
            if len(item) == 1:
                (key,) = item
                if isinstance(key, str) and key in EXTJSON_KEYWORDS:
                    raise SchemaValidationError(
                        "Cryptainer metadata can't hold an Extended JSON keyword map (%r) at %s" % (key, location)
                    )
            pending_items.extend((value, "%s.%s" % (location, key), depth + 1) for key, value in item.items())
        else:
            pending_items.extend((value, "%s[%d]" % (location, index), depth + 1) for index, value in enumerate(item))


def check_cryptainer_metadata_sanity(cryptainer_metadata: Optional[dict]) -> None:
    """Validate the metadata given to an encryptor, which copies it into the cryptainer and into every key struct.

    This must be called before any random draw, key generation or output. Metadata must be None, or a dict forming
    a document tree that both Extended JSON and WA-CBOR carry faithfully, whatever the formats actually used (so
    that a cryptainer can always be converted between them): maps with text keys, arrays, and values of the document
    types (str, int, float, bool, None, bytes, UUID, timezone-aware datetime, Decimal), nested at most 63 levels,
    and without Extended JSON keyword maps.

    :raises SchemaValidationError: if the metadata is invalid
    """
    if cryptainer_metadata is None:
        return
    if not isinstance(cryptainer_metadata, dict):  # Not an assert, which vanishes under "python -O"
        raise SchemaValidationError(
            "Cryptainer metadata must be a dict or None, not %s" % type(cryptainer_metadata).__name__
        )
    _check_metadata_nesting_and_extjson_keyword_maps(cryptainer_metadata)
    try:
        check_document_tree(cryptainer_metadata)  # Types of keys and values, now that the depth is bounded
    except WaCborEncodingError as exc:
        error_message = str(exc)
    else:
        return
    raise SchemaValidationError("Invalid cryptainer metadata: %s" % error_message)


def check_cryptainer_sanity(
    cryptainer: dict, jsonschema_mode=False, require_inline_payload=True, allow_unfinished=False
):
    """Validate the format of a cryptainer.

    :param jsonschema_mode: If True, the cryptainer must have been loaded as raw json
           (with $binary, $numberInt and such) and will be checked using a jsonschema validator.
    :param require_inline_payload: (python mode only) if True (the strict default), the payload ciphertext must be
           present, inline, as bytes. Else it may be absent or offloaded (include_payload_ciphertext=False), and
           unfinished cryptainers (state STARTED) are tolerated. The payload value is never validated nor shown in errors.
    :param allow_unfinished: (python mode only) if True, unfinished cryptainers (state STARTED, without payload
           MACs) are tolerated even when the payload ciphertext is required to be inline (recovery decryption).
    """
    if jsonschema_mode:
        _validate_data_tree(data_tree=cryptainer, validation_schema=CRYPTAINER_SCHEMA_JSON)
        _check_shared_secret_thresholds_of_extjson_tree(cryptainer)
        return

    if not isinstance(cryptainer, dict):  # Not an assert, which vanishes under "python -O"
        raise SchemaValidationError("Cryptainer must be a dict, not %s" % type(cryptainer).__name__)

    cryptainer_format = cryptainer.get("cryptainer_format")
    if cryptainer_format != CRYPTAINER_FORMAT:
        raise SchemaValidationError("Unknown cryptainer format %.100r" % (cryptainer_format,))

    payload_ciphertext_struct = cryptainer.get("payload_ciphertext_struct")
    if require_inline_payload:
        if not (
            isinstance(payload_ciphertext_struct, dict)
            and payload_ciphertext_struct.get("ciphertext_location") == PAYLOAD_CIPHERTEXT_LOCATIONS.INLINE
            and isinstance(payload_ciphertext_struct.get("ciphertext_value"), bytes)
        ):
            raise SchemaValidationError("Cryptainer payload ciphertext must be inline bytes")
    if isinstance(payload_ciphertext_struct, dict) and isinstance(
        payload_ciphertext_struct.get("ciphertext_value"), bytes
    ):
        # Blank only the value, so that the rest of the struct (e.g. unexpected keys) still gets validated
        payload_ciphertext_struct = dict(payload_ciphertext_struct, ciphertext_value=b"")
    elif (
        not require_inline_payload
        and payload_ciphertext_struct is None
        and (
            "payload_ciphertext_struct" not in cryptainer  # Loaded with include_payload_ciphertext=False
            or cryptainer.get("cryptainer_state") == CRYPTAINER_STATES.STARTED  # Not yet filled by encryptor
        )
    ):
        payload_ciphertext_struct = OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER
    cryptainer = dict(cryptainer, payload_ciphertext_struct=payload_ciphertext_struct)

    payload_cipher_layers = cryptainer.get("payload_cipher_layers")
    if (
        (allow_unfinished or not require_inline_payload)
        and cryptainer.get("cryptainer_state") == CRYPTAINER_STATES.STARTED
        and isinstance(payload_cipher_layers, list)
    ):
        # Unfinished cryptainers only get their payload MACs at finalization, but their keys are already usable
        cryptainer["payload_cipher_layers"] = [
            dict(layer, payload_macs={}) if isinstance(layer, dict) and layer.get("payload_macs", {}) is None else layer
            for layer in payload_cipher_layers
        ]

    _validate_data_tree(data_tree=cryptainer, validation_schema=CRYPTAINER_SCHEMA_PYTHON)

    for payload_cipher_layer_index, payload_cipher_layer in enumerate(cryptainer["payload_cipher_layers"]):
        location = "payload_cipher_layers[%d]" % payload_cipher_layer_index
        if (require_inline_payload and not allow_unfinished) or cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED:
            # The payload cipherdict is rebuilt from the ciphertext and these MACs, so their fields must match the algo
            payload_cipher_algo = payload_cipher_layer["payload_cipher_algo"]
            try:
                check_cipherdict_sanity(
                    dict(payload_cipher_layer["payload_macs"], ciphertext=b""), cipher_algo=payload_cipher_algo
                )
            except SchemaValidationError as exc:
                raise SchemaValidationError(
                    "Invalid %s payload MACs at %s/payload_macs: %s" % (payload_cipher_algo, location, exc)
                ) from None
        _check_readable_key_cipherdicts(
            key_ciphertext=payload_cipher_layer["key_ciphertext"],
            key_ciphertext_location=location + "/key_ciphertext",
            key_ciphertext_format=get_key_ciphertext_format(payload_cipher_layer),
            key_cipher_layers=payload_cipher_layer["key_cipher_layers"],
            key_cipher_layers_location=location,
        )


def check_sigconf_sanity(cryptoconf: dict, jsonschema_mode=False):
    """Validate the format of a plaintext signature config.

    :param jsonschema_mode: If True, the sigconf must have been loaded as raw json
           (with $binary, $numberInt and such) and will be checked using a jsonschema validator.
    """

    schema = SIGCONF_SCHEMA_JSON if jsonschema_mode else SIGCONF_SCHEMA_PYTHON
    _validate_data_tree(data_tree=cryptoconf, validation_schema=schema)


def check_sigainer_sanity(cryptoconf: dict, jsonschema_mode=False):
    """Validate the format of a plaintext signature file.

    :param jsonschema_mode: If True, the sigainer must be in extended JSON format
           (with $binary, $uuid, etc.) and will be checked using a jsonschema validator.
           Expected format is RELAXED mode (the default), but CANONICAL is also supported.
    """

    schema = SIGAINER_SCHEMA_JSON if jsonschema_mode else SIGAINER_SCHEMA_PYTHON
    _validate_data_tree(data_tree=cryptoconf, validation_schema=schema)


# KEY CIPHERDICTS: the cryptainer schema can't check them, since they are only revealed layer after layer on decryption

SHARED_SECRET_CIPHERDICT_SCHEMA = Schema(
    {"shard_ciphertexts": And([bytes], lambda shard_ciphertexts: 1 <= len(shard_ciphertexts) <= MAX_SHARED_SECRET_SHARD_COUNT)},
    ignore_extra_keys=True,
)

# DECRYPTED STRUCTURES: they may be forged too, since anyone can encrypt data with the public key of a trustee

SHARED_SECRET_SHARD_SCHEMA = Schema(  # An (index, bytes) tuple, serialized as a list, its index being in 1..30
    And(list, lambda shard: len(shard) == 2 and is_valid_shard_index(shard[0]) and isinstance(shard[1], bytes))
)

KEY_STRUCT_SCHEMA = Schema({"key_bytes": bytes, "cryptainer_metadata": Or(dict, None)}, ignore_extra_keys=True)


def check_key_cipherdict_sanity(key_cipherdict: dict, key_cipher_algo: str):
    """Validate the format of a key cipherdict, once deserialized from the "key_ciphertext" of a cipher layer.

    :raises SchemaValidationError: if the cipherdict is malformed
    :raises ValueError: if the key cipher algo is unknown"""
    if key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
        _validate_data_tree(data_tree=key_cipherdict, validation_schema=SHARED_SECRET_CIPHERDICT_SCHEMA)
    else:
        check_cipherdict_sanity(key_cipherdict, cipher_algo=key_cipher_algo)


def _load_and_check_key_cipherdict(
    key_ciphertext: bytes, key_cipher_algo: str, location: str, key_ciphertext_format: str
) -> dict:
    try:
        key_cipherdict = load_key_structure_bytes(key_ciphertext, key_ciphertext_format=key_ciphertext_format)
    except Exception as exc:  # Not only ValueError/TypeError, e.g. RecursionError for deeply nested data
        raise SchemaValidationError(
            "Unparseable %s key cipherdict at %s, in key ciphertext format %r (%s)"
            % (key_cipher_algo, location, key_ciphertext_format, exc)
        ) from None  # The faulty bytes may be huge
    try:
        check_key_cipherdict_sanity(key_cipherdict, key_cipher_algo=key_cipher_algo)
    except SchemaValidationError as exc:
        raise SchemaValidationError("Invalid %s key cipherdict at %s: %s" % (key_cipher_algo, location, exc)) from None
    return key_cipherdict


def _check_readable_key_cipherdicts(
    key_ciphertext: Optional[bytes],
    key_ciphertext_location: str,
    key_ciphertext_format: str,
    key_cipher_layers: list,
    key_cipher_layers_location,
):
    """Validate the key cipherdicts of a chain of key cipher layers which are readable without any key.

    These are the outermost cipherdict of the chain (unless key_ciphertext is None, i.e. it is encrypted by an
    outer layer), and recursively the outermost cipherdicts of the sub-chains, which protect the keys of symmetric
    layers and the shards of shared secrets. Inner cipherdicts are only revealed by decryption.

    Shard chains are in the format of the enclosing chain, whereas the key ciphertext of a symmetric layer has its
    own format field.
    """
    for key_cipher_layer_index, key_cipher_layer in enumerate(key_cipher_layers):
        location = "%s/key_cipher_layers[%d]" % (key_cipher_layers_location, key_cipher_layer_index)
        key_cipher_algo = key_cipher_layer["key_cipher_algo"]

        key_cipherdict = None
        if key_ciphertext is not None and key_cipher_layer_index == len(key_cipher_layers) - 1:  # Outermost layer
            key_cipherdict = _load_and_check_key_cipherdict(
                key_ciphertext,
                key_cipher_algo=key_cipher_algo,
                location=key_ciphertext_location,
                key_ciphertext_format=key_ciphertext_format,
            )

        if key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
            key_shared_secret_shards = key_cipher_layer["key_shared_secret_shards"]
            if key_cipherdict is None:
                shard_ciphertexts = [None] * len(key_shared_secret_shards)  # Encrypted by outer layers
            else:
                shard_ciphertexts = key_cipherdict["shard_ciphertexts"]
                if len(shard_ciphertexts) != len(key_shared_secret_shards):
                    raise SchemaValidationError(
                        "Shared secret at %s has %d shard ciphertexts for %d configured shards"
                        % (key_ciphertext_location, len(shard_ciphertexts), len(key_shared_secret_shards))
                    )
            for shard_index, (shard_ciphertext, key_shared_secret_shard) in enumerate(
                zip(shard_ciphertexts, key_shared_secret_shards)
            ):
                _check_readable_key_cipherdicts(
                    key_ciphertext=shard_ciphertext,
                    key_ciphertext_location="%s/shard_ciphertexts[%d]" % (key_ciphertext_location, shard_index),
                    key_ciphertext_format=key_ciphertext_format,
                    key_cipher_layers=key_shared_secret_shard["key_cipher_layers"],
                    key_cipher_layers_location="%s/key_shared_secret_shards[%d]" % (location, shard_index),
                )

        elif key_cipher_algo in SUPPORTED_SYMMETRIC_KEY_ALGOS:  # Its own key is stored, protected by a sub-chain
            _check_readable_key_cipherdicts(
                key_ciphertext=key_cipher_layer["key_ciphertext"],
                key_ciphertext_location=location + "/key_ciphertext",
                key_ciphertext_format=get_key_ciphertext_format(key_cipher_layer),
                key_cipher_layers=key_cipher_layer["key_cipher_layers"],
                key_cipher_layers_location=location,
            )


# VALIDATION TOKENS: remember that a cryptoconf/cryptainer was validated, to avoid validating it again and again.

DEBUG_TOKEN_DIGEST_ENV_VAR = "WACRYPTOLIB_DEBUG_VALIDATED_TOKENS"  # If set to a non-empty value, tokens detect mutations


def _compute_tree_digest(node) -> bytes:
    """Digest of a data tree, only used by the debug guard against mutation of validated tokens.

    Bytes values are hashed directly (no repr() of a large ciphertext), and each node is prefixed by its type."""
    hasher = hashlib.blake2b(digest_size=16)

    def _walk(item):
        if isinstance(item, dict):
            hasher.update(b"{%d:" % len(item))
            for key, value in item.items():
                _walk(key)
                _walk(value)
        elif isinstance(item, (list, tuple)):
            hasher.update(b"[%d:" % len(item))
            for value in item:
                _walk(value)
        elif isinstance(item, bytes):
            hasher.update(b"b%d:" % len(item))
            hasher.update(item)
        else:
            hasher.update(("%s:%r;" % (type(item).__name__, item)).encode("utf8", "backslashreplace"))

    _walk(node)
    return hasher.digest()


class _ValidatedToken(dict):
    """A dict which was validated when this object was built, so that later steps needn't validate it again.

    This is NOT a frozen tree and is not tamper-proof: mutating it afterwards is a caller bug (set the environment
    variable WACRYPTOLIB_DEBUG_VALIDATED_TOKENS to detect it). The tag is dropped by copy(), deepcopy(), dict.copy(),
    pickling and JSON serialization, so reloaded or derived data is always validated again.
    """

    _debug_digest = None

    def __deepcopy__(self, memo):
        return copy.deepcopy(dict(self), memo)  # A plain dict, so that derived data never inherits the tag

    def __copy__(self):
        return dict(self)  # Shallow copies are derived data too, they must not inherit the tag

    def __reduce__(self):
        return (dict, (dict(self),))  # Unpickled data (caches, multiprocessing...) is reloaded data, so a plain dict

    def _seal(self):
        """Record the digest of the tree, if the debug guard is enabled"""
        if os.environ.get(DEBUG_TOKEN_DIGEST_ENV_VAR):
            self._debug_digest = _compute_tree_digest(self)
        return self

    def _assert_unchanged(self):
        if self._debug_digest is not None and _compute_tree_digest(self) != self._debug_digest:
            raise AssertionError("Validated %s was mutated after its validation" % type(self).__name__)


class ValidatedCryptoconf(_ValidatedToken):
    """Cryptoconf which was validated by ensure_validated_cryptoconf()"""


class ValidatedCryptainer(_ValidatedToken):
    """Cryptainer which was validated by ensure_validated_cryptainer(), or produced by a trusted encryption.

    :param inline_payload_checked: whether its payload ciphertext was required to be inline bytes (strict validation)
    :param unfinished_tolerated: whether unfinished cryptainers were tolerated by a strict validation
    """

    def __init__(
        self, *args, inline_payload_checked=False, unfinished_tolerated=False, **kwargs
    ):  # No-arg call is needed by python-schema
        super().__init__(*args, **kwargs)
        self.inline_payload_checked = inline_payload_checked
        self.unfinished_tolerated = unfinished_tolerated


def ensure_validated_cryptoconf(cryptoconf: dict) -> ValidatedCryptoconf:
    """Validate a cryptoconf, unless it is already a ValidatedCryptoconf, and return a validated snapshot of it.

    Later modifications of the input dict don't affect the returned token.
    The result is NOT tamper-proof, and must not be mutated.
    """
    if isinstance(cryptoconf, ValidatedCryptoconf):
        cryptoconf._assert_unchanged()
        return cryptoconf
    check_cryptoconf_sanity(cryptoconf)
    return ValidatedCryptoconf(copy.deepcopy(cryptoconf))._seal()


def ensure_validated_cryptainer(
    cryptainer: dict, require_inline_payload=True, allow_unfinished=False
) -> ValidatedCryptainer:
    """Validate a cryptainer, unless it is already a ValidatedCryptainer of sufficient strictness,
    and return a validated snapshot of it.

    A strictly validated cryptainer (inline payload ciphertext) satisfies lenient requirements, but a leniently
    validated one is validated again if a strict check is requested.
    The result is NOT tamper-proof, and must not be mutated.

    :param require_inline_payload: see check_cryptainer_sanity()
    :param allow_unfinished: see check_cryptainer_sanity()
    """
    if isinstance(cryptainer, ValidatedCryptainer) and (
        not require_inline_payload
        or (cryptainer.inline_payload_checked and (allow_unfinished or not cryptainer.unfinished_tolerated))
    ):
        cryptainer._assert_unchanged()
        return cryptainer
    check_cryptainer_sanity(
        cryptainer, require_inline_payload=require_inline_payload, allow_unfinished=allow_unfinished
    )
    return ValidatedCryptainer(
        copy.deepcopy(cryptainer),
        inline_payload_checked=require_inline_payload,
        unfinished_tolerated=require_inline_payload and allow_unfinished,
    )._seal()
