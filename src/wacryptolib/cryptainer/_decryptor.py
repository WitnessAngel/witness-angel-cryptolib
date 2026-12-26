# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import contextlib
import logging
from pprint import pformat
from typing import Iterator, Optional, Callable
import uuid

from jsonrpc_requests import JSONRPCError
from schema import Schema, Or, And

from wacryptolib.cipher import decrypt_bytestring, SUPPORTED_CIPHER_ALGOS, _decrypt_unfinished_payload_ciphertext, \
    AUTHENTICATED_CIPHER_ALGOS
from wacryptolib.cryptainer import CryptainerBase, CRYPTAINER_STATES, CRYPTAINER_TRUSTEE_TYPES, logger, SHARED_SECRET_ALGO_MARKER, get_trustee_id, \
    get_trustee_proxy, _validate_data_tree, _get_cryptainer_inline_ciphertext_value, get_payload_ciphertext_signatures, \
    ensure_validated_cryptainer, check_key_cipherdict_sanity, get_key_ciphertext_format, load_key_structure_bytes, \
    get_revelation_request_data
from wacryptolib.cryptainer._validation import KEY_STRUCT_SCHEMA, SHARED_SECRET_SHARD_SCHEMA
from wacryptolib.exceptions import KeyDoesNotExist, KeyLoadingError, DecryptionError, DecryptionIntegrityError, \
    KeystoreDoesNotExist, SignatureVerificationError, SchemaValidationError, FunctionalError, AuthorizationError
from wacryptolib.jsonrpc_client import JsonRpcProxy, status_slugs_response_error_handler
from wacryptolib.keygen import load_asymmetric_key_from_pem_bytestring, SUPPORTED_SYMMETRIC_KEY_ALGOS, \
    SUPPORTED_ASYMMETRIC_KEY_ALGOS, check_symkey_dict_sanity
from wacryptolib.shared_secret import recombine_secret_from_shards
from wacryptolib.signature import verify_message_signature
from wacryptolib.utilities import DocumentFormat, dump_to_json_bytes
from wacryptolib.hash import hash_message
from wacryptolib.exceptions import AlgorithmNotSupported, TooManyPassphrasesError
from wacryptolib.trustee import UnlockedKeyCache


def _load_untrusted_document_bytes(
    data: bytes, document_format: str, description: str, sanity_check: Optional[Callable] = None
):
    """Deserialize document bytes found during decryption (thus maybe corrupted or forged), strictly in the given
    format ("json" or "cbor", never inferred from the bytes), raising DecryptionError if they are malformed, or if
    they fail the sanity_check() callable (which may raise SchemaValidationError).

    These bytes are often revealed by decryption (key structs, symkeys, shards, inner cipherdicts), so the error has
    a fixed message, giving only the description, the error class or the type and size of the value, and it is
    raised outside the handler, so that it has neither cause nor context: parser and schema messages quote the
    values, which would put key bytes into operation reports, logs and CLI outputs."""
    error_message = None
    try:
        data_tree = load_key_structure_bytes(data, key_ciphertext_format=document_format)
    except Exception as exc:  # Not only ValueError/TypeError, e.g. RecursionError for deeply nested data
        error_message = "Unparseable %s, in format %r (%s, %d bytes)" % (
            description, document_format, type(exc).__name__, len(data)
        )
    if error_message is None and sanity_check is not None:
        try:
            sanity_check(data_tree)
        except SchemaValidationError:  # E.g. missing or wrongly typed fields
            error_message = "Invalid %s (got %s)" % (description, _describe_value_shape(data_tree))
    if error_message is not None:
        raise DecryptionError(error_message)  # Outside the handlers: no chained exception holding the data
    return data_tree


def _describe_value_shape(value) -> str:
    """Describe a value by its type and its size only, never by its content (which may be key material)."""
    type_name = type(value).__name__
    try:
        return "%s of length %d" % (type_name, len(value))
    except TypeError:  # E.g. an integer
        return type_name


# Errors of a trustee which only lose the cryptainer branches relying on it (e.g. an unreachable or failing server, a
# missing or unreadable keystore), rather than aborting the whole decryption, since the trustee identity comes from the
# unauthenticated cryptainer, so a tampered one could otherwise make any cryptainer undecryptable by the tooling.
_LOCAL_TRUSTEE_FAILURE_ERRORS = (FunctionalError, JSONRPCError, OSError, ValueError)


def _get_trustee_failure_errors(trustee: dict) -> tuple:
    """Return the exception classes which mean that a trustee failed, without aborting the decryption."""
    if trustee.get("trustee_type") == CRYPTAINER_TRUSTEE_TYPES.JSONRPC_API_TRUSTEE:
        # Error responses are re-raised client-side as any builtin exception class, or as Exception, the fallback
        # class of jsonrpc_client.exception_mapper, when their status slugs are unknown
        return (Exception,)
    return _LOCAL_TRUSTEE_FAILURE_ERRORS


# What the decryptor reads in the revelation requests returned by a gateway, which is not trusted to return well-formed
# answers (other fields are ignored); symkey decryptions are checked once they are known to be DECRYPTED ones of the
# cryptainer, since the others may lack their response data
_GATEWAY_REVELATION_REQUEST_SCHEMA = Schema(
    {
        "revelation_request_status": str,
        "revelation_response_keychain_uid": uuid.UUID,
        "revelation_response_key_algo": Or(*SUPPORTED_ASYMMETRIC_KEY_ALGOS),
        "symkey_decryption_requests": [
            Schema({"cryptainer_uid": uuid.UUID, "symkey_decryption_status": str}, ignore_extra_keys=True)
        ],
    },
    ignore_extra_keys=True,
)
_GATEWAY_DECRYPTED_SYMKEY_DECRYPTION_SCHEMA = Schema(
    {"symkey_decryption_request_data": bytes, "symkey_decryption_response_data": bytes}, ignore_extra_keys=True
)


def _check_key_struct_sanity(key_struct):
    _validate_data_tree(data_tree=key_struct, validation_schema=KEY_STRUCT_SCHEMA)


def _get_comparable_metadata_bytes(cryptainer_metadata) -> Optional[bytes]:
    """Return the canonical (sorted keys) Extended JSON of cryptainer metadata, so that copies read from different
    document formats compare equal, NaN floats included (unlike with "=="), or None if it can't be serialized."""
    try:
        return dump_to_json_bytes(cryptainer_metadata)
    except (TypeError, ValueError):  # E.g. a naive datetime put into an in-memory cryptainer
        return None


def _check_key_struct_metadata(
    key_struct: dict, cryptainer_metadata: Optional[dict], key_cipher_algo: str, operation_report: "OperationReport"
):
    """Report an error if the cleartext metadata of the cryptainer differs from the copy that the encryptor put into
    this decrypted key struct. The root metadata is authenticated by nothing, whereas the key struct copy is
    protected by the asymmetric key cipher (except against chunk splicing for RSA_OAEP, and against a whole new
    cryptainer forged with the trustees' public keys)."""
    key_struct_metadata_bytes = _get_comparable_metadata_bytes(key_struct["cryptainer_metadata"])
    if key_struct_metadata_bytes is None or key_struct_metadata_bytes != _get_comparable_metadata_bytes(
        cryptainer_metadata
    ):
        operation_report.add_entry(
            entry_type=DecryptionErrorType.METADATA_INTEGRITY_ERROR,
            entry_message="Cryptainer metadata differs from the copy stored in the key struct decrypted with %s, "
            "so it may have been tampered with" % key_cipher_algo,
            entry_criticity=DecryptionErrorCriticity.ERROR,
        )


def _load_key_cipherdict(key_ciphertext: bytes, key_cipher_algo: str, key_ciphertext_format: str) -> dict:
    """Deserialize and validate the cipherdict of a key cipher layer, raising DecryptionError if it is malformed.

    Readable cipherdicts were already validated along with the cryptainer, but inner ones are only revealed by
    decryption, so they may be corrupted or forged."""
    return _load_untrusted_document_bytes(
        key_ciphertext,
        document_format=key_ciphertext_format,
        description="%s key cipherdict" % key_cipher_algo,
        sanity_check=lambda key_cipherdict: check_key_cipherdict_sanity(key_cipherdict, key_cipher_algo),
    )


class DecryptionErrorType:  # FIXME RENAME THIS
    INFORMATION = "INFORMATION"
    SIGNATURE_ERROR = "SIGNATURE_ERROR"
    SYMMETRIC_DECRYPTION_ERROR = "SYMMETRIC_DECRYPTION_ERROR"
    ASYMMETRIC_DECRYPTION_ERROR = "ASYMMETRIC_DECRYPTION_ERROR"
    METADATA_INTEGRITY_ERROR = "METADATA_INTEGRITY_ERROR"  # Cleartext metadata not matching a decrypted key struct
    FLIGHTBOX_FILE_ERROR = "FLIGHTBOX_FILE_ERROR"  # Finding of the loading of a flightbox file (damage, inconsistency)


class DecryptionErrorCriticity:  # FIXME rename that
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"  # Potentially non-fatal error
    CRITICAL = "CRITICAL"  # Fatal error


# Message of the ERROR entry which starts the report of the decryption of an unfinished cryptainer
UNFINISHED_CRYPTAINER_ENTRY_MESSAGE = (
    "Cryptainer is unfinished (state STARTED, e.g. an interrupted recording): the decrypted payload is NOT "
    "authenticated (no MAC tags, digests nor signatures, so its alteration can't be detected), and its end may be "
    "missing or damaged"
)

# Message of the WARNING entry added when a decrypted payload went through no authenticated (AEAD) payload cipher
# layer and no signature was verified, e.g. for an AES_CBC-only cryptainer without signatures
UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE = (
    "Decrypted payload is NOT authenticated: no payload cipher layer has an authentication tag (AES_EAX or "
    "CHACHA20_POLY1305) and no signature was verified, so its alteration can't be detected"
)


OPERATION_REPORT_ENTRY_SCHEMA = Schema(
    {
        "entry_type": Or(
            DecryptionErrorType.INFORMATION,
            DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
            DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
            DecryptionErrorType.SIGNATURE_ERROR,
            DecryptionErrorType.METADATA_INTEGRITY_ERROR,
            DecryptionErrorType.FLIGHTBOX_FILE_ERROR,
        ),
        "entry_criticity": Or(
            DecryptionErrorCriticity.INFO,
            DecryptionErrorCriticity.ERROR,
            DecryptionErrorCriticity.WARNING,
            DecryptionErrorCriticity.CRITICAL,
        ),
        "entry_message": And(str, len),
        "entry_exception": Or(Exception, None),
        "entry_nesting": And(int, lambda x: x >= 0),
    }
)


def _strip_exception_tracebacks(exception: BaseException):
    """Drop the tracebacks of an exception and of its chained exceptions, since their frames would keep alive all the
    local variables of the decryption call stack (e.g. payload ciphertexts), as long as the exception is stored."""
    pending_exceptions = [exception]
    seen_exception_ids = set()
    while pending_exceptions:
        current_exception = pending_exceptions.pop()
        if current_exception is None or id(current_exception) in seen_exception_ids:
            continue
        seen_exception_ids.add(id(current_exception))
        current_exception.__traceback__ = None
        pending_exceptions.extend((current_exception.__cause__, current_exception.__context__))


class OperationReport:
    """
    Wrapper around a list of operation info/error entries with different levels of imbrication.
    """

    def __init__(self):
        self._current_nesting = 0
        self._entries = []

    def __len__(self):
        return len(self._entries)

    @contextlib.contextmanager
    def operation_section(self, section_message):
        """Add an INFO message and add an extra level to entries in the with... keyword"""
        self.add_information(section_message)
        self._current_nesting += 1  # NOw only we raise the
        try:
            yield
        finally:
            self._current_nesting -= 1

    def add_entry(
        self,
        entry_type: str,
        entry_message: str,
        entry_criticity=DecryptionErrorCriticity.WARNING,
        entry_exception=None,
    ):
        # We immediately forward entry to standard logging too, but always in DEBUG level!
        if entry_exception:
            logger.debug("%s report entry: %s (%r)", entry_type, entry_message, entry_exception)
            _strip_exception_tracebacks(entry_exception)  # Reports may be kept long after the decryption
        else:
            logger.debug("%s report entry: %s", entry_type, entry_message)

        error_entry = {
            "entry_type": entry_type,
            "entry_criticity": entry_criticity,
            "entry_message": entry_message,
            "entry_exception": entry_exception,
            "entry_nesting": self._current_nesting,
        }

        if __debug__:  # Sanity check
            from wacryptolib.cryptainer import _validate_data_tree  # LAZY import!
            _validate_data_tree(data_tree=error_entry, validation_schema=OPERATION_REPORT_ENTRY_SCHEMA)

        self._entries.append(error_entry)

    def add_information(self, entry_message):
        self.add_entry(
            entry_type=DecryptionErrorType.INFORMATION,
            entry_message=entry_message,
            entry_criticity=DecryptionErrorCriticity.INFO,
        )

    def add_entries_of_report(self, other_report: "OperationReport"):
        """Append the entries of another report, as they are (with their nesting levels)."""
        self._entries.extend(other_report.get_all_entries())

    def get_all_entries(self):
        return self._entries[:]  # COPY

    def get_error_entries(self):
        return [x for x in self._entries if x["entry_criticity"] != DecryptionErrorCriticity.INFO]

    def get_error_count(self):
        return len(self.get_error_entries())

    def has_errors(self):
        """Returns True iff report contains warnings/erros"""
        return bool(self.get_error_count())

    def format_entries(self):  # FIXME improve that
        return pformat(self._entries)


class CryptainerDecryptor(CryptainerBase):
    """
    THIS CLASS IS PRIVATE API

    Contains every method used to read and decrypt a cryptainer, IN MEMORY.
    """

    def extract_cryptainer_metadata(self, cryptainer: dict) -> Optional[dict]:
        assert isinstance(cryptainer, dict), type(cryptainer)
        return cryptainer["cryptainer_metadata"]

    def _decrypt_with_local_private_key(
        self, cipherdict: dict, keychain_uid: uuid.UUID, cipher_algo: str, operation_report: OperationReport
    ):
        # TODO USE TrusteeApi() with local keystore then decrypt_with_private_key() function, instead ???
        keystore = self._keystore_pool.get_local_keyfactory()
        key_struct_bytes = None  # Returns "None" when unable to decrypt with the answer key

        try:
            private_key_pem = keystore.get_private_key(keychain_uid=keychain_uid, key_algo=cipher_algo)
        except KeyDoesNotExist as exc:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                entry_message="Private key of revelation response not found (%s/%s)" % (cipher_algo, keychain_uid),
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_exception=exc,
            )
            return key_struct_bytes

        try:
            private_key = load_asymmetric_key_from_pem_bytestring(key_pem=private_key_pem, key_algo=cipher_algo)

        except KeyLoadingError as exc:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                entry_message="Failed loading revelation response key of from pem bytestring (%s)" % cipher_algo,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_exception=exc,
            )

            return key_struct_bytes

        try:
            key_struct_bytes = decrypt_bytestring(
                cipherdict=cipherdict, cipher_algo=cipher_algo, key_dict=dict(key=private_key)
            )
        except DecryptionError as exc:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                entry_message="Failed decryption of remote symkey/shard %s (%s) " % (cipher_algo, exc),
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_exception=exc,
            )

        return key_struct_bytes

    def _unwrap_predecrypted_symkeys(self, successful_symkey_decryptions, operation_report: OperationReport):
        """Decrypt revelation responses with the local response keys, and return a dict mapping each revelation
        request data to the list of key struct bytes received for it, in order.

        Key structs are only parsed at lookup time, since their format is the one of the key ciphertext chain."""
        predecrypted_symkey_mapper = {}

        for symkey_decryption in successful_symkey_decryptions:
            keychain_uid = symkey_decryption["revelation_request"]["revelation_response_keychain_uid"]
            cipher_algo = symkey_decryption["revelation_request"]["revelation_response_key_algo"]

            request_data = symkey_decryption["symkey_decryption_request_data"]

            try:  # Revelation responses are always Extended JSON, like requests
                cipherdict = _load_untrusted_document_bytes(
                    symkey_decryption["symkey_decryption_response_data"],
                    document_format=DocumentFormat.JSON,
                    description="remote symkey/shard cipherdict",
                )
            except DecryptionError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Malformed remote symkey/shard cipherdict",
                    entry_criticity=DecryptionErrorCriticity.ERROR,
                    entry_exception=exc,
                )
                continue

            key_struct_bytes = self._decrypt_with_local_private_key(
                cipherdict=cipherdict,
                keychain_uid=keychain_uid,
                cipher_algo=cipher_algo,
                operation_report=operation_report,
            )

            if key_struct_bytes:
                predecrypted_symkey_mapper.setdefault(request_data, []).append(key_struct_bytes)

        return predecrypted_symkey_mapper

    def _get_single_gateway_revelation_request_list(
        self, gateway_url: str, revelation_requestor_uid: uuid.UUID, operation_report: OperationReport
    ):
        assert gateway_url and revelation_requestor_uid  # By construction

        gateway_revelation_request_list = []

        gateway_proxy = JsonRpcProxy(url=gateway_url, response_error_handler=status_slugs_response_error_handler)
        try:
            gateway_revelation_request_list = gateway_proxy.list_requestor_revelation_requests(
                revelation_requestor_uid=revelation_requestor_uid
            )
        except Exception as exc:  # Error responses are re-raised as any builtin exception class, see jsonrpc_client
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                entry_message="Unable to reach remote server %s" % gateway_url,
                entry_exception=exc,
            )
            return gateway_revelation_request_list

        if not isinstance(gateway_revelation_request_list, list):
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                entry_message="Malformed revelation request list from remote server %s (got %s)"
                % (gateway_url, type(gateway_revelation_request_list).__name__),
                entry_criticity=DecryptionErrorCriticity.ERROR,
            )
            return []

        valid_revelation_requests = []
        for revelation_request in gateway_revelation_request_list:
            try:
                _validate_data_tree(revelation_request, _GATEWAY_REVELATION_REQUEST_SCHEMA)
            except SchemaValidationError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Malformed revelation request from remote server %s, ignored" % gateway_url,
                    entry_criticity=DecryptionErrorCriticity.ERROR,
                    entry_exception=exc,
                )
                continue
            valid_revelation_requests.append(revelation_request)
        return valid_revelation_requests

    def _get_multiple_gateway_revelation_request_list(
        self, gateway_urls: list, revelation_requestor_uid: uuid.UUID, operation_report: OperationReport
    ):
        assert gateway_urls and revelation_requestor_uid  # By construction

        multiple_gateway_revelation_request_list = []
        for gateway_url in gateway_urls:
            gateway_revelation_request_list = self._get_single_gateway_revelation_request_list(
                gateway_url, revelation_requestor_uid, operation_report=operation_report
            )
            multiple_gateway_revelation_request_list.extend(gateway_revelation_request_list)

        return multiple_gateway_revelation_request_list

    def _get_successful_symkey_decryptions(
        self,
        cryptainer: dict,
        gateway_urls: list,
        revelation_requestor_uid: uuid.UUID,
        operation_report: OperationReport,
    ) -> list:
        ACCEPTED = "ACCEPTED"
        REJECTED = "REJECTED"  # USE LATER

        multiple_gateway_revelation_request_list = self._get_multiple_gateway_revelation_request_list(
            gateway_urls, revelation_requestor_uid, operation_report=operation_report
        )

        successful_symkey_decryptions = []

        if multiple_gateway_revelation_request_list:
            for revelation_request in multiple_gateway_revelation_request_list:
                revelation_request_per_symkey = {
                    key: value for key, value in revelation_request.items() if key != "symkey_decryption_requests"
                }

                # Allow not to verify all decryption requests
                if revelation_request["revelation_request_status"] == ACCEPTED:
                    for symkey_decryption in revelation_request["symkey_decryption_requests"]:
                        if (
                            symkey_decryption["cryptainer_uid"] == cryptainer["cryptainer_uid"]
                            and symkey_decryption["symkey_decryption_status"] == "DECRYPTED"
                        ):
                            try:
                                _validate_data_tree(symkey_decryption, _GATEWAY_DECRYPTED_SYMKEY_DECRYPTION_SCHEMA)
                            except SchemaValidationError as exc:
                                operation_report.add_entry(
                                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                                    entry_message="Malformed symkey decryption in a revelation request, ignored",
                                    entry_criticity=DecryptionErrorCriticity.ERROR,
                                    entry_exception=exc,
                                )
                                continue
                            symkey_decryption_accepted_for_cryptainer = dict(
                                symkey_decryption.items()
                            )  # FIXME use .copy()
                            symkey_decryption_accepted_for_cryptainer[
                                "revelation_request"
                            ] = revelation_request_per_symkey
                            successful_symkey_decryptions.append(symkey_decryption_accepted_for_cryptainer)

        # FIXME add info/warning for rejected requests???

        return successful_symkey_decryptions

    def decrypt_payload(  # FIXME test the cases with gateway_urls or revelation_requestor_uid empty
        self,
        cryptainer: dict,
        verify_integrity_tags: bool = True,
        gateway_urls: Optional[list] = None,
        revelation_requestor_uid: Optional[uuid.UUID] = None,
        operation_report: Optional[OperationReport] = None,
        allow_unfinished: bool = False,
        expected_signers: Optional[list] = None,
    ) -> tuple:
        """
        Loop through cryptainer layers, to decipher payload with the right algorithms.

        Decryption was successful if and only if plaintext returned is not None

        :param cryptainer: dictionary previously built with CryptainerEncryptor method
        :param verify_integrity_tags: whether to check MAC tags of the ciphertext
        :param operation_report: report to which entries are added (e.g. after the findings of the loading of a
            flightbox file), else a new one is created
        :param allow_unfinished: if True, an unfinished cryptainer (state STARTED, e.g. the savegame of an interrupted
            recording) is decrypted on a best-effort basis: its layers without MAC tags are decrypted without
            integrity check (AES_CBC ones on whole blocks, without unpadding), signatures are not checked since they
            don't exist yet, and the report starts with an ERROR entry (UNFINISHED_CRYPTAINER_ENTRY_MESSAGE), since
            the payload is unauthenticated and possibly truncated. Else such a cryptainer is refused.
        :param expected_signers: optional list of trustee dicts (e.g. `{"trustee_type": "authenticator",
            "keystore_uid": ...}`, or LOCAL_KEYFACTORY_TRUSTEE_MARKER), whose signatures (over the plaintext or a
            ciphertext) are required: since the signature confs come from the unauthenticated cryptainer, anyone can
            strip them or sign with their own key. An expected signer without any verified signature gives an ERROR
            entry, and a signature by another trustee a WARNING entry. Not checked for unfinished cryptainers.

        Failed signature checks give ERROR entries; a decrypted payload which went through no AEAD payload cipher
        layer (with MAC tags verified) and has no verified signature gives a WARNING entry
        (UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE).

        Each passphrase-protected private key of a local keyfactory or authenticator trustee is unlocked at most once
        per call, whatever the number of key ciphertexts relying on it, and the unlocked keys are dropped when the
        call returns or raises.

        :return: deciphered plaintext and operation report
        :raises SchemaValidationError: if the cryptainer structure is invalid (e.g. empty cipher layers)
        """
        unlocked_key_caches = {}  # Trustee id -> UnlockedKeyCache, for this call only
        try:
            return self._decrypt_payload(
                cryptainer,
                verify_integrity_tags=verify_integrity_tags,
                gateway_urls=gateway_urls,
                revelation_requestor_uid=revelation_requestor_uid,
                operation_report=operation_report,
                allow_unfinished=allow_unfinished,
                expected_signers=expected_signers,
                unlocked_key_caches=unlocked_key_caches,
            )
        finally:
            # Cleared, not only dropped: the frames of a propagated exception keep their local variables alive
            for unlocked_key_cache in unlocked_key_caches.values():
                unlocked_key_cache.clear()
            unlocked_key_caches.clear()

    def _decrypt_payload(
        self,
        cryptainer: dict,
        *,
        verify_integrity_tags: bool,
        gateway_urls: Optional[list],
        revelation_requestor_uid: Optional[uuid.UUID],
        operation_report: Optional[OperationReport],
        allow_unfinished: bool,
        expected_signers: Optional[list],
        unlocked_key_caches: dict,
    ) -> tuple:
        # Validate the WHOLE structure upfront (including shards that decryption might never walk), before any
        # network or private key operation. E.g. without this, an empty payload_cipher_layers list would make the
        # inline "ciphertext" be returned as plaintext. Note that this checks structure, NOT authenticity: ciphertext
        # signatures are only reported, so anyone with trustee public keys can still build a valid-looking cryptainer.
        if (
            not allow_unfinished
            and isinstance(cryptainer, dict)
            and cryptainer.get("cryptainer_state") == CRYPTAINER_STATES.STARTED
            and any(
                isinstance(layer, dict) and layer.get("payload_macs", {}) is None
                for layer in (cryptainer.get("payload_cipher_layers") or ())
            )
        ):
            raise SchemaValidationError(
                "Cryptainer is unfinished (state STARTED, without payload MACs, e.g. an interrupted recording), "
                "use allow_unfinished=True for a best-effort decryption of its unauthenticated payload"
            )
        cryptainer = ensure_validated_cryptainer(cryptainer, allow_unfinished=allow_unfinished)
        is_unfinished = allow_unfinished and cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED
        expected_signer_ids = None
        if expected_signers is not None:
            expected_signer_ids = {get_trustee_id(trustee_conf) for trustee_conf in expected_signers}
        signature_results = []  # Pairs (signer trustee id, whether its signature was verified)

        predecrypted_symkey_mapper = None
        if operation_report is None:
            operation_report = OperationReport()

        if is_unfinished:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message=UNFINISHED_CRYPTAINER_ENTRY_MESSAGE,
            )

        if revelation_requestor_uid and gateway_urls:
            successful_symkey_decryptions = self._get_successful_symkey_decryptions(
                cryptainer=cryptainer,
                gateway_urls=gateway_urls,
                revelation_requestor_uid=revelation_requestor_uid,
                operation_report=operation_report,
            )

            predecrypted_symkey_mapper = self._unwrap_predecrypted_symkeys(
                successful_symkey_decryptions=successful_symkey_decryptions, operation_report=operation_report
            )
            operation_report.add_information(
                "Performed retrieval of remotely predecrypted symkeys: %d found" % len(predecrypted_symkey_mapper)
            )
        else:
            operation_report.add_information(
                "Skipping retrieval of remotely predecrypted symkeys (requires requestor-uid and gateway urls)"
            )

        cryptainer_uid = cryptainer["cryptainer_uid"]
        del cryptainer_uid  # Might be used for logging etc, later...

        default_keychain_uid = cryptainer["keychain_uid"]

        cryptainer_metadata = cryptainer["cryptainer_metadata"]

        payload_current = _get_cryptainer_inline_ciphertext_value(cryptainer)

        # Non-emptiness of this was checked by validator, but a validated token may have been mutated since (a caller
        # bug which is not detected by default), and no layer would return the ciphertext as plaintext: check it again
        payload_cipher_layer_count = len(cryptainer["payload_cipher_layers"])
        if not payload_cipher_layer_count:
            raise SchemaValidationError("Cryptainer has no payload cipher layers")

        for payload_cipher_layer_idx, payload_cipher_layer in enumerate(
            reversed(cryptainer["payload_cipher_layers"]), start=1
        ):
            with operation_report.operation_section(
                "Starting decryption of payload cipher layer %d/%d (algo: %s)"
                % (payload_cipher_layer_idx, payload_cipher_layer_count, payload_cipher_layer["payload_cipher_algo"])
            ):
                payload_current = self._decrypt_single_payload_cipher_layer(
                    payload_ciphertext=payload_current,
                    payload_cipher_layer=payload_cipher_layer,
                    verify_integrity_tags=verify_integrity_tags,
                    default_keychain_uid=default_keychain_uid,
                    cryptainer_metadata=cryptainer_metadata,
                    operation_report=operation_report,
                    predecrypted_symkey_mapper=predecrypted_symkey_mapper,
                    is_unfinished=is_unfinished,
                    signature_results=signature_results,
                    unlocked_key_caches=unlocked_key_caches,
                )
                if payload_current is None:
                    """TODO PUT BACK LATER
                    operation_report.add_entry(
                        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                        entry_criticity=DecryptionErrorCriticity.CRITICAL,
                        entry_message="Payload cipher layer decryption failed, aborting decryption of cryptainer",
                    )
                    """
                    break

        if payload_current is not None and not is_unfinished:  # Unfinished cryptainers have no signature values
            for signature_conf in cryptainer.get("payload_plaintext_signatures", ()):
                self._verify_payload_signature(  # Should NOT raise for now, just report errors!
                    default_keychain_uid=default_keychain_uid,
                    payload=payload_current,
                    cryptoconf=signature_conf,
                    operation_report=operation_report,
                    signature_results=signature_results,
                )
            self._report_payload_authenticity(
                cryptainer,
                verify_integrity_tags=verify_integrity_tags,
                signature_results=signature_results,
                expected_signer_ids=expected_signer_ids,
                operation_report=operation_report,
            )

        return payload_current, operation_report

    @staticmethod
    def _report_payload_authenticity(
        cryptainer: dict,
        verify_integrity_tags: bool,
        signature_results: list,
        expected_signer_ids: Optional[set],
        operation_report: OperationReport,
    ):
        """Report a successfully decrypted payload that nothing authenticates, and missing or unexpected signers."""
        verified_signer_ids = {signer_id for (signer_id, is_verified) in signature_results if is_verified}
        has_authenticated_layer = verify_integrity_tags and any(
            payload_cipher_layer["payload_cipher_algo"] in AUTHENTICATED_CIPHER_ALGOS
            for payload_cipher_layer in cryptainer["payload_cipher_layers"]
        )
        if not has_authenticated_layer and not verified_signer_ids:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.WARNING,
                entry_message=UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE,
            )

        if expected_signer_ids is None:
            return
        for signer_id in sorted(expected_signer_ids - verified_signer_ids):
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message="No verified signature by expected signer %s" % signer_id,
            )
        unexpected_signer_ids = {signer_id for (signer_id, _is_verified) in signature_results} - expected_signer_ids
        for signer_id in sorted(unexpected_signer_ids):
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.WARNING,
                entry_message="Signature by unexpected signer %s, not taken into account" % signer_id,
            )

    def _decrypt_single_payload_cipher_layer(
        self,
        payload_ciphertext: bytes,
        payload_cipher_layer: dict,
        verify_integrity_tags: bool,
        default_keychain_uid: uuid.UUID,
        cryptainer_metadata: Optional[dict],
        operation_report: OperationReport,
        predecrypted_symkey_mapper: Optional[dict],
        is_unfinished: bool = False,
        signature_results: Optional[list] = None,
        unlocked_key_caches: Optional[dict] = None,
    ) -> Optional[bytes]:
        assert isinstance(payload_ciphertext, bytes), type(payload_ciphertext)
        payload_cipher_algo = payload_cipher_layer["payload_cipher_algo"]

        # Unfinished cryptainers have no signature values
        for signature_conf in () if is_unfinished else get_payload_ciphertext_signatures(payload_cipher_layer):
            self._verify_payload_signature(  # Should NOT raise for now, just report errors!
                default_keychain_uid=default_keychain_uid,
                payload=payload_ciphertext,
                cryptoconf=signature_conf,
                operation_report=operation_report,
                signature_results=signature_results,
            )

        key_cipher_layers = payload_cipher_layer["key_cipher_layers"]
        operation_report.add_information(
            "Decrypting %s symmetric key through %d cipher layer(s)" % (payload_cipher_algo, len(key_cipher_layers))
        )

        key_ciphertext = payload_cipher_layer["key_ciphertext"]  # We start fully encrypted, and unravel it
        key_ciphertext_format = get_key_ciphertext_format(payload_cipher_layer)
        key_candidates = self._iter_decrypted_keys_through_multiple_layers(
            default_keychain_uid=default_keychain_uid,
            key_ciphertext=key_ciphertext,
            key_ciphertext_format=key_ciphertext_format,
            key_cipher_layers=key_cipher_layers,
            cryptainer_metadata=cryptainer_metadata,
            predecrypted_symkey_mapper=predecrypted_symkey_mapper,
            operation_report=operation_report,
            unlocked_key_caches=unlocked_key_caches,
        )

        payload_cleartext = None
        has_key_candidates = False
        # Usually a single candidate key; a wrong one (e.g. a predecrypted key) is detected by the MAC check or the
        # padding check, so that the next candidate is tried, if any
        for key_bytes in key_candidates:
            assert isinstance(key_bytes, bytes), type(key_bytes)
            has_key_candidates = True

            payload_macs = payload_cipher_layer["payload_macs"]  # None only for unfinished cryptainers
            try:
                symkey = _load_untrusted_document_bytes(
                    key_bytes,
                    document_format=key_ciphertext_format,
                    description="%s symkey" % payload_cipher_algo,
                    sanity_check=lambda key_dict: check_symkey_dict_sanity(key_dict, cipher_algo=payload_cipher_algo),
                )
                if payload_macs is None:
                    assert is_unfinished  # Else refused by validation
                    payload_cleartext, discarded_count = _decrypt_unfinished_payload_ciphertext(
                        payload_ciphertext, cipher_algo=payload_cipher_algo, key_dict=symkey
                    )
                    unfinished_message = (
                        "Integrity of %s payload cipher layer not verified (no MAC tag, unfinished cryptainer)"
                        % payload_cipher_algo
                    )
                    if payload_cipher_algo == "AES_CBC":
                        unfinished_message += (
                            ", %d trailing ciphertext byte(s) of an incomplete block discarded, and no padding removed "
                            "(the plaintext ends with padding bytes if the ciphertext was in fact complete)"
                            % discarded_count
                        )
                    operation_report.add_entry(
                        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                        entry_criticity=DecryptionErrorCriticity.WARNING,
                        entry_message=unfinished_message,
                    )
                else:
                    payload_cleartext = decrypt_bytestring(
                        cipherdict=dict(ciphertext=payload_ciphertext, **payload_macs),
                        key_dict=symkey,
                        cipher_algo=payload_cipher_algo,
                        verify_integrity_tags=verify_integrity_tags,
                    )
                assert isinstance(payload_cleartext, bytes), type(payload_cleartext)  # Now decrypted

            except DecryptionIntegrityError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                    entry_criticity=DecryptionErrorCriticity.ERROR,
                    entry_message="Failed decryption authentication %s (MAC check failed)" % payload_cipher_algo,
                    entry_exception=exc,
                )
                payload_cleartext = None

            except DecryptionError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                    entry_criticity=DecryptionErrorCriticity.ERROR,
                    entry_message="Failed symmetric decryption (%s)" % payload_cipher_algo,
                    entry_exception=exc,
                )
                payload_cleartext = None

            if payload_cleartext is not None:
                break

        if not has_key_candidates:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message="Failed symmetric decryption (%s)"
                % payload_cipher_algo,  # FIXME change this message to "aborted"? Or just skip this step?
                entry_exception=None,
            )

        return payload_cleartext  # Might be None

    def _iter_decrypted_keys_through_multiple_layers(
        self,
        default_keychain_uid: uuid.UUID,
        key_ciphertext: bytes,
        key_ciphertext_format: str,
        key_cipher_layers: list,
        cryptainer_metadata: Optional[dict],
        operation_report: OperationReport,
        predecrypted_symkey_mapper: Optional[dict] = None,
        unlocked_key_caches: Optional[dict] = None,
    ) -> Iterator[bytes]:
        """Yield the candidate decryptions of a key ciphertext through its key cipher layers, the last layer being
        undone first, as non-empty bytes.

        There is usually at most one candidate; there are more when an asymmetric layer has a predecrypted key (e.g.
        from a gateway), which may be wrong, and a trustee which may decrypt it too. Each candidate is only computed
        when the caller asks for it, typically because the previous one failed the next decryption step (MAC check,
        key or shard sanity check), so that a wrong predecrypted key doesn't prevent local decryption. Candidates are
        explored depth-first, with a stack of iterators rather than recursion over the layers of a same list."""
        layers = list(reversed(key_cipher_layers))
        if not layers:  # Refused by validation, but a validated cryptainer may have been mutated since
            if key_ciphertext:
                yield key_ciphertext
            return

        def _iter_layer_candidates(layer_index, layer_ciphertext):
            return self._iter_decrypted_keys_through_single_layer(
                default_keychain_uid=default_keychain_uid,
                key_ciphertext=layer_ciphertext,
                key_ciphertext_format=key_ciphertext_format,
                key_cipher_layer=layers[layer_index],
                cryptainer_metadata=cryptainer_metadata,
                predecrypted_symkey_mapper=predecrypted_symkey_mapper,
                operation_report=operation_report,
                unlocked_key_caches=unlocked_key_caches,
            )

        candidate_iterators = [_iter_layer_candidates(0, key_ciphertext)]
        while candidate_iterators:
            candidate = next(candidate_iterators[-1], None)
            if candidate is None:  # This layer has no (other) candidate, so the previous layer may give another one
                candidate_iterators.pop()
            elif len(candidate_iterators) == len(layers):
                yield candidate  # Fully decrypted version
            else:  # It would be too complicated to analyse further layers without a valid key ciphertext
                candidate_iterators.append(_iter_layer_candidates(len(candidate_iterators), candidate))

    def _iter_decrypted_keys_through_single_layer(
        self,
        default_keychain_uid: uuid.UUID,
        key_ciphertext: bytes,
        key_ciphertext_format: str,
        key_cipher_layer: dict,
        cryptainer_metadata: Optional[dict],
        operation_report: OperationReport,
        predecrypted_symkey_mapper: Optional[dict] = None,
        unlocked_key_caches: Optional[dict] = None,
    ) -> Iterator[bytes]:
        """
        Function called when decryption of a symmetric key is needed. Encryption may be made by shared secret or
        by a asymmetric algorithm.

        :param default_keychain_uid: default uuid for the set of encryption keys used
        :param key_ciphertext: encrypted symmetric key
        :param key_ciphertext_format: format of the structures serialized in this key ciphertext chain
        :param key_cipher_layer: part of the cryptainer related to this key encryption layer

        :return: iterator over the candidate deciphered symmetric keys, as non-empty bytes (see
            _iter_decrypted_keys_through_multiple_layers()); no operation section is left open while it is suspended
        """
        assert isinstance(key_ciphertext, bytes), type(key_ciphertext)

        key_cipher_algo = key_cipher_layer["key_cipher_algo"]
        is_symmetric_key_cipher_layer = key_cipher_algo in SUPPORTED_SYMMETRIC_KEY_ALGOS  # Else asymmetric or shared

        try:
            key_cipherdict = _load_key_cipherdict(
                key_ciphertext, key_cipher_algo=key_cipher_algo, key_ciphertext_format=key_ciphertext_format
            )
        except DecryptionError as exc:  # E.g. a forged ciphertext revealed by decryption, only this branch is lost
            operation_report.add_entry(
                entry_type=(
                    DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR
                    if is_symmetric_key_cipher_layer
                    else DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR  # Like the errors of shared secrets
                ),
                entry_message="Malformed key cipherdict for algorithm %s" % key_cipher_algo,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_exception=exc,
            )
            return

        if key_cipher_algo == SHARED_SECRET_ALGO_MARKER:
            key_bytes = self._decrypt_shared_secret_key(
                default_keychain_uid=default_keychain_uid,
                key_cipherdict=key_cipherdict,
                key_ciphertext_format=key_ciphertext_format,
                key_cipher_layer=key_cipher_layer,
                cryptainer_metadata=cryptainer_metadata,
                predecrypted_symkey_mapper=predecrypted_symkey_mapper,
                operation_report=operation_report,
                unlocked_key_caches=unlocked_key_caches,
            )
            if key_bytes:
                yield key_bytes

        elif is_symmetric_key_cipher_layer:
            assert key_cipher_algo in SUPPORTED_CIPHER_ALGOS, key_cipher_algo  # Not a SIGNATURE algo

            sub_symkey_ciphertext = key_cipher_layer["key_ciphertext"]
            sub_symkey_ciphertext_format = get_key_ciphertext_format(key_cipher_layer)  # This sub-chain has its own

            operation_report.add_information(
                "Decrypting %s symmetric key through %d cipher layer(s)"
                % (key_cipher_algo, len(key_cipher_layer["key_cipher_layers"]))
            )

            sub_symkey_candidates = self._iter_decrypted_keys_through_multiple_layers(
                default_keychain_uid=default_keychain_uid,
                key_ciphertext=sub_symkey_ciphertext,
                key_ciphertext_format=sub_symkey_ciphertext_format,
                key_cipher_layers=key_cipher_layer["key_cipher_layers"],
                cryptainer_metadata=cryptainer_metadata,
                predecrypted_symkey_mapper=predecrypted_symkey_mapper,
                operation_report=operation_report,
                unlocked_key_caches=unlocked_key_caches,
            )  # Recursive structure

            for sub_symkey_bytes in sub_symkey_candidates:
                try:
                    sub_symkey_dict = _load_untrusted_document_bytes(
                        sub_symkey_bytes,
                        document_format=sub_symkey_ciphertext_format,
                        description="%s symkey" % key_cipher_algo,
                        sanity_check=lambda key_dict: check_symkey_dict_sanity(key_dict, cipher_algo=key_cipher_algo),
                    )
                    key_bytes = decrypt_bytestring(
                        key_cipherdict, cipher_algo=key_cipher_algo, key_dict=sub_symkey_dict
                    )
                except DecryptionError as exc:
                    operation_report.add_entry(
                        entry_type=DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                        entry_message="Error decrypting key with symmetric algorithm %s" % key_cipher_algo,
                        entry_criticity=DecryptionErrorCriticity.ERROR,
                        entry_exception=exc,
                    )
                else:
                    if key_bytes:
                        yield key_bytes

        else:  # Using asymmetric algorithm
            assert key_cipher_algo in SUPPORTED_ASYMMETRIC_KEY_ALGOS
            assert key_cipher_algo in SUPPORTED_CIPHER_ALGOS, key_cipher_algo  # Not a SIGNATURE algo

            keychain_uid = key_cipher_layer.get("keychain_uid") or default_keychain_uid
            trustee = key_cipher_layer["key_cipher_trustee"]

            trustee_label = trustee["trustee_type"]
            if "keystore_owner" in trustee:
                trustee_label += " " + trustee["keystore_owner"]

            def _decrypt_with_trustee():
                return self._decrypt_with_asymmetric_cipher(
                    cipher_algo=key_cipher_algo,
                    keychain_uid=keychain_uid,
                    cipherdict=key_cipherdict,
                    trustee=trustee,
                    cryptainer_metadata=cryptainer_metadata,
                    operation_report=operation_report,
                    key_ciphertext_format=key_ciphertext_format,
                    unlocked_key_caches=unlocked_key_caches,
                )

            predecrypted_symkeys = (
                key_bytes
                for key_bytes in self._iter_predecrypted_symkeys(
                    key_ciphertext,
                    key_ciphertext_format=key_ciphertext_format,
                    key_cipher_algo=key_cipher_algo,
                    predecrypted_symkey_mapper=predecrypted_symkey_mapper,
                    operation_report=operation_report,
                    cryptainer_metadata=cryptainer_metadata,
                )
                if key_bytes
            )

            key_bytes = None
            with operation_report.operation_section(
                "Attempting to decrypt key with asymmetric algorithm %s (trustee: %s)"
                % (key_cipher_algo, trustee_label)
            ):
                predecrypted_symmetric_key = next(predecrypted_symkeys, None)
                if predecrypted_symmetric_key:
                    operation_report.add_information(
                        "Predecrypted symmetric key found (e.g. coming from remote trustee)"
                    )
                else:
                    operation_report.add_information(
                        "No predecrypted symmetric found (e.g. coming from remote trustee)"
                    )
                    key_bytes = _decrypt_with_trustee()

            # Yields happen outside operation sections, which would else stay open while the caller goes on
            if predecrypted_symmetric_key:
                yield predecrypted_symmetric_key
                # Resumed only if this key failed the next decryption step: it may be wrong (e.g. a gateway bug)
                for predecrypted_symmetric_key in predecrypted_symkeys:
                    operation_report.add_information(
                        "Previous predecrypted symmetric key unusable, trying another one (%s)" % key_cipher_algo
                    )
                    yield predecrypted_symmetric_key
                with operation_report.operation_section(
                    "Predecrypted symmetric key(s) unusable, attempting to decrypt key with asymmetric algorithm %s "
                    "(trustee: %s)" % (key_cipher_algo, trustee_label)
                ):
                    key_bytes = _decrypt_with_trustee()

            if key_bytes:
                yield key_bytes

    def _decrypt_shared_secret_key(
        self,
        default_keychain_uid: uuid.UUID,
        key_cipherdict: dict,
        key_ciphertext_format: str,
        key_cipher_layer: dict,
        cryptainer_metadata: Optional[dict],
        operation_report: OperationReport,
        predecrypted_symkey_mapper: Optional[dict],
        unlocked_key_caches: Optional[dict] = None,
    ) -> Optional[bytes]:
        """Decrypt enough shards of a shared secret layer, and recombine them. For each shard, candidate decryptions
        are tried until one is a valid shard (see _iter_decrypted_keys_through_multiple_layers())."""
        key_bytes = None
        decrypted_shards = []
        key_shared_secret_shards = key_cipher_layer["key_shared_secret_shards"]
        key_shared_secret_threshold = key_cipher_layer["key_shared_secret_threshold"]

        shard_ciphertexts = key_cipherdict["shard_ciphertexts"]

        # The cryptainer validation only checked the shard count of readable cipherdicts, not of those revealed by
        # the decryption of outer layers, and zip() would pair ciphertexts with wrong confs, or drop some
        if len(shard_ciphertexts) != len(key_shared_secret_shards):
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,  # Like the other shared secret errors
                entry_message="Shared secret has %d shard ciphertexts for %d configured shards"
                % (len(shard_ciphertexts), len(key_shared_secret_shards)),
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_exception=None,
            )
            return None

        with operation_report.operation_section(
            "Deciphering %d shards of shared secret (threshold: %d)"
            % (len(shard_ciphertexts), key_shared_secret_threshold)
        ):
            for shard_idx, (shard_ciphertext, key_shared_secret_shard_conf) in enumerate(
                zip(shard_ciphertexts, key_shared_secret_shards), start=1
            ):
                operation_report.add_information(
                    "Decrypting shard #%d through %d cipher layer(s)"
                    % (shard_idx, len(key_shared_secret_shard_conf["key_cipher_layers"]))
                )

                shard_candidates = self._iter_decrypted_keys_through_multiple_layers(
                    default_keychain_uid=default_keychain_uid,
                    key_ciphertext=shard_ciphertext,
                    key_ciphertext_format=key_ciphertext_format,  # Shard chains belong to the enclosing chain
                    key_cipher_layers=key_shared_secret_shard_conf["key_cipher_layers"],
                    cryptainer_metadata=cryptainer_metadata,
                    predecrypted_symkey_mapper=predecrypted_symkey_mapper,
                    operation_report=operation_report,
                    unlocked_key_caches=unlocked_key_caches,
                )  # Recursive structure
                has_shard_candidates = False
                for shard_bytes in shard_candidates:
                    has_shard_candidates = True
                    try:  # The tuple (idx, payload) of each shard was serialized to become encryptable
                        shard = _load_untrusted_document_bytes(
                            shard_bytes,
                            document_format=key_ciphertext_format,
                            description="shared secret shard",
                            sanity_check=lambda shard: _validate_data_tree(shard, SHARED_SECRET_SHARD_SCHEMA),
                        )
                    except DecryptionError as exc:
                        operation_report.add_entry(
                            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                            entry_message="Malformed shared secret shard",
                            entry_criticity=DecryptionErrorCriticity.ERROR,
                            entry_exception=exc,
                        )
                        continue  # Another candidate may give a valid shard
                    if any(shard[0] == decrypted_shard[0] for decrypted_shard in decrypted_shards):
                        operation_report.add_entry(  # Forged, since a writer emits distinct indices
                            entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                            entry_message="Duplicate shared secret shard index %d" % shard[0],
                            entry_criticity=DecryptionErrorCriticity.ERROR,
                            entry_exception=None,
                        )
                    else:
                        decrypted_shards.append(shard)
                    break
                if not has_shard_candidates:
                    operation_report.add_entry(
                        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                        entry_message="A previous error prevented decrypting this shard",
                        entry_exception=None,
                    )

                if len(decrypted_shards) == key_shared_secret_threshold:
                    break

            if len(decrypted_shards) < key_shared_secret_threshold:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Shared secret failure! %s valid shard(s) missing for reconstitution "
                    "of symmetric key" % (key_shared_secret_threshold - len(decrypted_shards)),
                    entry_exception=None,
                )

            else:
                operation_report.add_information(
                    "A sufficient number of shared-secret shards (%d) have been decrypted" % len(decrypted_shards)
                )
                try:
                    key_bytes = recombine_secret_from_shards(shards=decrypted_shards)
                except ValueError as exc:  # E.g. duplicate indices or inconsistent lengths, in forged shards
                    operation_report.add_entry(
                        entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                        entry_message="Shared secret failure! Shards could not be recombined",
                        entry_criticity=DecryptionErrorCriticity.ERROR,
                        entry_exception=exc,
                    )

        return key_bytes

    @classmethod
    def _get_predecrypted_symkey_or_none(cls, *args, **kwargs) -> Optional[bytes]:
        """Return the first candidate of _iter_predecrypted_symkeys(), or None."""
        return next(cls._iter_predecrypted_symkeys(*args, **kwargs), None)

    @staticmethod
    def _iter_predecrypted_symkeys(
        key_ciphertext: bytes,
        key_ciphertext_format: str,
        key_cipher_algo: str,
        predecrypted_symkey_mapper: Optional[dict],
        operation_report: OperationReport,
        cryptainer_metadata: Optional[dict],
    ) -> Iterator[bytes]:
        """Yield the key bytes of the remotely decrypted key structs which match this asymmetric layer, and which are
        valid in the format of its key ciphertext chain, lazily. The metadata of each key struct is checked against
        `cryptainer_metadata`, the cleartext one."""
        if not predecrypted_symkey_mapper:
            return

        # Same request data as sent by gather_decryptable_symkeys(), i.e. Extended JSON whatever the format
        request_data = get_revelation_request_data(key_ciphertext, key_ciphertext_format=key_ciphertext_format)

        for key_struct_bytes in predecrypted_symkey_mapper.get(request_data, ()):
            try:
                key_struct = _load_untrusted_document_bytes(
                    key_struct_bytes,
                    document_format=key_ciphertext_format,
                    description="remote key struct",
                    sanity_check=_check_key_struct_sanity,
                )
            except DecryptionError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Malformed remote key struct (%s)" % key_cipher_algo,
                    entry_criticity=DecryptionErrorCriticity.ERROR,
                    entry_exception=exc,
                )
                continue
            _check_key_struct_metadata(
                key_struct,
                cryptainer_metadata=cryptainer_metadata,
                key_cipher_algo=key_cipher_algo,
                operation_report=operation_report,
            )
            yield key_struct["key_bytes"]

    @staticmethod
    def _build_operation_report_entry_______(  # FIXME REMOVE THIS
        entry_type: str, entry_message: str, entry_criticity=DecryptionErrorCriticity.WARNING, entry_exception=None
    ) -> dict:
        # We forward entry to standard logging too
        log_level = getattr(logging, entry_criticity)  # Same identifiers in the 2 worlds
        if entry_exception:
            logger.log(log_level, "%s report entry: %s (%r)", entry_type, entry_message, entry_exception)
        else:
            logger.log(log_level, "%s report entry: %s", entry_type, entry_message)

        error_entry = {
            "entry_type": entry_type,
            "entry_criticity": entry_criticity,
            "entry_message": entry_message,
            "entry_exception": entry_exception,
        }

        SCHEMA_ERROR = Schema(  # FIXME move that OUT of here
            {
                "entry_type": Or(
                    DecryptionErrorType.SYMMETRIC_DECRYPTION_ERROR,
                    DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    DecryptionErrorType.SIGNATURE_ERROR,
                ),
                "entry_criticity": Or(DecryptionErrorCriticity.ERROR, DecryptionErrorCriticity.WARNING),
                "entry_message": And(str, len),
                "entry_exception": Or(Exception, None),
            }
        )

        _validate_data_tree(data_tree=error_entry, validation_schema=SCHEMA_ERROR)

        return error_entry

    def _decrypt_with_asymmetric_cipher(
        self,
        cipher_algo: str,
        keychain_uid: uuid.UUID,
        cipherdict: dict,
        trustee: dict,
        cryptainer_metadata: Optional[dict],
        operation_report: OperationReport,
        key_ciphertext_format: str,
        unlocked_key_caches: Optional[dict] = None,
    ) -> Optional[bytes]:
        """
        Decrypt given cipherdict with an asymmetric algorithm.

        :param cipher_algo: string with name of algorithm to use
        :param keychain_uid: final uuid for the set of encryption keys used
        :param cipherdict: dictionary with payload components needed to decrypt the ciphered payload
        :param trustee: trustee used for encryption (findable in configuration tree)
        :param key_ciphertext_format: format of the key struct, the one of the key ciphertext chain
        :param unlocked_key_caches: dict of the UnlockedKeyCache of each local trustee id, for the current
            decryption call only, if any

        :return: decypted payload as bytes
        """
        key_bytes = None

        trustee_id = get_trustee_id(trustee)
        passphrases = self._get_passphrases(trustee_id)
        common_passphrases = self._get_passphrases(None)
        common_passphrases_withheld = False

        if trustee.get("trustee_type") == CRYPTAINER_TRUSTEE_TYPES.JSONRPC_API_TRUSTEE:
            if common_passphrases:
                # COMMON passphrases are NEVER sent over the network, since they might protect unrelated keys
                logger.debug("Common passphrases are not sent to remote trustee %s", trustee_id)
                common_passphrases_withheld = True
        else:
            passphrases += common_passphrases

        operation_report.add_information(
            "Attempting actual decryption of key using asymmetric algorithm %s (via trustee)" % cipher_algo
        )

        trustee_failure_errors = _get_trustee_failure_errors(trustee)

        unlocked_key_cache = None
        is_remote_trustee = trustee.get("trustee_type") == CRYPTAINER_TRUSTEE_TYPES.JSONRPC_API_TRUSTEE
        if unlocked_key_caches is not None and not is_remote_trustee:
            # One cache per trustee, since two authenticators may hold keys of the same keychain uid and algo
            unlocked_key_cache = unlocked_key_caches.setdefault(trustee_id, UnlockedKeyCache())

        try:
            trustee_proxy = get_trustee_proxy(
                trustee=trustee, keystore_pool=self._keystore_pool, unlocked_key_cache=unlocked_key_cache
            )
        except KeystoreDoesNotExist as exc:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                entry_message="Trustee key storage not found (%s)" % trustee_id,
                entry_exception=exc,
            )
        except trustee_failure_errors as exc:
            operation_report.add_entry(
                entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                entry_message="Trustee unusable (%s)" % trustee_id,
                entry_exception=exc,
            )

        else:
            try:
                # We expect decryption authorization requests to have already been done properly
                key_struct_bytes = trustee_proxy.decrypt_with_private_key(
                    keychain_uid=keychain_uid,
                    cipher_algo=cipher_algo,
                    cipherdict=cipherdict,
                    passphrases=passphrases,
                    cryptainer_metadata=cryptainer_metadata,
                )
                key_struct = _load_untrusted_document_bytes(
                    key_struct_bytes,
                    document_format=key_ciphertext_format,
                    description="key struct",
                    sanity_check=_check_key_struct_sanity,
                )
                key_bytes = key_struct["key_bytes"]
                assert isinstance(key_bytes, bytes), type(key_bytes)

                _check_key_struct_metadata(  # Metadata stored along the encrypted key!
                    key_struct,
                    cryptainer_metadata=cryptainer_metadata,
                    key_cipher_algo=cipher_algo,
                    operation_report=operation_report,
                )

            except KeyDoesNotExist as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Private key not found (%s/%s)" % (cipher_algo, keychain_uid),
                    entry_exception=exc,
                )

            except AlgorithmNotSupported as exc:  # E.g. a trustee not knowing this newer algo, only this branch is lost
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Algorithm not supported by trustee (%s)" % cipher_algo,
                    entry_exception=exc,
                )

            except KeyLoadingError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Could not load private key %s/%s (missing passphrase?%s)"
                    % (
                        cipher_algo,
                        keychain_uid,
                        " common passphrases are not sent to remote trustees, give them for this trustee ID"
                        if common_passphrases_withheld
                        else "",
                    ),
                    entry_exception=exc,
                )

            except DecryptionError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Failed decrypting key with asymmetric algorithm %s" % cipher_algo,
                    entry_criticity=DecryptionErrorCriticity.ERROR,
                    entry_exception=exc,
                )

            except AuthorizationError as exc:  # E.g. a trustee waiting for the approval of its owner
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Decryption not authorized by trustee %s (%s/%s)" % (trustee_id, cipher_algo, keychain_uid),
                    entry_exception=exc,
                )

            except TooManyPassphrasesError as exc:  # From a remote trustee, since local proxies have no limit
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Trustee %s refused the request: too many passphrases (%d given)"
                    % (trustee_id, len(passphrases)),
                    entry_exception=exc,
                )

            except trustee_failure_errors as exc:  # E.g. an unreachable server, only this branch is lost
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.ASYMMETRIC_DECRYPTION_ERROR,
                    entry_message="Trustee %s failed decrypting key with asymmetric algorithm %s"
                    % (trustee_id, cipher_algo),
                    entry_exception=exc,
                )

        return key_bytes

    def _verify_payload_signature(
        self,
        default_keychain_uid: uuid.UUID,
        payload: bytes,
        cryptoconf: dict,
        operation_report: OperationReport,
        signature_results: Optional[list] = None,
    ) -> bool:
        r"""
        Verify a signature for a specific message.

        DOES NOT raise for now, just reports troubles in operation_report, as SIGNATURE_ERROR entries of ERROR
        criticity, since the payload may then not be the genuine one.

        :param default_keychain_uid: default uuid for the set of encryption keys used
        :param payload: payload on which to verify signature (after digest)
        :param cryptoconf: configuration tree inside payload_\*_signatures
        :param signature_results: optional list, to which the pair (signer trustee id, whether the signature was
            verified) is appended

        :return: whether the signature was verified
        """
        is_verified = self._do_verify_payload_signature(
            default_keychain_uid=default_keychain_uid,
            payload=payload,
            cryptoconf=cryptoconf,
            operation_report=operation_report,
        )
        if signature_results is not None:
            signature_results.append((get_trustee_id(cryptoconf["payload_signature_trustee"]), is_verified))
        return is_verified

    def _do_verify_payload_signature(
        self, default_keychain_uid: uuid.UUID, payload: bytes, cryptoconf: dict, operation_report: OperationReport
    ) -> bool:

        payload_hash_algo = cryptoconf["payload_digest_algo"]
        payload_signature_algo = cryptoconf["payload_signature_algo"]
        keychain_uid = cryptoconf.get("keychain_uid") or default_keychain_uid
        trustee = cryptoconf["payload_signature_trustee"]
        try:
            trustee_proxy = get_trustee_proxy(trustee=trustee, keystore_pool=self._keystore_pool)
            public_key_pem = trustee_proxy.fetch_public_key(
                keychain_uid=keychain_uid, key_algo=payload_signature_algo, must_exist=True
            )
        except KeyDoesNotExist as exc:
            message = "Public signature key %s/%s not found" % (payload_signature_algo, keychain_uid)
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message=message,
                entry_exception=exc,
            )
            return False
        except _get_trustee_failure_errors(trustee) as exc:  # E.g. a missing keystore or an unreachable server
            message = "Public signature key %s/%s not obtained from trustee %s" % (
                payload_signature_algo, keychain_uid, get_trustee_id(trustee)
            )
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message=message,
                entry_exception=exc,
            )
            return False

        try:
            public_key = load_asymmetric_key_from_pem_bytestring(
                key_pem=public_key_pem, key_algo=payload_signature_algo
            )
        except (KeyLoadingError, AlgorithmNotSupported) as exc:  # E.g. ML_DSA_65 on the fallback crypto backend
            message = "Failed loading signature key from pem bytestring (%s)" % payload_signature_algo
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message=message,
                entry_exception=exc,
            )
            return False

        payload_digest = hash_message(payload, hash_algo=payload_hash_algo)

        expected_payload_digest = cryptoconf.get("payload_digest_value")  # Might be missing
        if expected_payload_digest and expected_payload_digest != payload_digest:
            message = "Mismatch between actual and expected payload digests during signature verification"
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message=message,
                entry_exception=None,
            )
            return False

        payload_signature_struct = cryptoconf.get("payload_signature_struct")
        if not payload_signature_struct:
            message = "Missing signature structure"
            operation_report.add_entry(
                entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                entry_criticity=DecryptionErrorCriticity.ERROR,
                entry_message=message,
                entry_exception=None,
            )
            return False

        else:
            try:
                verify_message_signature(
                    message=payload_digest,
                    signature_algo=payload_signature_algo,
                    signature=payload_signature_struct,
                    public_key=public_key,
                )  # Raises if troubles

            except SignatureVerificationError as exc:
                operation_report.add_entry(
                    entry_type=DecryptionErrorType.SIGNATURE_ERROR,
                    entry_criticity=DecryptionErrorCriticity.ERROR,
                    entry_message="Failed signature verification %s (%s)" % (payload_signature_algo, exc),
                    entry_exception=exc,
                )
                return False

        return True
