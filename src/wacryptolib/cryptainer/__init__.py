# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import logging

logger = logging.getLogger(__name__)

# Beware, the order of these imports is crucial, all submodules are supposed
# to import their own utilities from THIS __init__.py file, not from each other

from ._base import (CRYPTAINER_SUFFIX, CRYPTAINER_JSON_SUFFIX, CRYPTAINER_CBOR_SUFFIX, CRYPTAINER_SUFFIXES,
                          FLIGHTBOX_FILE_SUFFIX, FLIGHTBOX_FILE_FORMAT, CRYPTAINER_FILE_FORMATS,
                          CRYPTAINER_DATETIME_FORMAT, CRYPTAINER_DATETIME_LENGTH,
                          CRYPTAINER_TEMP_SUFFIX, PAYLOAD_CIPHERTEXT_LOCATIONS, OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER,
                          OFFLOADED_PAYLOAD_FILENAME_SUFFIX, DEFAULT_DATA_CHUNK_SIZE, DECRYPTED_FILE_SUFFIX,
                          DUMMY_KEYSTORE_POOL, CRYPTAINER_TRUSTEE_TYPES,
                          LOCAL_KEYFACTORY_TRUSTEE_MARKER, SIGNATURE_POLICIES)
from ._base import get_cryptainer_suffix, split_cryptainer_suffix, get_cryptainer_file_format_from_filename, \
    get_cryptainer_document_format
from ._base import CryptainerBase, get_trustee_id, get_payload_ciphertext_signatures, get_trustee_proxy, _get_cryptainer_inline_ciphertext_value
from ._base import get_key_ciphertext_format, load_key_structure_bytes, get_revelation_request_data

from ._flightbox import CRYPTAINER_FORMAT, SHARED_SECRET_ALGO_MARKER, CRYPTAINER_STATES, FlightboxUtilitiesBase, FlightBox, \
    KEY_CIPHERTEXT_FORMAT_JSON, KEY_CIPHERTEXT_FORMAT_CBOR, KEY_CIPHERTEXT_FORMATS

from ._authorization import request_decryption_authorizations

from ._analysis import gather_trustee_dependencies, gather_decryptable_symkeys, is_cryptainer_cryptoconf_streamable, \
    get_cryptoconf_structure_warnings, RECOMMENDED_MAX_RSA_OAEP_CHAIN_LENGTH

from ._validation import (_validate_data_tree, check_cryptoconf_sanity, check_cryptainer_sanity,
                          check_sigconf_sanity, check_sigainer_sanity, ValidatedCryptoconf, ValidatedCryptainer,
                          ensure_validated_cryptoconf, ensure_validated_cryptainer, check_key_cipherdict_sanity,
                          check_cryptainer_metadata_sanity, check_cryptoconf_fits_cryptainer_file_format)

from ._limits import (DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH, DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE,
                      get_key_cipher_nesting_depth, check_cryptoconf_key_cipher_nesting_depth,
                      estimate_total_key_ciphertext_size, get_total_key_ciphertext_size,
                      check_cryptoconf_encryption_limits)

from ._signing import _do_get_message_signature, _inject_payload_digests_and_signatures

from ._flightbox_file import FLIGHTBOX_FILE_LABEL, MAX_FLIGHTBOX_DOCUMENT_SIZE, FLIGHTBOX_FINDING_CRITICITIES,     FlightboxFileFinding, FlightboxFileContent, read_flightbox_file, write_flightbox_file, build_flightbox_head,     FlightboxFileStreamWriter, dump_flightbox_document, encode_flightbox_chunk_header, is_flightbox_file_content, \
    copy_flightbox_file_ciphertext, write_flightbox_file_to_stream, iter_file_blocks

from ._filesystem import _get_offloaded_file_path, dump_cryptainer_to_filesystem, load_cryptainer_from_filesystem, \
    delete_cryptainer_from_filesystem, get_cryptainer_size_on_filesystem

from ._decryptor import DecryptionErrorType, DecryptionErrorCriticity, OperationReport, CryptainerDecryptor, \
    UNFINISHED_CRYPTAINER_ENTRY_MESSAGE, UNAUTHENTICATED_PAYLOAD_ENTRY_MESSAGE

from ._encryptor import CryptainerEncryptor
from ._encryption_pipeline import CryptainerEncryptionPipeline

from ._shortcuts import encrypt_payload_and_stream_cryptainer_to_filesystem, \
    encrypt_payload_into_cryptainer, decrypt_payload_from_cryptainer, extract_metadata_from_cryptainer,  \
    get_cryptoconf_summary

from ._storage import ReadonlyCryptainerStorage, CryptainerStorage
