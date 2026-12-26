# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

from concurrent.futures.thread import ThreadPoolExecutor
from datetime import timezone, datetime, timedelta
import os
from pathlib import Path
import threading
from typing import Optional
import uuid
import weakref

from wacryptolib.cryptainer import CRYPTAINER_SUFFIXES, CRYPTAINER_TEMP_SUFFIX, CRYPTAINER_DATETIME_LENGTH, \
    CRYPTAINER_DATETIME_FORMAT, logger, get_cryptainer_size_on_filesystem, load_cryptainer_from_filesystem, \
    decrypt_payload_from_cryptainer, check_cryptainer_sanity, ensure_validated_cryptoconf, delete_cryptainer_from_filesystem, \
    encrypt_payload_and_stream_cryptainer_to_filesystem, encrypt_payload_into_cryptainer, dump_cryptainer_to_filesystem, \
    is_cryptainer_cryptoconf_streamable, CryptainerEncryptionPipeline, _get_offloaded_file_path, split_cryptainer_suffix,     get_cryptainer_suffix, \
    KEY_CIPHERTEXT_FORMATS, KEY_CIPHERTEXT_FORMAT_JSON, FLIGHTBOX_FILE_FORMAT, get_cryptainer_document_format, \
    OperationReport, DecryptionErrorType, DecryptionErrorCriticity, check_cryptoconf_fits_cryptainer_file_format, \
    check_cryptainer_metadata_sanity, check_cryptoconf_encryption_limits, check_cryptoconf_key_cipher_nesting_depth, \
    DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH, DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE
from wacryptolib.cryptainer._limits import check_max_key_cipher_nesting_depth, check_max_total_key_ciphertext_size
from wacryptolib.cryptainer._filesystem import _is_flightbox_filename, _has_finished_sibling_cryptainer, \
    _ensure_cryptainer_targets_not_existing
from wacryptolib.exceptions import FlightboxFileError, AmbiguousCryptainerNameError
from wacryptolib.keystore import KeystorePoolBase
from wacryptolib.utilities import get_utc_now_date, is_file_basename, catch_and_log_exception, synchronized, \
    DocumentFormat, get_nfc_file_name


class ReadonlyCryptainerStorage:
    """
    This class provides read access to a directory filled with cryptainers..

    :param cryptainer_dir: the folder where cryptainer files are stored
    :param keystore_pool: optional KeystorePool, which might be required by current cryptoconf
    """

    def __init__(self, cryptainer_dir: Path, keystore_pool: Optional[KeystorePoolBase] = None):
        cryptainer_dir = Path(cryptainer_dir).absolute()
        assert cryptainer_dir.is_dir(), cryptainer_dir
        self._cryptainer_dir = cryptainer_dir
        # Might be None, in this case fallback to in-memory pool, which encryption refuses for local keyfactory keys
        self._keystore_pool = keystore_pool

    def get_cryptainer_count(self, finished=True):
        return len(self.list_cryptainer_names(as_absolute_paths=True, finished=finished))  # Fastest version

    def list_cryptainer_names(
        self, as_sorted_list: bool = False, as_absolute_paths: bool = False, finished=True
    ):  # FIXME add function annotations everywhere in this class
        """Returns the list of encrypted cryptainers present in storage,
        sorted by name or not, absolute or not, as Path objects.

        If `finished` ìs None, both finished and pending cryptainers are listed.
        """
        assert self._cryptainer_dir.is_absolute(), self._cryptainer_dir
        include_finished = finished is None or finished
        include_unfinished = not finished  # None or False
        paths = []  # Result as list, for multiple looping on it
        with os.scandir(self._cryptainer_dir) as entries:  # Single listing, same results on every platform
            for entry in entries:
                cryptainer_name = entry.name
                is_unfinished = cryptainer_name.endswith(CRYPTAINER_TEMP_SUFFIX)
                if not (include_unfinished if is_unfinished else include_finished):
                    continue
                if split_cryptainer_suffix(cryptainer_name):  # Any cryptainer suffix, in any letter case
                    paths.append(self._cryptainer_dir.joinpath(cryptainer_name))  # Actual name kept
        assert all(p.is_absolute() for p in paths), paths
        if as_sorted_list:
            paths = sorted(paths)
        if not as_absolute_paths:
            paths = [Path(p.name) for p in paths]  # Beware, it only works since we don't have subfolders for now!
        assert isinstance(paths, list), paths
        return paths

    def _get_cryptainer_datetime_utc(self, cryptainer_name):
        """Returns an UTC datetime corresponding to the creation time stored in filename, or else the file-stat mtime"""
        try:
            dt = datetime.strptime(cryptainer_name.name[:CRYPTAINER_DATETIME_LENGTH], CRYPTAINER_DATETIME_FORMAT)
            dt = dt.replace(tzinfo=timezone.utc)
        except ValueError:
            logger.debug("Couldn't recognize timestamp in filename %s, falling back to file time", cryptainer_name.name)
            mtime = (
                self._make_absolute(cryptainer_name).stat().st_mtime
            )  # FIXME - Might fail if file got deleted concurrently
            dt = datetime.fromtimestamp(mtime, tz=timezone.utc)
        return dt

    def _get_cryptainer_size(self, cryptainer_name):
        """Returns a size in bytes"""
        return get_cryptainer_size_on_filesystem(self._make_absolute(cryptainer_name))

    def list_cryptainer_properties(
        self,
        as_sorted_list=False,
        with_creation_datetime=False,
        with_age=False,
        with_size=False,
        with_offloaded=False,
        finished=True,
    ):
        """Returns an list of dicts (unsorted by default) having the fields "name", [age] and [size], depending on requested properties."""
        cryptainer_names = self.list_cryptainer_names(
            as_sorted_list=as_sorted_list, as_absolute_paths=False, finished=finished
        )

        now = get_utc_now_date()

        result = []
        for cryptainer_name in cryptainer_names:
            entry = dict(name=cryptainer_name)
            if with_age or with_creation_datetime:
                creation_datetime = self._get_cryptainer_datetime_utc(cryptainer_name)
                if with_creation_datetime:
                    entry["creation_datetime"] = creation_datetime
                if with_age:
                    entry["age"] = now - creation_datetime  # We keep it as timedelta
            if with_size:
                entry["size"] = self._get_cryptainer_size(cryptainer_name)
            if with_offloaded:  # A flightbox file holds its payload, whatever files lie next to it
                cryptainer_filepath = self._make_absolute(cryptainer_name)
                entry["offloaded"] = (
                    not _is_flightbox_filename(cryptainer_filepath)
                    and _get_offloaded_file_path(cryptainer_filepath).is_file()
                )
            result.append(entry)
        return result

    def is_valid_cryptainer_name(self, cryptainer_name):
        """Return True if the name designates an existing cryptainer file, possibly through its NFC form (see
        `_resolve_cryptainer_name()`, whose AmbiguousCryptainerNameError is raised)."""
        cryptainer_path = self._make_absolute(self._resolve_cryptainer_name(cryptainer_name))
        return cryptainer_path.is_file()

    def _make_absolute(self, cryptainer_name):
        assert is_file_basename(cryptainer_name), cryptainer_name
        return self._cryptainer_dir.joinpath(cryptainer_name)

    def _resolve_cryptainer_name(self, cryptainer_name) -> Path:
        """Return the actual name of the cryptainer designated by `cryptainer_name`, as a relative Path.

        A name designating an existing file is returned as given (the filesystem decides, e.g. about letter case).
        Otherwise, its Unicode NFC form is compared with those of the listed cryptainers, finished or not, so that
        e.g. a cryptainer named in NFD on another system is found under its NFC name: a single match is returned
        under its actual name, several matches raise AmbiguousCryptainerNameError, and without match the name is
        returned as given (so that the usual error occurs when it is used). No file is ever renamed."""
        cryptainer_name = Path(cryptainer_name)
        if os.path.lexists(self._make_absolute(cryptainer_name)):
            return cryptainer_name
        normalized_name = get_nfc_file_name(cryptainer_name.name)
        matching_names = [
            listed_name
            for listed_name in self.list_cryptainer_names(as_sorted_list=True, as_absolute_paths=False, finished=None)
            if get_nfc_file_name(listed_name.name) == normalized_name
        ]
        if len(matching_names) > 1:
            raise AmbiguousCryptainerNameError(
                "Cryptainer name %r matches no file exactly, but several ones in another Unicode normalization form: %s"
                % (cryptainer_name.name, ", ".join(repr(listed_name.name) for listed_name in matching_names))
            )
        if matching_names:
            logger.debug(
                "Cryptainer name %r resolved to the file %r, of the same NFC form",
                cryptainer_name.name,
                matching_names[0].name,
            )
            return matching_names[0]
        return cryptainer_name

    def load_cryptainer_from_storage(
        self, cryptainer_name_or_idx, include_payload_ciphertext=True, operation_report: Optional[OperationReport] = None
    ) -> dict:
        """
        Return the encrypted cryptainer dict for `cryptainer_name_or_idx` (which must be in `list_cryptainer_names()`,
        or an index suitable for this sorted list).

        Integer indexes only reach FINISHED cryptainers, but an unfinished one (its name ending with "~") can be
        loaded by its name, e.g. for a best-effort decryption with `allow_unfinished=True`.

        A name which matches no file exactly is looked up by its Unicode NFC form, see `_resolve_cryptainer_name()`.

        The findings of the loading of a flightbox file are always logged, and added to `operation_report` if given.
        """
        if isinstance(cryptainer_name_or_idx, int):
            cryptainer_names = self.list_cryptainer_names(as_sorted_list=True, as_absolute_paths=False, finished=True)
            cryptainer_name = cryptainer_names[cryptainer_name_or_idx]  # Will break if idx is out of bounds
        else:
            assert isinstance(cryptainer_name_or_idx, (Path, str)), repr(cryptainer_name_or_idx)
            assert not Path(cryptainer_name_or_idx).is_absolute(), cryptainer_name_or_idx
            cryptainer_name = self._resolve_cryptainer_name(cryptainer_name_or_idx)
        assert not cryptainer_name.is_absolute(), cryptainer_name

        logger.info(
            "Loading cryptainer %s from storage (include_payload_ciphertext=%s)",
            cryptainer_name,
            include_payload_ciphertext,
        )
        cryptainer_filepath = self._make_absolute(cryptainer_name)
        cryptainer = load_cryptainer_from_filesystem(
            cryptainer_filepath, include_payload_ciphertext=include_payload_ciphertext, operation_report=operation_report
        )
        return cryptainer

    def decrypt_cryptainer_from_storage(
        self,
        cryptainer_name_or_idx,
        passphrase_mapper: Optional[dict] = None,
        verify_integrity_tags: bool = True,
        gateway_urls: Optional[list] = None,
        revelation_requestor_uid: Optional[uuid.UUID] = None,
        allow_unfinished: bool = False,
    ) -> tuple:
        """
        Return the decrypted content of the cryptainer `cryptainer_name_or_idx` (which must be in `list_cryptainer_names()`,
        or an index suitable for this sorted list), and the operation report, which starts with the findings of the
        loading of a flightbox file, if any.

        With `allow_unfinished=True`, an unfinished cryptainer (state STARTED, given by its name ending with "~") is
        decrypted on a best-effort basis, see CryptainerDecryptor.decrypt_payload().
        """
        logger.info("Decrypting cryptainer %r from storage", cryptainer_name_or_idx)

        loading_report = OperationReport()
        cryptainer = self.load_cryptainer_from_storage(
            cryptainer_name_or_idx, include_payload_ciphertext=True, operation_report=loading_report
        )

        # Called without report, and with allow_unfinished only if set, so that overrides of this method (in
        # applications) keep their signature
        extra_kwargs = dict(allow_unfinished=True) if allow_unfinished else {}
        medium_content, operation_report = self._decrypt_payload_from_cryptainer(
            cryptainer,
            passphrase_mapper=passphrase_mapper,
            verify_integrity_tags=verify_integrity_tags,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
            **extra_kwargs,
        )
        if len(loading_report) and isinstance(operation_report, OperationReport):
            loading_report.add_entries_of_report(operation_report)  # After the findings of the loading
            operation_report = loading_report
        if medium_content is None:
            logger.error("Storage cryptainer %s decryption failed", cryptainer_name_or_idx)
        else:
            logger.info("Storage cryptainer %s successfully decrypted", cryptainer_name_or_idx)
        return medium_content, operation_report

    def _decrypt_payload_from_cryptainer(
        self,
        cryptainer: dict,
        passphrase_mapper: Optional[dict],
        verify_integrity_tags: bool,
        gateway_urls: Optional[list] = None,
        revelation_requestor_uid: Optional[uuid.UUID] = None,
        allow_unfinished: bool = False,
    ) -> tuple:
        return decrypt_payload_from_cryptainer(
            cryptainer,
            keystore_pool=self._keystore_pool,
            passphrase_mapper=passphrase_mapper,
            verify_integrity_tags=verify_integrity_tags,
            gateway_urls=gateway_urls,
            revelation_requestor_uid=revelation_requestor_uid,
            allow_unfinished=allow_unfinished,
        )  # Will fail if authorizations are not OK

    def check_cryptainer_sanity(self, cryptainer_name_or_idx):
        """Allows the validation of a cryptainer structure.

        A flightbox file whose loading gives an error finding (damaged item, inconsistent documents) is refused with
        a FlightboxFileError (a ValidationError) naming the first of them."""
        operation_report = OperationReport()
        cryptainer = self.load_cryptainer_from_storage(
            cryptainer_name_or_idx, include_payload_ciphertext=True, operation_report=operation_report
        )
        for entry in operation_report.get_error_entries():
            if (
                entry["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR
                and entry["entry_criticity"] == DecryptionErrorCriticity.ERROR
            ):
                raise FlightboxFileError(entry["entry_message"])

        check_cryptainer_sanity(cryptainer=cryptainer, jsonschema_mode=False)


class CryptainerStorage(ReadonlyCryptainerStorage):
    """
    This class encrypts file streams and stores them into filesystem, in a thread-safe way.

    Exceeding cryptainers are automatically purged when enqueuing new files or waiting for idle state.
    A thread pool is used to encrypt files in the background.

    :param cryptainers_dir: the folder where cryptainer files are stored
    :param keystore_pool: optional KeystorePool, which might be required by current cryptoconf
    :param default_cryptoconf: cryptoconf to use when none is provided when enqueuing payload
    :param max_cryptainer_quota: if set, cryptainers are deleted if they exceed this size in bytes
    :param max_cryptainer_count: if set, oldest exceeding cryptainers (time taken from their name, else their file-stats) are automatically erased
    :param max_cryptainer_age: if set, cryptainers exceeding this age (taken from their name, else their file-stats) in days are automatically erased
    :param max_workers: count of worker threads to use in parallel
    :param offload_payload_ciphertext: whether actual encrypted payload must be kept separated from structured cryptainer
        file (no effect on flightbox files, which always hold their payload)
    :param cryptainer_file_format: format of the cryptainers written by this storage, Extended JSON ("json", written
        as `<basename>.crypt.json`), WA-CBOR ("cbor", written as `<basename>.crypt.cbor`) or flightbox file
        ("flightbox", written as `<basename>.flightbox`, streamed whenever the cryptoconf is streamable);
        cryptainers of all formats are listed and read anyway
    :param key_ciphertext_format: document format ("json" or "cbor") of the structures serialized then encrypted
        into the key ciphertexts of written cryptainers; defaults to the document format of the cryptainer file
        format (WA-CBOR for flightbox files)
    :param max_key_cipher_nesting_depth: maximum key cipher nesting depth of the cryptoconfs used (8 by default, see
        `get_key_cipher_nesting_depth()`), or None for no limit
    :param max_total_key_ciphertext_size: maximum total size, in bytes, of the key ciphertexts of each written
        cryptainer (4 MiB by default, see `estimate_total_key_ciphertext_size()`), or None for no limit

    The default cryptoconf is checked at construction against the nesting limit and the nesting allowed by the
    cryptainer file format. Each encryption checks its cryptoconf (and the estimated size of its key ciphertexts,
    with its metadata) against the limits in the caller's thread, before any random draw, background encryptions
    included, a cryptoconf exceeding them being refused with a SchemaValidationError.
    """

    def __init__(
        self,
        cryptainer_dir: Path,
        keystore_pool: Optional[KeystorePoolBase] = None,
        default_cryptoconf: Optional[dict] = None,
        max_cryptainer_quota: Optional[int] = None,
        max_cryptainer_count: Optional[int] = None,
        max_cryptainer_age: Optional[timedelta] = None,
        max_workers: int = 1,
        offload_payload_ciphertext=True,
        cryptainer_file_format: str = DocumentFormat.JSON,
        key_ciphertext_format: Optional[str] = None,
        max_key_cipher_nesting_depth: Optional[int] = DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH,
        max_total_key_ciphertext_size: Optional[int] = DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE,
    ):
        super().__init__(cryptainer_dir=cryptainer_dir, keystore_pool=keystore_pool)
        self._cryptainer_suffix = get_cryptainer_suffix(cryptainer_file_format)  # Raises if unknown format
        self._cryptainer_file_format = cryptainer_file_format
        # A WA-CBOR cryptainer file already requires a reader supporting WA-CBOR key ciphertexts
        if key_ciphertext_format is None:
            key_ciphertext_format = get_cryptainer_document_format(cryptainer_file_format)
        if key_ciphertext_format not in KEY_CIPHERTEXT_FORMATS:
            raise ValueError("Unknown key ciphertext format %r" % (key_ciphertext_format,))
        self._key_ciphertext_format = key_ciphertext_format
        self._max_key_cipher_nesting_depth = check_max_key_cipher_nesting_depth(max_key_cipher_nesting_depth)
        self._max_total_key_ciphertext_size = check_max_total_key_ciphertext_size(max_total_key_ciphertext_size)
        assert max_cryptainer_quota is None or max_cryptainer_quota >= 0, max_cryptainer_quota
        assert max_cryptainer_count is None or max_cryptainer_count >= 0, max_cryptainer_count
        assert max_cryptainer_age is None or max_cryptainer_age >= timedelta(seconds=0), max_cryptainer_age
        # Falsy values mean "no default cryptoconf" for _resolve_cryptoconf(), so they are not validated
        self._default_cryptoconf = ensure_validated_cryptoconf(default_cryptoconf) if default_cryptoconf else None
        if self._default_cryptoconf:  # Its size estimate depends on the metadata of each encryption
            check_cryptoconf_key_cipher_nesting_depth(self._default_cryptoconf, self._max_key_cipher_nesting_depth)
            check_cryptoconf_fits_cryptainer_file_format(
                self._default_cryptoconf, get_cryptainer_document_format(self._cryptainer_file_format)
            )
        self._max_cryptainer_quota = max_cryptainer_quota
        self._max_cryptainer_count = max_cryptainer_count
        self._max_cryptainer_age = max_cryptainer_age
        self._thread_pool_executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="cryptainer_worker")
        self._pending_executor_futures = []
        self._lock = threading.Lock()
        self._offload_payload_ciphertext = offload_payload_ciphertext
        # Encryptions in progress in this instance, whose unfinished cryptainers must not be purged
        self._open_encryption_streams = weakref.WeakSet()
        self._in_progress_cryptainer_names = {}  # Temporary name -> count of background encryptions writing it
        self._in_progress_lock = threading.Lock()  # Not self._lock, which purges hold

    def __del__(self):
        executor = getattr(self, "_thread_pool_executor", None)  # Missing if the constructor failed
        if executor is not None:
            executor.shutdown(wait=False)

    def _delete_cryptainer(self, cryptainer_name):
        cryptainer_filepath = self._make_absolute(cryptainer_name)
        logger.info("Deleting cryptainer %s", cryptainer_filepath)
        delete_cryptainer_from_filesystem(cryptainer_filepath)

    def delete_cryptainer(self, cryptainer_name):
        """Delete a cryptainer and its offloaded payload; a name which matches no file exactly is looked up by its
        Unicode NFC form, see `_resolve_cryptainer_name()`."""
        logger.info("Intentionally deleting cryptainer %s" % cryptainer_name)
        self._delete_cryptainer(cryptainer_name=self._resolve_cryptainer_name(cryptainer_name))

    def purge_exceeding_cryptainers(self) -> int:  # FIXME test this shortcut
        logger.info("Intentionally purging cryptainers")
        return self._purge_exceeding_cryptainers()

    def _purge_exceeding_cryptainers(self) -> int:
        """Purge stale temporary cryptainers, then cryptainers by date, then total quota, then count, depending on
        instance settings.

        Temporary cryptainers lying next to their finished cryptainer (e.g. left by a crash between the final dump
        and the deletion of the savegame) are always deleted first, whatever the settings, since the finished
        cryptainer holds the same recording; their shared payload file is kept (see
        `delete_cryptainer_from_filesystem()`).

        Other unfinished cryptainers are included in the purge, since we assume they are forsaken if they are still
        pending at this time, except those which an encryption in progress in this storage instance is writing (an
        open encryption stream, or a background encryption), which are neither deleted nor counted.
        """

        deleted_cryptainer_count = 0

        in_progress_cryptainer_names = self._get_in_progress_cryptainer_names()
        for cryptainer_filepath in self.list_cryptainer_names(as_absolute_paths=True, finished=False):
            if cryptainer_filepath.name in in_progress_cryptainer_names:
                continue  # E.g. a stream between its final dump and the deletion of its savegame
            if _has_finished_sibling_cryptainer(cryptainer_filepath):
                logger.info(
                    "Deleting stale temporary cryptainer %s, lying next to its finished cryptainer",
                    cryptainer_filepath.name,
                )
                self._delete_cryptainer(Path(cryptainer_filepath.name))
                deleted_cryptainer_count += 1

        if self._max_cryptainer_age is not None:  # FIRST these, since their deletion is unconditional
            cryptainer_dicts = self._list_purgeable_cryptainer_properties(with_age=True)
            for cryptainer_dict in cryptainer_dicts:
                ##print("COMPARING", cryptainer_dict["age"], self._max_cryptainer_age)
                if cryptainer_dict["age"] > self._max_cryptainer_age:
                    logger.info("Deleting cryptainer %s due to age", cryptainer_dict["name"])
                    self._delete_cryptainer(cryptainer_dict["name"])
                    deleted_cryptainer_count += 1

        if self._max_cryptainer_quota is not None:
            max_cryptainer_quota = self._max_cryptainer_quota

            cryptainer_dicts = self._list_purgeable_cryptainer_properties(with_size=True, with_age=True)
            cryptainer_dicts.sort(key=lambda x: (-x["age"], x["name"]), reverse=True)  # Oldest last

            total_space_consumed = sum(x["size"] for x in cryptainer_dicts)

            while total_space_consumed > max_cryptainer_quota:
                deleted_cryptainer_dict = cryptainer_dicts.pop()
                logger.info("Deleting cryptainer %s due to lack of storage space", deleted_cryptainer_dict["name"])
                self._delete_cryptainer(deleted_cryptainer_dict["name"])
                total_space_consumed -= deleted_cryptainer_dict["size"]
                deleted_cryptainer_count += 1

        if self._max_cryptainer_count is not None:
            cryptainer_dicts = self._list_purgeable_cryptainer_properties(with_age=True)
            cryptainers_count = len(cryptainer_dicts)

            if cryptainers_count > self._max_cryptainer_count:
                assert cryptainers_count > 0, cryptainers_count
                excess_count = cryptainers_count - self._max_cryptainer_count
                cryptainer_dicts.sort(key=lambda x: (-x["age"], x["name"]))  # Oldest first
                deleted_cryptainer_dicts = cryptainer_dicts[:excess_count]
                for deleted_cryptainer_dict in deleted_cryptainer_dicts:
                    logger.info(
                        "Deleting cryptainer %s due to excessive count of cryptainers", deleted_cryptainer_dict["name"]
                    )
                    self._delete_cryptainer(deleted_cryptainer_dict["name"])
                    deleted_cryptainer_count += 1

        return deleted_cryptainer_count

    def _get_in_progress_cryptainer_names(self) -> set:
        """Return the temporary names (final name + "~") of the cryptainers being written by this instance."""
        with self._in_progress_lock:
            in_progress_cryptainer_names = set(self._in_progress_cryptainer_names)
        for encryption_stream in list(self._open_encryption_streams):
            # Custom stream classes might lack these flags, they are then considered open as long as they exist
            if getattr(encryption_stream, "_is_finalized", False) or getattr(encryption_stream, "_is_failed", False):
                continue
            cryptainer_filepath = getattr(encryption_stream, "_cryptainer_filepath", None)
            if cryptainer_filepath is not None:
                in_progress_cryptainer_names.add(cryptainer_filepath.name + CRYPTAINER_TEMP_SUFFIX)
        return in_progress_cryptainer_names

    def _list_purgeable_cryptainer_properties(self, **kwargs) -> list:
        in_progress_cryptainer_names = self._get_in_progress_cryptainer_names()
        cryptainer_dicts = self.list_cryptainer_properties(finished=None, **kwargs)
        return [
            cryptainer_dict
            for cryptainer_dict in cryptainer_dicts
            if str(cryptainer_dict["name"]) not in in_progress_cryptainer_names  # Names are relative paths
        ]

    def _encrypt_payload_and_stream_cryptainer_to_filesystem(
        self, payload, cryptainer_filepath, cryptainer_metadata, cryptoconf, overwrite=False
    ):
        assert cryptoconf, cryptoconf
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            cryptainer_filepath=cryptainer_filepath,
            payload=payload,
            cryptoconf=cryptoconf,
            cryptainer_metadata=cryptainer_metadata,
            keystore_pool=self._keystore_pool,
            key_ciphertext_format=self._key_ciphertext_format,
            overwrite=overwrite,
            max_key_cipher_nesting_depth=self._max_key_cipher_nesting_depth,
            max_total_key_ciphertext_size=self._max_total_key_ciphertext_size,
        )

    def _encrypt_payload_into_cryptainer(self, payload, cryptainer_metadata, cryptoconf):
        assert cryptoconf, cryptoconf
        return encrypt_payload_into_cryptainer(
            payload=payload,
            cryptoconf=cryptoconf,
            cryptainer_metadata=cryptainer_metadata,
            keystore_pool=self._keystore_pool,
            key_ciphertext_format=self._key_ciphertext_format,
            cryptainer_file_format=get_cryptainer_document_format(self._cryptainer_file_format),
            max_key_cipher_nesting_depth=self._max_key_cipher_nesting_depth,
            max_total_key_ciphertext_size=self._max_total_key_ciphertext_size,
        )

    def _get_new_cryptainer_filepath(self, filename_base) -> Path:
        """Return the path of a new cryptainer, in the format of this storage, its name being in Unicode NFC
        (unless the basename isn't valid Unicode), and warn about existing cryptainers having the same basename in
        other formats, whatever their normalization form (they are left untouched)."""
        filename_base = get_nfc_file_name(filename_base)  # Before suffixes, which are ASCII
        cryptainer_filepath = self._make_absolute(filename_base + self._cryptainer_suffix)
        sibling_names = [  # Already in NFC, like their basename
            filename_base + suffix for suffix in CRYPTAINER_SUFFIXES if suffix != self._cryptainer_suffix
        ]

        def _warn_about_sibling(sibling_name):
            logger.warning(
                "Cryptainer %s is being written next to the existing cryptainer %s, which has the same basename"
                " in another format",
                cryptainer_filepath.name,
                sibling_name,
            )

        reported_sibling_names = set()  # NFC forms
        with os.scandir(self._cryptainer_dir) as entries:  # Actual names, e.g. in NFD
            for entry in entries:
                normalized_entry_name = get_nfc_file_name(entry.name)
                if normalized_entry_name in sibling_names and normalized_entry_name not in reported_sibling_names:
                    _warn_about_sibling(entry.name)
                    reported_sibling_names.add(normalized_entry_name)
        for sibling_name in sibling_names:
            if sibling_name in reported_sibling_names:
                continue
            if self._make_absolute(sibling_name).exists():  # The filesystem decides whether letter case matters
                _warn_about_sibling(sibling_name)
        return cryptainer_filepath

    def _do_encrypt_payload_and_dump_cryptainer(
        self, filename_base, payload, cryptainer_metadata, cryptoconf, overwrite=False
    ) -> str:
        # TODO later as a SKIP here!
        # if not payload:
        #    logger.warning("Skipping encryption of empty payload payload for file %s", filename_base)
        #    return
        assert cryptoconf, cryptoconf

        cryptainer_filepath = self._get_new_cryptainer_filepath(filename_base)

        # Protected from purges, which might run in another thread meanwhile
        temp_cryptainer_name = cryptainer_filepath.name + CRYPTAINER_TEMP_SUFFIX
        with self._in_progress_lock:
            self._in_progress_cryptainer_names[temp_cryptainer_name] = (
                self._in_progress_cryptainer_names.get(temp_cryptainer_name, 0) + 1
            )
        try:
            # Overrides of this method (e.g. in applications) may lack the "overwrite" parameter
            extra_kwargs = dict(overwrite=True) if overwrite else {}
            self._do_encrypt_payload_and_dump_cryptainer_to_filepath(
                filename_base, payload, cryptainer_filepath, cryptainer_metadata, cryptoconf, **extra_kwargs
            )
        finally:
            with self._in_progress_lock:
                self._in_progress_cryptainer_names[temp_cryptainer_name] -= 1
                if not self._in_progress_cryptainer_names[temp_cryptainer_name]:
                    del self._in_progress_cryptainer_names[temp_cryptainer_name]

        logger.info("Data file %r successfully encrypted into storage cryptainer", filename_base)
        return cryptainer_filepath.name

    def _do_encrypt_payload_and_dump_cryptainer_to_filepath(
        self, filename_base, payload, cryptainer_filepath, cryptainer_metadata, cryptoconf, overwrite=False
    ):
        is_streamed = self._use_streaming_encryption_for_cryptoconf(cryptoconf)
        if not overwrite:  # Before any encryption work, whichever way the cryptainer is written
            _ensure_cryptainer_targets_not_existing(
                cryptainer_filepath, offload_payload_ciphertext=self._offload_payload_ciphertext, is_streamed=is_streamed
            )
        if is_streamed:
            # We can use newer, low-memory, streamed API
            logger.debug(
                "Encrypting payload file %r into offloaded cryptainer directly streamed to storage file %s",
                filename_base,
                cryptainer_filepath,
            )
            # import logging_tree
            # logging_tree.printout()
            # Overrides of this method (e.g. in applications) may lack the "overwrite" parameter
            extra_kwargs = dict(overwrite=True) if overwrite else {}
            self._encrypt_payload_and_stream_cryptainer_to_filesystem(
                payload,
                cryptainer_filepath=cryptainer_filepath,
                cryptainer_metadata=cryptainer_metadata,
                cryptoconf=cryptoconf,
                **extra_kwargs,
            )

        else:
            # We use legacy API which encrypts all and then dumps all
            logger.debug("Encrypting payload file to self-sufficient cryptainer %r", filename_base)
            # Memory warning: duplicates payload to json-compatible cryptainer
            cryptainer = self._encrypt_payload_into_cryptainer(
                payload,
                cryptainer_metadata=cryptainer_metadata,
                cryptoconf=cryptoconf,
            )
            logger.debug("Writing self-sufficient cryptainer payload to storage file %s", cryptainer_filepath)
            dump_cryptainer_to_filesystem(
                cryptainer_filepath,
                cryptainer=cryptainer,
                offload_payload_ciphertext=self._offload_payload_ciphertext,
                overwrite=overwrite,
            )

    @catch_and_log_exception("CryptainerStorage._offloaded_encrypt_payload_and_dump_cryptainer")
    def _offloaded_encrypt_payload_and_dump_cryptainer(
        self, filename_base, payload, cryptainer_metadata, cryptoconf, overwrite=False
    ):
        """Task to be called by background thread, which encrypts a payload into a disk cryptainer.

        Returns the cryptainer basename."""
        assert filename_base, repr(filename_base)
        self._do_encrypt_payload_and_dump_cryptainer(
            filename_base=filename_base,
            payload=payload,
            cryptainer_metadata=cryptainer_metadata,
            cryptoconf=cryptoconf,
            overwrite=overwrite,
        )
        return None

    def _use_streaming_encryption_for_cryptoconf(self, cryptoconf):
        # A flightbox file holds its payload as chunks, so it is streamed whatever the offloading setting
        is_flightbox_storage = self._cryptainer_file_format == FLIGHTBOX_FILE_FORMAT
        return (self._offload_payload_ciphertext or is_flightbox_storage) and is_cryptainer_cryptoconf_streamable(
            cryptoconf
        )

    def _resolve_cryptoconf(self, cryptoconf, cryptainer_metadata):
        cryptoconf = cryptoconf or self._default_cryptoconf
        if not cryptoconf:
            raise RuntimeError("Either default or file-specific cryptoconf must be provided to CryptainerStorage")
        cryptoconf = ensure_validated_cryptoconf(cryptoconf)  # No-op for the default cryptoconf
        # The size estimate needs valid metadata; invalid metadata is left to the encryption to refuse, as before
        try:
            check_cryptainer_metadata_sanity(cryptainer_metadata)
            is_metadata_valid = True
        except Exception:
            is_metadata_valid = False
        # In the caller's thread, and before any random draw, even for background encryptions
        check_cryptoconf_encryption_limits(
            cryptoconf,
            key_ciphertext_format=self._key_ciphertext_format,
            cryptainer_metadata=cryptainer_metadata if is_metadata_valid else None,
            cryptainer_file_format=get_cryptainer_document_format(self._cryptainer_file_format),
            max_key_cipher_nesting_depth=self._max_key_cipher_nesting_depth,
            max_total_key_ciphertext_size=self._max_total_key_ciphertext_size if is_metadata_valid else None,
        )
        return cryptoconf

    def _cleanup_before_new_record_encryption(self):
        """
        Validate arguments for new encryption, and purge obsolete things in storage.
        """
        self._purge_exceeding_cryptainers()
        self._purge_executor_results()

    @synchronized
    def create_cryptainer_encryption_stream(
        self,
        filename_base,
        cryptainer_metadata,
        signature_policy: Optional[str],
        cryptoconf=None,
        dump_initial_cryptainer=True,
        cryptainer_encryption_stream_class=None,
        cryptainer_encryption_stream_extra_kwargs=None,
        overwrite: bool = False,
    ):
        """
        Create and return a cryptainer encryption stream.

        Purges exceeding cryptainers and pending results beforehand.

        Unless `overwrite` is True, a name whose cryptainer, payload file or temporary cryptainer exists is refused
        with FileExistsError, before any encryption work; and a cryptainer of that name appearing during the
        recording makes its finalization fail (see CryptainerEncryptionPipeline). `overwrite` is only passed to a
        custom stream class when True.

        If the stream fails or is aborted before finalization, and its initial cryptainer was dumped, its temporary
        cryptainer ("<name>~") and the ciphertext written until then are kept for recovery (decryption with
        `allow_unfinished=True`), and purged later like other unfinished cryptainers; without initial cryptainer,
        nothing is left. The interval between the commits of the recording to the storage device can be given as
        `sync_interval` in `cryptainer_encryption_stream_extra_kwargs` (see CryptainerEncryptionPipeline).
        """

        cryptainer_encryption_stream_class = cryptainer_encryption_stream_class or CryptainerEncryptionPipeline
        cryptainer_encryption_stream_extra_kwargs = cryptainer_encryption_stream_extra_kwargs or {}

        logger.debug("Building cryptainer stream %r", filename_base)
        cryptoconf = self._resolve_cryptoconf(cryptoconf, cryptainer_metadata)
        self._cleanup_before_new_record_encryption()
        cryptainer_filepath = self._get_new_cryptainer_filepath(filename_base)

        # Custom stream classes written before this parameter existed keep working for the default format, and fail
        # loudly instead of silently writing Extended JSON key ciphertexts for the other one
        if self._key_ciphertext_format != KEY_CIPHERTEXT_FORMAT_JSON:
            cryptainer_encryption_stream_extra_kwargs = dict(
                cryptainer_encryption_stream_extra_kwargs, key_ciphertext_format=self._key_ciphertext_format
            )
        if overwrite:  # Likewise, custom stream classes written before this parameter keep working by default
            cryptainer_encryption_stream_extra_kwargs = dict(cryptainer_encryption_stream_extra_kwargs, overwrite=True)
        for limit_name, limit, default_limit in [
            ("max_key_cipher_nesting_depth", self._max_key_cipher_nesting_depth, DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH),
            ("max_total_key_ciphertext_size", self._max_total_key_ciphertext_size, DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE),
        ]:  # Likewise, custom stream classes get the limits of this storage only when they aren't the defaults
            if limit != default_limit:
                cryptainer_encryption_stream_extra_kwargs = dict(
                    cryptainer_encryption_stream_extra_kwargs, **{limit_name: limit}
                )

        cryptainer_encryption_stream = cryptainer_encryption_stream_class(
            cryptainer_filepath,
            cryptoconf=cryptoconf,
            cryptainer_metadata=cryptainer_metadata,
            signature_policy=signature_policy,
            keystore_pool=self._keystore_pool,
            dump_initial_cryptainer=dump_initial_cryptainer,
            **cryptainer_encryption_stream_extra_kwargs,
        )
        self._open_encryption_streams.add(cryptainer_encryption_stream)  # Its unfinished cryptainer is not purged
        return cryptainer_encryption_stream

    @synchronized
    def enqueue_file_for_encryption(
        self,
        filename_base,
        payload,
        cryptainer_metadata,
        cryptoconf=None,  # TODO add "wait/syncrhonous" argument ?
        overwrite: bool = False,
    ):
        """Enqueue a payload for asynchronous encryption and storage.

        Purges exceeding cryptainers and pending results beforehand.

        The filename of final cryptainer might be different from provided one.
        Unless `overwrite` is True, an existing cryptainer of the same constructed name (or its payload file, or
        temporary cryptainer) makes the background encryption fail with FileExistsError, before any encryption work;
        this failure is logged, like any error of background encryptions, and the existing files are left untouched.

        :param payload: Bytes string, or a file-like object open for reading, which will be automatically closed.
        :param cryptainer_metadata: Dict of metadata added (unencrypted) to cryptainer.
        :param keychain_uid: If provided, replaces autogenerated default keychain_uid for this cryptainer.
        :param cryptoconf: If provided, replaces default cryptoconf for this cryptainer.
        :param overwrite: If True, existing files of the cryptainer are replaced (not atomically, except for
            flightbox files).
        """
        assert is_file_basename(filename_base), filename_base
        logger.info("Enqueuing file %r for encryption and storage", filename_base)

        cryptoconf = self._resolve_cryptoconf(cryptoconf, cryptainer_metadata)
        self._cleanup_before_new_record_encryption()

        future = self._thread_pool_executor.submit(
            self._offloaded_encrypt_payload_and_dump_cryptainer,
            filename_base=filename_base,
            payload=payload,
            cryptainer_metadata=cryptainer_metadata,
            cryptoconf=cryptoconf,
            overwrite=overwrite,
        )
        self._pending_executor_futures.append(future)

    def encrypt_file(  # FIXME find more meaningful name?
        self, filename_base, payload, cryptainer_metadata, cryptoconf=None, overwrite: bool = False
    ) -> str:
        """Synchronously encrypt the provided payload into cryptainer storage.

        Does NOT purge exceeding cryptainers and pending results beforehand.

        Unless `overwrite` is True, an existing cryptainer of the same name (or its payload file, or temporary
        cryptainer) is refused with FileExistsError, before any encryption work or payload read, and left untouched;
        with `overwrite`, it is replaced (not atomically, except for flightbox files).

        Returns the cryptainer basename."""
        assert is_file_basename(filename_base), filename_base
        cryptoconf = self._resolve_cryptoconf(cryptoconf, cryptainer_metadata)
        return self._do_encrypt_payload_and_dump_cryptainer(
            filename_base=filename_base,
            payload=payload,
            cryptainer_metadata=cryptainer_metadata,
            cryptoconf=cryptoconf,
            overwrite=overwrite,
        )

    def _purge_executor_results(self):
        """Remove futures which are actually over. We don't care about their result/exception here"""
        still_pending_results = [future for future in self._pending_executor_futures if not future.done()]
        self._pending_executor_futures = still_pending_results

    @synchronized
    def wait_for_idle_state(self):
        """Wait for each pending future to be completed."""
        self._purge_executor_results()
        for future in self._pending_executor_futures:
            future.result()  # Should NEVER raise, thanks to the @catch_and_log_exception above, and absence of cancellations
        self._purge_exceeding_cryptainers()  # Good to have now
