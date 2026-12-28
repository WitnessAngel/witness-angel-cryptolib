# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

from contextlib import suppress
import os
from pathlib import Path

from typing import Optional

from wacryptolib.cryptainer import CRYPTAINER_TEMP_SUFFIX, CryptainerEncryptor, OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER, \
    dump_cryptainer_to_filesystem, logger, _get_offloaded_file_path, KEY_CIPHERTEXT_FORMAT_JSON, KEY_CIPHERTEXT_FORMATS, \
    FLIGHTBOX_FILE_FORMAT, FlightboxFileStreamWriter, build_flightbox_head, dump_flightbox_document, \
    get_cryptainer_document_format
from wacryptolib.cryptainer._filesystem import _get_written_cryptainer_file_format, _write_bytes_or_delete_file, \
    _ensure_cryptainer_targets_not_existing, _ensure_cryptainer_targets_writable
from wacryptolib.cryptainer._flightbox_file import DEFAULT_SYNC_INTERVAL, _PeriodicCommitClock, \
    _check_sync_interval, _commit_to_storage_device, _rename_without_replacing, _remove_leftover_temporary_file
from wacryptolib.cryptainer._limits import DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH, \
    DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE, check_max_key_cipher_nesting_depth, check_max_total_key_ciphertext_size
from wacryptolib.exceptions import EncryptionError
from wacryptolib.keystore import KeystorePoolBase
from wacryptolib.utilities import dump_to_document_bytes


class _PayloadFileWriter:
    """Writer of the offloaded payload file of a document cryptainer being recorded: each write is flushed to the
    operating system at once, and the file is committed to the storage device after a write once `sync_interval`
    seconds passed since its last commit (never if it is None), and by `commit()`."""

    def __init__(self, filepath, sync_interval: Optional[float], exclusive: bool):
        self._commit_clock = _PeriodicCommitClock(sync_interval)  # Checks the interval before the file is created
        self._stream = open(filepath, mode="xb" if exclusive else "wb")  # Leaves existing file as is on failure

    @property
    def closed(self):
        return self._stream.closed

    def write(self, data) -> int:
        if not data:
            return 0
        written = self._stream.write(data)
        self._stream.flush()  # What the cipher produced goes to the operating system at once
        self._commit_clock.commit_if_due(self._stream)
        return written

    def flush(self):
        self._stream.flush()

    def commit(self):
        _commit_to_storage_device(self._stream)
        self._commit_clock.mark_committed()

    def close(self):
        self._stream.close()


class CryptainerEncryptionPipeline:  # Fixme normalize to CryptainerEncryptionStream and expose File write/close API?
    """
    Helper which prebuilds a cryptainer without signatures nor payload,
    fills its OFFLOADED ciphertext file chunk by chunk, and then
    dumps the final cryptainer (with signatures) to disk.

    No file is created nor modified if the inputs are rejected, or if the cryptainer can't be built.

    Unless `overwrite` is True, an existing target (the cryptainer file, its payload file, its temporary file
    "<name>~") is refused with a FileExistsError naming it, first of all, before any key generation, trustee call or
    random draw; and every file is created exclusively, so that a target appearing meanwhile is refused too, and left
    untouched (a final cryptainer appearing during the recording makes the finalization fail, the temporary
    cryptainer and the payload being then kept as after any failure). With `overwrite`, existing files are replaced:
    a flightbox file atomically, by the final rename, a document cryptainer and its payload by rewriting them, which
    is not atomic. An existing cryptainer file or payload file which can't be opened for writing (read-only
    attribute on Windows, mode 0444 on POSIX systems, file locked by another program), and on Windows an existing
    flightbox file with the read-only attribute, is then refused with a PermissionError naming it, at the same
    point, before any key generation or random draw, so that the previous cryptainer is left whole. A leftover
    temporary file "<name>~" is deleted, before any file is written, without following a symbolic link (a directory
    there being refused), and the temporary file is always created exclusively.

    A failure of `encrypt_chunk()` or `finalize_cryptainer()` puts the pipeline in a failed state, where every further call
    raises an EncryptionError, so that no finished cryptainer gets written over a partial payload. The payload file
    is then closed, and deleted; unless an initial cryptainer was dumped, in which case both are kept, as they would
    be after a crash of the process, for the recovery of the data already recorded: the temporary cryptainer
    "<name>~" can be decrypted as an unfinished cryptainer (`allow_unfinished=True`), to a prefix of the payload.

    Each output of the cipher is handed to the operating system at once, and the file receiving the ciphertext is
    committed to the storage device (`os.fsync()`) after a write once `sync_interval` seconds passed since its last
    commit, so that a crash or a power cut loses at most about that much of a recording. At finalization, the
    payload file is committed before the finished cryptainer is written, and the finished cryptainer is committed
    before the temporary cryptainer is deleted.

    For a cryptainer path ending with ".flightbox" (in any letter case), a single flightbox file is written instead,
    append-only: the temporary file "<name>~" receives the label and the head (the cryptainer as started, committed
    to the storage device) at creation, then one chunk per output of the cipher, then the tail (the finished
    cryptainer, committed too) at finalization, before it gets renamed to its final name; an existing file of
    that name is only replaced by this rename, with `overwrite`. The head is always written, and `dump_initial_cryptainer` tells
    whether the temporary file is kept, as a loadable unfinished cryptainer, after a failure; a failure while the
    label and the head are written and committed always deletes it, since it then holds no loadable cryptainer.

    :param key_ciphertext_format: document format ("json" or "cbor") of the structures serialized then encrypted
        into the key ciphertexts, independent of the format of the cryptainer file
    :param sync_interval: minimum count of seconds between two commits of the ciphertext file to the storage device
        while recording (10 by default), or None to only commit it at finalization
    :param max_key_cipher_nesting_depth: maximum key cipher nesting depth of the cryptoconf (8 by default, see
        `get_key_cipher_nesting_depth()`), or None for no limit
    :param max_total_key_ciphertext_size: maximum total size, in bytes, of the key ciphertexts of the cryptainer (4 MiB
        by default, see `estimate_total_key_ciphertext_size()`), or None for no limit

    These limits are checked before any random draw and before any file is created, a cryptoconf exceeding them
    being refused with a SchemaValidationError; the actual size of the key ciphertexts is checked again once they
    are built, still before any file is created, for RSA keys larger than those assumed by the estimate.
    """

    _output_data_stream = None  # So that __del__() works even when __init__() failed early
    _is_flightbox_file = False
    _has_initial_cryptainer = False
    _is_finalized = False
    _is_failed = False

    def __init__(
        self,
        cryptainer_filepath: Path,
        *,
        cryptoconf: dict,
        cryptainer_metadata: Optional[dict],
        signature_policy: Optional[str],
        keystore_pool: Optional[KeystorePoolBase] = None,
        dump_initial_cryptainer=True,
        key_ciphertext_format: str = KEY_CIPHERTEXT_FORMAT_JSON,
        sync_interval: Optional[float] = DEFAULT_SYNC_INTERVAL,
        overwrite: bool = False,
        max_key_cipher_nesting_depth: Optional[int] = DEFAULT_MAX_KEY_CIPHER_NESTING_DEPTH,
        max_total_key_ciphertext_size: Optional[int] = DEFAULT_MAX_TOTAL_KEY_CIPHERTEXT_SIZE,
    ):
        if key_ciphertext_format not in KEY_CIPHERTEXT_FORMATS:  # Before the payload file gets created
            raise ValueError("Unknown key ciphertext format %r" % (key_ciphertext_format,))
        self._sync_interval = _check_sync_interval(sync_interval)
        # Invalid limit arguments are refused before the targets are checked, like the other invalid arguments
        check_max_key_cipher_nesting_depth(max_key_cipher_nesting_depth)
        check_max_total_key_ciphertext_size(max_total_key_ciphertext_size)
        if cryptainer_filepath.name.endswith(CRYPTAINER_TEMP_SUFFIX):
            # Else its payload file would be the one of the cryptainer named without this suffix
            raise ValueError(
                "Cryptainer filename %r must not end with the temporary suffix %r"
                % (cryptainer_filepath.name, CRYPTAINER_TEMP_SUFFIX)
            )
        self._overwrite = overwrite
        if overwrite:  # Before any encryption work, since the payload file would be truncated first
            _ensure_cryptainer_targets_writable(cryptainer_filepath, offload_payload_ciphertext=True, is_streamed=True)
        else:  # Before any encryption work, not only when the files get created
            _ensure_cryptainer_targets_not_existing(
                cryptainer_filepath, offload_payload_ciphertext=True, is_streamed=True
            )
        self._cryptainer_filepath = cryptainer_filepath
        self._cryptainer_filepath_temp = cryptainer_filepath.with_name(  # Final filename + "~", in any format
            cryptainer_filepath.name + CRYPTAINER_TEMP_SUFFIX
        )
        self._offloaded_file_path = _get_offloaded_file_path(cryptainer_filepath)

        # Everything which may reject the inputs happens BEFORE any file is created or truncated, since the
        # target files might be those of an existing cryptainer

        self._cryptainer_encryptor = CryptainerEncryptor(
            signature_policy=signature_policy,
            keystore_pool=keystore_pool,
            key_ciphertext_format=key_ciphertext_format,
            # So that a cryptoconf too deep for the file format fails before any random draw or key generation
            cryptainer_file_format=get_cryptainer_document_format(
                _get_written_cryptainer_file_format(cryptainer_filepath)
            ),
            max_key_cipher_nesting_depth=max_key_cipher_nesting_depth,
            max_total_key_ciphertext_size=max_total_key_ciphertext_size,
        )

        (
            self._wip_cryptainer,
            self._encryption_pipeline,
        ) = self._cryptainer_encryptor.build_cryptainer_and_encryption_pipeline(
            output_stream=None,  # Provided below
            cryptoconf=cryptoconf,
            cryptainer_metadata=cryptainer_metadata,
        )
        self._wip_cryptainer["payload_ciphertext_struct"] = OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER  # Important

        if _get_written_cryptainer_file_format(cryptainer_filepath) == FLIGHTBOX_FILE_FORMAT:
            self._init_flightbox_file(dump_initial_cryptainer=dump_initial_cryptainer)
            return

        # Dry run, else a cryptainer unfit for its file format would only fail after the whole payload was streamed
        dump_to_document_bytes(self._wip_cryptainer, format=_get_written_cryptainer_file_format(cryptainer_filepath))

        if self._overwrite:  # Before the payload file is truncated, so that a leftover which can't be deleted
            # leaves the previous cryptainer whole; the savegame is then created exclusively, never through a link
            _remove_leftover_temporary_file(self._cryptainer_filepath_temp)

        # Leaves existing file as is on failure
        self._output_data_stream = _PayloadFileWriter(
            self._offloaded_file_path, sync_interval=self._sync_interval, exclusive=not self._overwrite
        )

        try:
            self._encryption_pipeline.set_output_stream(self._output_data_stream)
            if dump_initial_cryptainer:  # Savegame in case the stream is broken before finalization
                self._dump_current_cryptainer_to_filesystem(is_temporary=True)  # Leaves no partial file on failure
                self._has_initial_cryptainer = True
        except BaseException:
            self._abort()  # Else leak of open file, and orphan payload (since storage only lists cryptainer files)
            raise

    def _init_flightbox_file(self, dump_initial_cryptainer):
        self._is_flightbox_file = True
        # Serialized before the file is opened, so that a cryptainer unfit for a flightbox file creates no file
        head_bytes = dump_flightbox_document(build_flightbox_head(self._wip_cryptainer))
        if self._overwrite:  # Then created exclusively, so that a link at the temporary name is never followed
            _remove_leftover_temporary_file(self._cryptainer_filepath_temp)
        self._output_data_stream = FlightboxFileStreamWriter(
            self._cryptainer_filepath_temp,
            head_bytes=head_bytes,
            exclusive=True,
            sync_interval=self._sync_interval,
        )
        self._has_initial_cryptainer = dump_initial_cryptainer  # The head is the initial cryptainer
        try:
            self._encryption_pipeline.set_output_stream(self._output_data_stream)
        except BaseException:
            self._abort()
            raise

    def _finalize_flightbox_file(self):
        tail_bytes = dump_flightbox_document(self._wip_cryptainer)
        self._output_data_stream.finish(tail_bytes)  # Committed to the storage device, then closed
        if self._overwrite:
            os.replace(self._cryptainer_filepath_temp, self._cryptainer_filepath)
        else:  # Refuses a final file appeared during the recording, the temporary file being then kept
            _rename_without_replacing(self._cryptainer_filepath_temp, self._cryptainer_filepath)

    def _dump_current_cryptainer_to_filesystem(self, is_temporary):
        if is_temporary:
            dump_cryptainer_to_filesystem(
                self._cryptainer_filepath_temp,
                cryptainer=self._wip_cryptainer,
                offload_payload_ciphertext=False,  # Payload is ALREADY offloaded separately
                overwrite=False,  # Created exclusively, any leftover having been deleted in __init__()
            )
        else:
            # Committed to the storage device before the temporary cryptainer is deleted, so that after a crash one
            # of them always describes the payload file (committed before)
            cryptainer_bytes = dump_to_document_bytes(
                self._wip_cryptainer, format=_get_written_cryptainer_file_format(self._cryptainer_filepath)
            )
            _write_bytes_or_delete_file(
                self._cryptainer_filepath,
                cryptainer_bytes,
                commit_to_storage_device=True,
                exclusive=not self._overwrite,
            )
        if not is_temporary:  # Cleanup temporary cryptainer
            try:
                self._cryptainer_filepath_temp.unlink()  # TODO use missing_ok=True later with python3.8
            except FileNotFoundError:
                pass

    def _abort(self):
        """Switch to the failed state, close the payload file, and delete it unless an initial cryptainer
        was dumped (both being then kept for recovery)."""
        self._is_failed = True
        with suppress(OSError):  # A cleanup failure must not replace the original error
            self._output_data_stream.close()
        if not self._has_initial_cryptainer:
            with suppress(OSError):
                if self._is_flightbox_file:  # Its temporary file holds the whole recording
                    self._cryptainer_filepath_temp.unlink(missing_ok=True)
                else:
                    self._offloaded_file_path.unlink(missing_ok=True)

    def _ensure_still_open(self):
        if self._is_failed:
            raise EncryptionError(
                "Cryptainer encryption pipeline for %s has failed, it can't be used anymore"
                % self._cryptainer_filepath.name
            )
        if self._is_finalized:
            raise EncryptionError(
                "Cryptainer encryption pipeline for %s is already finalized" % self._cryptainer_filepath.name
            )

    def encrypt_chunk(self, chunk: bytes):
        self._ensure_still_open()
        try:
            self._encryption_pipeline.encrypt_chunk(chunk)
        except BaseException:
            self._abort()
            raise

    def finalize_cryptainer(self):
        """Finish the encryption: flush the offloaded payload ciphertext, add the integrity tags to the cryptainer,
        and write it to its final path. The pipeline then refuses further calls."""
        self._ensure_still_open()
        try:
            self._encryption_pipeline.finalize()  # The payload pipeline keeps its name, it makes no cryptainer
            if not self._is_flightbox_file:  # A flightbox file gets its tail before being closed
                self._output_data_stream.commit()  # Before the finished cryptainer refers to it
                self._output_data_stream.close()  # Important

            payload_integrity_tags = self._encryption_pipeline.get_payload_integrity_tags()

            self._cryptainer_encryptor.add_authentication_data_to_cryptainer(
                self._wip_cryptainer, payload_integrity_tags
            )
            if self._is_flightbox_file:
                self._finalize_flightbox_file()
            else:
                self._dump_current_cryptainer_to_filesystem(is_temporary=False)  # Leaves no partial file on failure
        except BaseException:
            self._abort()
            raise
        self._is_finalized = True

    def finalize(self):
        """Removed: renamed to :meth:`finalize_cryptainer`, the name shared by the flightbox implementations.
        Kept only to raise an error naming the replacement, and leaves the pipeline untouched."""
        raise RuntimeError(
            "CryptainerEncryptionPipeline.finalize() was renamed, call finalize_cryptainer() instead"
        )

    def __init_subclass__(cls, **kwargs):
        # The library only calls finalize_cryptainer(), so an override of finalize() would silently never run
        super().__init_subclass__(**kwargs)
        if "finalize" in vars(cls):
            raise TypeError(
                "%s overrides finalize(), which was renamed: override finalize_cryptainer() instead" % cls.__qualname__
            )

    def abort(self):
        """Give up an encryption which can't be completed (e.g. its payload source is broken), as if a chunk
        had failed. No-op if the pipeline is already finalized or failed."""
        if not (self._is_finalized or self._is_failed):
            self._abort()

    def __del__(self):
        # Emergency closing of open file on deletion
        if self._output_data_stream is not None and not self._output_data_stream.closed:
            logger.error(
                "Encountered abnormal open file in __del__ of CryptainerEncryptionPipeline: %s"
                % self._output_data_stream
            )
            self._output_data_stream.close()

