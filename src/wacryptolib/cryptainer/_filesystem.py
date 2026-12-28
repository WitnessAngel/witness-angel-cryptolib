# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

from contextlib import suppress
import os
from pathlib import Path

from wacryptolib.cryptainer import CRYPTAINER_TEMP_SUFFIX, OFFLOADED_PAYLOAD_FILENAME_SUFFIX, \
    OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER, PAYLOAD_CIPHERTEXT_LOCATIONS, _get_cryptainer_inline_ciphertext_value, \
    FLIGHTBOX_FILE_FORMAT, FLIGHTBOX_FILE_LABEL, read_flightbox_file, write_flightbox_file, is_flightbox_file_content
from wacryptolib.cryptainer._flightbox_file import _ensure_paths_not_existing, _ensure_flightbox_file_replaceable
from wacryptolib.exceptions import SchemaValidationError
from wacryptolib.utilities import DocumentFormat, dump_to_document_bytes, get_recognized_extension, \
    load_from_document_bytes, FLIGHTBOX_FILE_EXTENSION


def _get_offloaded_file_path(cryptainer_filepath: Path):
    """We also support, discreetly, TEMPORARY cryptainers"""
    return cryptainer_filepath.parent.joinpath(
        _get_final_cryptainer_filename(cryptainer_filepath) + OFFLOADED_PAYLOAD_FILENAME_SUFFIX
    )


def _get_final_cryptainer_filename(cryptainer_filepath) -> str:
    """Return the filename of a cryptainer, without its potential temporary suffix.

    A single temporary suffix is removed, so "x.crypt.json~~" is the temporary file of "x.crypt.json~"; but since
    such a final filename would itself be taken for a temporary one, it must not be used for cryptainers."""
    filename = Path(cryptainer_filepath).name
    if filename.endswith(CRYPTAINER_TEMP_SUFFIX):
        filename = filename[: -len(CRYPTAINER_TEMP_SUFFIX)]
    return filename


def _has_finished_sibling_cryptainer(cryptainer_filepath) -> bool:
    """Whether a temporary DOCUMENT cryptainer ("x.crypt.json~", "x.crypt.cbor~", legacy "x.crypt~") lies next to the
    finished cryptainer of its final name, in which case their shared payload file belongs to the finished one (it
    is a stale savegame, e.g. left by a crash between the final dump and the deletion of the savegame).

    Always False for finished cryptainers and for flightbox files, which hold their own ciphertext."""
    cryptainer_filepath = Path(cryptainer_filepath)
    if not cryptainer_filepath.name.endswith(CRYPTAINER_TEMP_SUFFIX) or _is_flightbox_filename(cryptainer_filepath):
        return False
    return os.path.lexists(cryptainer_filepath.with_name(_get_final_cryptainer_filename(cryptainer_filepath)))


def _get_cryptainer_target_paths(cryptainer_filepath, *, offload_payload_ciphertext: bool, is_streamed: bool) -> list:
    """Return the paths of the files that a write of a cryptainer to `cryptainer_filepath` creates or replaces: the
    cryptainer file, its offloaded payload file (document formats, when offloaded or streamed), and its temporary
    file "<name>~" (when streamed, and always for flightbox files)."""
    cryptainer_filepath = Path(cryptainer_filepath)
    target_paths = [cryptainer_filepath]
    is_flightbox_file = _is_flightbox_filename(cryptainer_filepath)
    if not is_flightbox_file and (offload_payload_ciphertext or is_streamed):
        target_paths.append(_get_offloaded_file_path(cryptainer_filepath))
    if is_flightbox_file or is_streamed:
        target_paths.append(cryptainer_filepath.with_name(cryptainer_filepath.name + CRYPTAINER_TEMP_SUFFIX))
    return target_paths


def _ensure_cryptainer_targets_not_existing(
    cryptainer_filepath, *, offload_payload_ciphertext: bool, is_streamed: bool
) -> None:
    """Raise FileExistsError, naming it, for the first existing target of a write of a cryptainer (see
    `_get_cryptainer_target_paths()`); a dangling symlink counts as existing."""
    _ensure_paths_not_existing(
        _get_cryptainer_target_paths(
            cryptainer_filepath, offload_payload_ciphertext=offload_payload_ciphertext, is_streamed=is_streamed
        )
    )


def _ensure_cryptainer_targets_writable(
    cryptainer_filepath, *, offload_payload_ciphertext: bool, is_streamed: bool
) -> None:
    """Raise PermissionError (or another OSError), naming it, for the first existing target of an overwriting write
    of a cryptainer which this write would fail to replace, so that the previous cryptainer is left whole.

    The existing cryptainer file of a document format, then its payload file (when offloaded or streamed), is
    opened for writing without being truncated, then closed at once: this fails for a file with the read-only
    attribute (Windows), the mode 0444 (POSIX), or locked by another program. A flightbox file is only replaced by a
    rename, which fails only for a file with the read-only attribute, on Windows (see
    `_ensure_flightbox_file_replaceable()`). Missing targets (dangling symlinks included) are accepted."""
    cryptainer_filepath = Path(cryptainer_filepath)
    if _is_flightbox_filename(cryptainer_filepath):
        _ensure_flightbox_file_replaceable(cryptainer_filepath)
        return
    target_paths = [cryptainer_filepath]
    if offload_payload_ciphertext or is_streamed:
        target_paths.append(_get_offloaded_file_path(cryptainer_filepath))
    for target_path in target_paths:
        try:
            with open(os.fspath(target_path), "r+b"):  # Needs write access, but neither truncates nor writes
                pass
        except FileNotFoundError:
            continue


def _write_bytes_or_delete_file(
    filepath: Path, data: bytes, commit_to_storage_device: bool = False, exclusive: bool = False
) -> None:
    """Write a whole file, and delete it if this write fails, so that no partial file remains.

    With `commit_to_storage_device`, the file is flushed and committed (`os.fsync()`) before being closed. With
    `exclusive`, an existing file (even one appearing meanwhile) is refused with FileExistsError instead of being
    truncated.

    A file which couldn't even be opened for writing (e.g. a read-only existing one) is left untouched."""
    output_stream = open(filepath, mode="xb" if exclusive else "wb")
    try:
        with output_stream:  # Its closing may fail too (e.g. disk full when flushing)
            output_stream.write(data)
            if commit_to_storage_device:
                output_stream.flush()
                os.fsync(output_stream.fileno())
    except BaseException:
        with suppress(OSError):  # A cleanup failure must not replace the original error
            filepath.unlink(missing_ok=True)
        raise


def _get_written_cryptainer_file_format(cryptainer_filepath) -> str:
    """Flightbox file for a filename (without temporary suffix) ending with ".flightbox" in any letter case,
    WA-CBOR for one ending with ".cbor", else Extended JSON (".crypt.json", legacy ".crypt", and ad-hoc names
    without these suffixes)."""
    extension = get_recognized_extension(_get_final_cryptainer_filename(cryptainer_filepath))
    if extension == FLIGHTBOX_FILE_EXTENSION:
        return FLIGHTBOX_FILE_FORMAT
    if extension in (".cbor", ".crypt.cbor"):
        return DocumentFormat.CBOR
    return DocumentFormat.JSON


def _is_flightbox_filename(cryptainer_filepath) -> bool:
    """Whether a filename (without temporary suffix) ends with ".flightbox", in any letter case."""
    return get_recognized_extension(_get_final_cryptainer_filename(cryptainer_filepath)) == FLIGHTBOX_FILE_EXTENSION


def _is_flightbox_file(cryptainer_filepath: Path) -> bool:
    """Whether a file is read as a flightbox file: by its name, or by its label when its name (without temporary
    suffix) has no recognized extension."""
    if _is_flightbox_filename(cryptainer_filepath):
        return True
    if get_recognized_extension(_get_final_cryptainer_filename(cryptainer_filepath)):
        return False  # Document extensions decide the format, and document reading refuses flightbox content
    with open(cryptainer_filepath, "rb") as stream:
        return is_flightbox_file_content(stream.read(len(FLIGHTBOX_FILE_LABEL)))


def _add_flightbox_findings_to_report(cryptainer_filepath: Path, findings, operation_report) -> None:
    from wacryptolib.cryptainer import DecryptionErrorType  # LAZY import, since the decryptor is imported later

    for finding in findings:  # Same criticity values in both
        operation_report.add_entry(
            entry_type=DecryptionErrorType.FLIGHTBOX_FILE_ERROR,
            entry_message="Flightbox file '%s', at offset %d: %s"
            % (cryptainer_filepath.name, finding.offset, finding.message),
            entry_criticity=finding.criticity,
        )


def dump_cryptainer_to_filesystem(
    cryptainer_filepath: Path, cryptainer: dict, offload_payload_ciphertext=True, *, overwrite: bool = False
) -> None:
    """Dump a cryptainer to a file path.

    Unless `overwrite` is True, an existing target (the cryptainer file, its offloaded payload file if
    `offload_payload_ciphertext`, and the temporary file "<name>~" of a flightbox file) is refused with a
    FileExistsError naming it, before anything is serialized or written, and left untouched; the files are created
    exclusively, so that a target appearing meanwhile (e.g. written by another process) is refused too.

    With `overwrite`, an existing cryptainer file or payload file which can't be opened for writing (read-only
    attribute on Windows, mode 0444 on POSIX systems, file locked by another program), and on Windows an existing
    flightbox file with the read-only attribute, is refused with a PermissionError naming it, at the same point,
    so that the previous cryptainer is left whole instead of losing its rewritten payload file.

    The cryptainer is written as a flightbox file if the filename, without its potential temporary suffix "~", ends
    with ".flightbox", in WA-CBOR if it ends with ".cbor" (both in any letter case), else in Extended JSON; it is
    written at the exact path given.

    If `offload_payload_ciphertext`, actual encrypted payload is dumped to a separate bytes file nearby the cryptainer.

    The payload file is written first, so that a cryptainer file never points to a missing or partial payload.
    If a write fails, the partial file and the payload file just written are deleted. With `overwrite`, existing files
    are rewritten, which is not an atomic replacement: cryptainer files overwritten until a failure are lost.

    A flightbox file holds its ciphertext, so `offload_payload_ciphertext` has no effect on it: the cryptainer must
    be FINISHED and hold an inline ciphertext, and it is written as a temporary file, renamed once complete (see
    `write_flightbox_file()`), so that a failure leaves an existing file untouched.
    """
    cryptainer_filepath = Path(cryptainer_filepath)
    cryptainer_file_format = _get_written_cryptainer_file_format(cryptainer_filepath)
    if cryptainer_file_format == FLIGHTBOX_FILE_FORMAT:
        write_flightbox_file(
            cryptainer_filepath,
            cryptainer,
            payload_ciphertext=_get_cryptainer_inline_ciphertext_value(cryptainer),
            overwrite=overwrite,
        )
        return
    if overwrite:  # Before any serialization or write, since the payload file would be rewritten first
        _ensure_cryptainer_targets_writable(
            cryptainer_filepath, offload_payload_ciphertext=offload_payload_ciphertext, is_streamed=False
        )
    else:
        _ensure_cryptainer_targets_not_existing(
            cryptainer_filepath, offload_payload_ciphertext=offload_payload_ciphertext, is_streamed=False
        )
    if offload_payload_ciphertext:
        payload_ciphertext = _get_cryptainer_inline_ciphertext_value(cryptainer)
        cryptainer = cryptainer.copy()  # Shallow copy, since we DO NOT touch original dict here!
        cryptainer["payload_ciphertext_struct"] = OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER
    cryptainer_bytes = dump_to_document_bytes(cryptainer, format=cryptainer_file_format)  # Fails before any write
    offloaded_file_path = None
    if offload_payload_ciphertext:
        offloaded_file_path = _get_offloaded_file_path(cryptainer_filepath)
        _write_bytes_or_delete_file(offloaded_file_path, payload_ciphertext, exclusive=not overwrite)
    try:
        _write_bytes_or_delete_file(cryptainer_filepath, cryptainer_bytes, exclusive=not overwrite)
    except BaseException:
        if offloaded_file_path:  # Else orphan, since storage only lists cryptainer files; it was written by this call
            with suppress(OSError):
                offloaded_file_path.unlink(missing_ok=True)
        raise


def load_cryptainer_from_filesystem(
    cryptainer_filepath: Path, include_payload_ciphertext=True, operation_report=None
) -> dict:
    """Load a cryptainer from a file path, potentially loading its offloaded ciphertext from a separate nearby bytes file.

    The cryptainer is read in the format given by the extension of its filename, without its potential temporary
    suffix "~" (Extended JSON for ".crypt.json" and legacy ".crypt", WA-CBOR for ".crypt.cbor", flightbox file for
    ".flightbox", in any letter case), else in the format detected from its content (flightbox files being
    recognized by their label).

    Extended JSON is read strictly: a cryptainer holding an object with a key given twice, or a bare NaN, Infinity or
    -Infinity constant, raises ExtendedJsonDecodingError, as WA-CBOR cryptainers with a duplicate map key raise
    WaCborDecodingError.

    A flightbox file gives its last complete document, with the ciphertext of its chunks. Its findings (damaged
    items, inconsistent documents...) are always logged, and also added to the `operation_report` if one is given,
    with the entry type FLIGHTBOX_FILE_ERROR.

    Field `payload_ciphertext` is only present in result dict if `include_payload_ciphertext` is True.
    """
    cryptainer_filepath = Path(cryptainer_filepath)
    if _is_flightbox_file(cryptainer_filepath):
        content = read_flightbox_file(cryptainer_filepath, include_payload_ciphertext=include_payload_ciphertext)
        if operation_report is not None:
            _add_flightbox_findings_to_report(cryptainer_filepath, content.findings, operation_report)
        cryptainer = content.cryptainer
        if include_payload_ciphertext:
            cryptainer["payload_ciphertext_struct"] = dict(
                ciphertext_location=PAYLOAD_CIPHERTEXT_LOCATIONS.INLINE, ciphertext_value=content.payload_ciphertext
            )
        else:
            del cryptainer["payload_ciphertext_struct"]  # Same as for other cryptainers
        return cryptainer

    cryptainer_bytes = cryptainer_filepath.read_bytes()
    cryptainer = load_from_document_bytes(
        cryptainer_bytes, filename=_get_final_cryptainer_filename(cryptainer_filepath), strict_json=True
    )

    if include_payload_ciphertext:
        if (
            "payload_ciphertext_struct" not in cryptainer
        ):  # Early error before we have a chance to validate the whole cryptainer...
            raise SchemaValidationError("Cryptainer has no root field 'payload_ciphertext_struct'")

        if cryptainer["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER:
            offloaded_file_path = _get_offloaded_file_path(cryptainer_filepath)
            ciphertext_value = offloaded_file_path.read_bytes()
            cryptainer["payload_ciphertext_struct"] = dict(
                ciphertext_location=PAYLOAD_CIPHERTEXT_LOCATIONS.INLINE, ciphertext_value=ciphertext_value
            )
    else:
        del cryptainer["payload_ciphertext_struct"]  # Ensure that a nasty error pops if we try to access it

    return cryptainer


def delete_cryptainer_from_filesystem(cryptainer_filepath):
    """Delete a cryptainer file and its potential offloaded payload file.

    A flightbox file (by its name) has no payload file: a file named after it with ".payload" is left untouched.

    A temporary cryptainer ("x.crypt.json~") lying next to its finished cryptainer ("x.crypt.json") is a stale
    savegame, whose payload file is the one of the finished cryptainer: only the temporary file is deleted."""
    has_finished_sibling = _has_finished_sibling_cryptainer(cryptainer_filepath)  # Before any deletion
    os.remove(cryptainer_filepath)  # TODO - additional retries if file access error?
    if has_finished_sibling or _is_flightbox_filename(cryptainer_filepath):
        return
    offloaded_file_path = _get_offloaded_file_path(cryptainer_filepath)
    if offloaded_file_path.exists():
        # We don't care about OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER here, we go the quick way
        os.remove(offloaded_file_path)


def get_cryptainer_size_on_filesystem(cryptainer_filepath):
    """Return the total size in bytes occupied by a cryptainer and its potential offloaded payload file.

    A flightbox file (by its name) has no payload file: a file named after it with ".payload" is not counted. Nor is
    the payload file of a stale temporary cryptainer lying next to its finished cryptainer, which owns it (see
    `delete_cryptainer_from_filesystem()`)."""
    cryptainer_filepath = Path(cryptainer_filepath)
    size = cryptainer_filepath.stat().st_size  # FIXME - Might fail if file got deleted concurrently
    if _is_flightbox_filename(cryptainer_filepath) or _has_finished_sibling_cryptainer(cryptainer_filepath):
        return size
    offloaded_file_path = _get_offloaded_file_path(cryptainer_filepath)
    if offloaded_file_path.exists():
        # We don't care about OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER here, we go the quick way
        size += offloaded_file_path.stat().st_size
    return size