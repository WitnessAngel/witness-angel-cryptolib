# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Flightbox files: a single append-only file holding a cryptainer and its payload ciphertext.

The file is a CBOR sequence (RFC 8742): a label (RFC 9277), the STARTED cryptainer document ("head"), the
ciphertext as byte strings ("chunks"), then the FINISHED cryptainer document ("tail") and potential later
FINISHED documents ("amendments"). Documents are WA-CBOR, with the offloaded payload marker.

See docs/specifications/flightbox_file_format.md for the normative specification.
"""

from collections import namedtuple
from contextlib import suppress
import errno
import io
import os
from pathlib import Path
import stat
import struct
import time
from typing import Iterable, Optional

from wacryptolib.cryptainer import CRYPTAINER_STATES, CRYPTAINER_TEMP_SUFFIX, DEFAULT_DATA_CHUNK_SIZE, \
    OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER, logger
from wacryptolib.exceptions import FlightboxFileError
from wacryptolib.utilities import FLIGHTBOX_FILE_LABEL
from wacryptolib.utilities.wacbor import WaCborDecodingError, WaCborError, WaCborTruncationError, \
    _dump_value_to_cbor_bytes, _scan_well_formed_item, dump_to_cbor_bytes, load_from_cbor_bytes

FLIGHTBOX_FILE_LABEL_TAG = 0x57414353  # 1463894867, ASCII "WACS"
assert FLIGHTBOX_FILE_LABEL == b"\xd9\xd9\xf8" + b"\xda" + struct.pack(">I", FLIGHTBOX_FILE_LABEL_TAG) + b"\x43BOR"

MAX_FLIGHTBOX_DOCUMENT_SIZE = 16 * 1024**2  # Encoded size of a cryptainer document of a flightbox file

_MAJOR_BYTES = 2
_MAJOR_MAP = 5


class FLIGHTBOX_FINDING_CRITICITIES:  # Same values as DecryptionErrorCriticity
    WARNING = "WARNING"
    ERROR = "ERROR"


FlightboxFileFinding = namedtuple("FlightboxFileFinding", ["criticity", "offset", "message"])


class FlightboxFileContent:
    """Result of the reading of a flightbox file.

    `cryptainer` is its last complete document (with the offloaded payload marker), `payload_ciphertext` the
    concatenation of the content of its chunks (None if not asked), and `findings` the list of problems found,
    in file order."""

    def __init__(self, cryptainer, payload_ciphertext, ciphertext_size, document_count, findings):
        self.cryptainer = cryptainer
        self.payload_ciphertext = payload_ciphertext
        self.ciphertext_size = ciphertext_size
        self.document_count = document_count
        self.findings = findings

    def get_error_findings(self) -> list:
        return [finding for finding in self.findings if finding.criticity == FLIGHTBOX_FINDING_CRITICITIES.ERROR]


def encode_flightbox_chunk_header(length: int) -> bytes:
    """Return the header of a chunk of `length` ciphertext bytes: the head of a CBOR byte string, in its shortest
    form."""
    if length < 0:
        raise ValueError("Negative chunk length %d" % length)
    if length < 24:
        return bytes([0x40 | length])
    if length < 0x100:
        return struct.pack(">BB", 0x58, length)
    if length < 0x10000:
        return struct.pack(">BH", 0x59, length)
    if length < 0x100000000:
        return struct.pack(">BI", 0x5A, length)
    return struct.pack(">BQ", 0x5B, length)


# --- Late fields and consistency check ---

_LAYER_SIGNATURE_LIST_KEYS = ("payload_ciphertext_signatures", "payload_signatures")  # Current and legacy names
_SIGNATURE_LATE_KEYS = ("payload_digest_value", "payload_signature_struct")
_MISSING = object()


def _copy_signature_list_without_late_fields(signatures):
    if not isinstance(signatures, list):
        return signatures
    return [
        {key: value for key, value in entry.items() if key not in _SIGNATURE_LATE_KEYS}
        if isinstance(entry, dict)
        else entry
        for entry in signatures
    ]


def _reset_late_fields(tree, for_head: bool):
    """Return a copy of a cryptainer tree without its late fields (those written at finalization), leaving the
    argument untouched. Accepts trees of any shape: unexpected values are left as they are.

    With `for_head`, the late fields get their values of a STARTED cryptainer instead (state "STARTED",
    `payload_macs` None) and the payload ciphertext struct is the offloaded marker; else they are removed."""
    result = dict(tree)
    if for_head:
        result["cryptainer_state"] = CRYPTAINER_STATES.STARTED
        result["payload_ciphertext_struct"] = dict(OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER)
    else:
        result.pop("cryptainer_state", None)
    layers = result.get("payload_cipher_layers")
    if isinstance(layers, list):
        new_layers = []
        for layer in layers:
            if isinstance(layer, dict):
                layer = dict(layer)
                if for_head:
                    layer["payload_macs"] = None
                else:
                    layer.pop("payload_macs", None)
                for key in _LAYER_SIGNATURE_LIST_KEYS:
                    if key in layer:
                        layer[key] = _copy_signature_list_without_late_fields(layer[key])
            new_layers.append(layer)
        result["payload_cipher_layers"] = new_layers
    if "payload_plaintext_signatures" in result:
        result["payload_plaintext_signatures"] = _copy_signature_list_without_late_fields(
            result["payload_plaintext_signatures"]
        )
    return result


def build_flightbox_head(cryptainer: dict) -> dict:
    """Return the STARTED document which a streamed recording of this cryptainer would have written as head."""
    return _reset_late_fields(cryptainer, for_head=True)


def _get_comparison_encoding(value):
    """Deterministic WA-CBOR encoding of a value, so that equal encodings mean equal values (one NaN, and 1,
    1.0 and True all different); a value which can't be encoded is different from everything.

    The value is encoded as it is, without being wrapped in an array, which would push a document of the maximal
    nesting depth beyond it."""
    try:
        return _dump_value_to_cbor_bytes(value)
    except WaCborError:
        return object()


def _late_values_are_equal(first, second):
    """Whether two late values, possibly _MISSING, are equal: a field missing from both documents is unchanged, and
    one missing from one document only is changed."""
    if first is _MISSING or second is _MISSING:
        return first is second
    return _get_comparison_encoding(first) == _get_comparison_encoding(second)


def _find_first_difference(first, second, path=""):
    """Return the path of the first difference between two trees, or None if they are equal."""
    if _get_comparison_encoding(first) == _get_comparison_encoding(second):
        return None
    if isinstance(first, dict) and isinstance(second, dict):
        for key in sorted(set(first) | set(second), key=repr):
            subpath = "%s.%s" % (path, key) if path else str(key)
            if key not in first or key not in second:
                return subpath
            difference = _find_first_difference(first[key], second[key], subpath)
            if difference:
                return difference
    elif isinstance(first, list) and isinstance(second, list) and len(first) == len(second):
        for index, (first_item, second_item) in enumerate(zip(first, second)):
            difference = _find_first_difference(first_item, second_item, "%s[%d]" % (path, index))
            if difference:
                return difference
    return path or "(whole document)"


def _collect_late_values(tree) -> tuple:
    """Return two dicts, path -> value: the MAC tags and digests (which must stay equal between FINISHED
    documents), and the signature structs (which may only be added)."""
    fixed_values, signature_values = {}, {}

    def _collect_signatures(signatures, path):
        if not isinstance(signatures, list):
            return
        for index, entry in enumerate(signatures):
            if not isinstance(entry, dict):
                continue
            entry_path = "%s[%d]" % (path, index)
            fixed_values[entry_path + ".payload_digest_value"] = entry.get("payload_digest_value", _MISSING)
            if "payload_signature_struct" in entry:
                signature_values[entry_path + ".payload_signature_struct"] = entry["payload_signature_struct"]

    layers = tree.get("payload_cipher_layers")
    if isinstance(layers, list):
        for index, layer in enumerate(layers):
            if not isinstance(layer, dict):
                continue
            layer_path = "payload_cipher_layers[%d]" % index
            fixed_values[layer_path + ".payload_macs"] = layer.get("payload_macs", _MISSING)
            for key in _LAYER_SIGNATURE_LIST_KEYS:
                _collect_signatures(layer.get(key), "%s.%s" % (layer_path, key))
    _collect_signatures(tree.get("payload_plaintext_signatures"), "payload_plaintext_signatures")
    return fixed_values, signature_values


def _check_document_states_and_consistency(documents) -> list:
    """Check a list of (offset, document) pairs, in file order, and return the list of error findings."""
    findings = []

    def _add_error(offset, message):
        findings.append(FlightboxFileFinding(FLIGHTBOX_FINDING_CRITICITIES.ERROR, offset, message))

    for index, (offset, document) in enumerate(documents):
        expected_state = CRYPTAINER_STATES.STARTED if index == 0 else CRYPTAINER_STATES.FINISHED
        state = document.get("cryptainer_state", _MISSING)
        if state != expected_state:
            _add_error(
                offset,
                "Document at offset %d has cryptainer_state %s instead of %r"
                % (offset, "missing" if state is _MISSING else repr(state), expected_state),
            )
        if not index:
            continue

        previous_offset, previous_document = documents[index - 1]
        difference = _find_first_difference(
            _reset_late_fields(previous_document, for_head=False), _reset_late_fields(document, for_head=False)
        )
        if difference:
            _add_error(
                offset,
                "Document at offset %d differs from the document at offset %d, at %s"
                % (offset, previous_offset, difference),
            )

        if (
            previous_document.get("cryptainer_state") == CRYPTAINER_STATES.FINISHED
            and state == CRYPTAINER_STATES.FINISHED
        ):
            previous_fixed_values, previous_signatures = _collect_late_values(previous_document)
            fixed_values, signatures = _collect_late_values(document)
            for path in sorted(set(previous_fixed_values) | set(fixed_values)):
                previous_fixed_value = previous_fixed_values.get(path, _MISSING)
                if not _late_values_are_equal(previous_fixed_value, fixed_values.get(path, _MISSING)):
                    _add_error(
                        offset,
                        "Document at offset %d changes %s, set by the document at offset %d"
                        % (offset, path, previous_offset),
                    )
            for path, previous_value in sorted(previous_signatures.items()):
                if path not in signatures:
                    _add_error(
                        offset,
                        "Document at offset %d removes %s, present in the document at offset %d"
                        % (offset, path, previous_offset),
                    )
                elif _get_comparison_encoding(previous_value) != _get_comparison_encoding(signatures[path]):
                    _add_error(
                        offset,
                        "Document at offset %d replaces %s, present in the document at offset %d"
                        % (offset, path, previous_offset),
                    )
    return findings


# --- Reader ---


class _DocumentTooLongError(WaCborDecodingError):
    pass


class _ItemStop(Exception):
    """Internal: reading stops at an item, with a finding (or a refusal, if no head was read yet)."""

    def __init__(self, criticity, offset, message):
        super().__init__(message)
        self.finding = FlightboxFileFinding(criticity, offset, message)


def _is_temporary_filename(filename) -> bool:
    return str(filename).endswith(CRYPTAINER_TEMP_SUFFIX)


def _read_exactly(stream, count) -> bytes:
    data = stream.read(count)
    if len(data) != count:  # The file shrank while being read
        raise FlightboxFileError("Flightbox file shrank while being read")
    return data


class _FlightboxFileReader:
    def __init__(self, stream, file_size, include_payload_ciphertext, ciphertext_output=None):
        self._stream = stream
        self._file_size = file_size
        self._include_payload_ciphertext = include_payload_ciphertext
        self._ciphertext_output = ciphertext_output  # Receives the content of the chunks, block by block
        self._documents = []  # (offset, document) pairs
        self._ciphertext_ranges = []  # (offset, count) of the content of each chunk, read once the file is scanned
        self._ciphertext_size = 0

    def _read_at(self, offset, count) -> bytes:
        self._stream.seek(offset)
        return _read_exactly(self._stream, count)

    def _stop(self, criticity, offset, message):
        raise _ItemStop(criticity, offset, message)

    def _add_ciphertext(self, offset, count):
        self._ciphertext_size += count
        if self._include_payload_ciphertext and count:
            self._ciphertext_ranges.append((offset, count))
        if self._ciphertext_output is not None:
            end = offset + count
            while offset < end:
                block = self._read_at(offset, min(end - offset, DEFAULT_DATA_CHUNK_SIZE))
                self._ciphertext_output.write(block)
                offset += len(block)

    def _read_ciphertext(self) -> bytes:
        """Read the content of the chunks into a single buffer, preallocated with the size of the ciphertext.

        This buffer is the one of a BytesIO, which gives it as bytes without copy when it is not shared, so that
        the ciphertext is never held twice in memory."""
        if self._ciphertext_size <= 1:  # Copied by BytesIO.getvalue() anyway
            return b"".join(self._read_at(offset, count) for offset, count in self._ciphertext_ranges)
        buffer = io.BytesIO()
        buffer.seek(self._ciphertext_size - 1)
        buffer.write(b"\0")  # Allocates the buffer
        with buffer.getbuffer() as view:  # Every view must be released before getvalue(), else it copies
            position = 0
            for offset, count in self._ciphertext_ranges:
                self._stream.seek(offset)
                end = position + count
                while position < end:
                    with view[position:end] as target:
                        read_count = self._stream.readinto(target)
                    if not read_count:  # The file shrank while being read
                        raise FlightboxFileError("Flightbox file shrank while being read")
                    position += read_count
        assert position == self._ciphertext_size, (position, self._ciphertext_size)
        return buffer.getvalue()

    def _read_chunk(self, offset, initial):
        additional_info = initial & 0x1F
        if additional_info > 27:
            self._stop(
                FLIGHTBOX_FINDING_CRITICITIES.ERROR,
                offset,
                "Invalid item at offset %d: byte string of indefinite length or with reserved additional information"
                % offset,
            )
        argument_size = 0 if additional_info < 24 else 1 << (additional_info - 24)
        content_offset = offset + 1 + argument_size
        if content_offset > self._file_size:
            self._stop(
                FLIGHTBOX_FINDING_CRITICITIES.WARNING, offset, "Incomplete chunk at offset %d, cut in its header" % offset
            )
        if additional_info < 24:
            length = additional_info
        else:
            length = int.from_bytes(self._read_at(offset + 1, argument_size), "big")
        available = min(length, self._file_size - content_offset)
        self._add_ciphertext(content_offset, available)
        if available < length:
            self._stop(
                FLIGHTBOX_FINDING_CRITICITIES.WARNING,
                offset,
                "Incomplete chunk at offset %d, %d of its %d bytes present" % (offset, available, length),
            )
        return content_offset + length

    def _read_document(self, offset, initial):
        buffer = bytearray([initial])  # Already read
        maximum_end = min(MAX_FLIGHTBOX_DOCUMENT_SIZE, self._file_size - offset)

        def _ensure_available(end):
            if end > MAX_FLIGHTBOX_DOCUMENT_SIZE:
                raise _DocumentTooLongError("Document longer than %d bytes" % MAX_FLIGHTBOX_DOCUMENT_SIZE)
            if end > maximum_end:
                raise WaCborTruncationError("Truncated document")
            if end > len(buffer):
                self._stream.seek(offset + len(buffer))
                buffer.extend(_read_exactly(self._stream, end - len(buffer)))

        try:
            end = _scan_well_formed_item(buffer, 0, ensure_available=_ensure_available)
        except _DocumentTooLongError:
            self._stop(
                FLIGHTBOX_FINDING_CRITICITIES.ERROR,
                offset,
                "Invalid document at offset %d: longer than %d bytes" % (offset, MAX_FLIGHTBOX_DOCUMENT_SIZE),
            )
        except WaCborTruncationError:
            self._stop(FLIGHTBOX_FINDING_CRITICITIES.WARNING, offset, "Incomplete document at offset %d" % offset)
        except WaCborDecodingError as exc:
            self._stop(
                FLIGHTBOX_FINDING_CRITICITIES.ERROR, offset, "Invalid document at offset %d: %s" % (offset, exc)
            )

        try:
            document = load_from_cbor_bytes(bytes(buffer[:end]))
        except WaCborDecodingError as exc:
            self._stop(
                FLIGHTBOX_FINDING_CRITICITIES.ERROR, offset, "Invalid document at offset %d: %s" % (offset, exc)
            )
        assert isinstance(document, dict), type(document)  # Its initial byte is the one of a map
        if document.get("payload_ciphertext_struct") != OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER:
            self._stop(
                FLIGHTBOX_FINDING_CRITICITIES.ERROR,
                offset,
                "Invalid document at offset %d: its payload_ciphertext_struct is not the offloaded marker" % offset,
            )
        self._documents.append((offset, document))
        return offset + end

    def _read_item(self, offset):
        initial = self._read_at(offset, 1)[0]
        major_type = initial >> 5
        if major_type == _MAJOR_BYTES:
            if not self._documents:
                self._stop(FLIGHTBOX_FINDING_CRITICITIES.ERROR, offset, "Chunk at offset %d before any document" % offset)
            if len(self._documents) > 1:
                self._stop(
                    FLIGHTBOX_FINDING_CRITICITIES.ERROR,
                    offset,
                    "Invalid item at offset %d: chunk after the tail of the file" % offset,
                )
            return self._read_chunk(offset, initial)
        if major_type == _MAJOR_MAP:
            return self._read_document(offset, initial)
        self._stop(
            FLIGHTBOX_FINDING_CRITICITIES.ERROR,
            offset,
            "Invalid item at offset %d: neither a byte string nor a map (initial byte 0x%02x)" % (offset, initial),
        )

    def read(self, filename):
        if self._file_size < len(FLIGHTBOX_FILE_LABEL) or self._read_at(0, len(FLIGHTBOX_FILE_LABEL)) != (
            FLIGHTBOX_FILE_LABEL
        ):
            raise FlightboxFileError(
                "File '%s' is not a flightbox file: it doesn't start with the flightbox label" % filename
            )

        findings = []
        offset = len(FLIGHTBOX_FILE_LABEL)
        while offset < self._file_size:
            try:
                offset = self._read_item(offset)
            except _ItemStop as stop:
                if not self._documents:
                    raise FlightboxFileError(
                        "Flightbox file '%s' holds no complete cryptainer: %s" % (filename, stop.finding.message)
                    ) from None
                findings.append(stop.finding)
                break
        if not self._documents:
            raise FlightboxFileError(
                "Flightbox file '%s' holds no complete cryptainer: no document at offset %d" % (filename, offset)
            )

        findings.extend(_check_document_states_and_consistency(self._documents))
        last_offset, cryptainer = self._documents[-1]
        if cryptainer.get("cryptainer_state") == CRYPTAINER_STATES.STARTED and not _is_temporary_filename(filename):
            findings.append(
                FlightboxFileFinding(
                    FLIGHTBOX_FINDING_CRITICITIES.WARNING,
                    last_offset,
                    "Cryptainer of flightbox file '%s' is unfinished, although its file has a final name" % filename,
                )
            )
        findings.sort(key=lambda finding: finding.offset)  # Stable, so the order of detection is kept per offset

        payload_ciphertext = self._read_ciphertext() if self._include_payload_ciphertext else None
        return FlightboxFileContent(
            cryptainer=cryptainer,
            payload_ciphertext=payload_ciphertext,
            ciphertext_size=self._ciphertext_size,
            document_count=len(self._documents),
            findings=findings,
        )


def _read_flightbox_file(filepath, include_payload_ciphertext, ciphertext_output=None) -> FlightboxFileContent:
    filepath = Path(filepath)
    with open(filepath, "rb") as stream:
        file_size = os.fstat(stream.fileno()).st_size
        content = _FlightboxFileReader(
            stream,
            file_size=file_size,
            include_payload_ciphertext=include_payload_ciphertext,
            ciphertext_output=ciphertext_output,
        ).read(filename=filepath.name)
    for finding in content.findings:
        log = logger.error if finding.criticity == FLIGHTBOX_FINDING_CRITICITIES.ERROR else logger.warning
        log("Flightbox file '%s': %s", filepath.name, finding.message)
    return content


def read_flightbox_file(filepath, include_payload_ciphertext=True) -> FlightboxFileContent:
    """Read a flightbox file, and log its findings (errors and warnings).

    Raises FlightboxFileError if the file has no valid label and head. Without `include_payload_ciphertext`,
    the content of the chunks is not read, only their headers."""
    return _read_flightbox_file(filepath, include_payload_ciphertext=include_payload_ciphertext)


def copy_flightbox_file_ciphertext(filepath, output_stream) -> FlightboxFileContent:
    """Read a flightbox file like `read_flightbox_file()` without its ciphertext, while writing the content of its
    chunks to `output_stream`, block by block, so that the ciphertext is never held in memory.

    The content returned has no `payload_ciphertext`; its findings are logged."""
    return _read_flightbox_file(filepath, include_payload_ciphertext=False, ciphertext_output=output_stream)


def is_flightbox_file_content(prefix: bytes) -> bool:
    """Return True if these first bytes of a file are those of a flightbox file label."""
    return bytes(prefix[: len(FLIGHTBOX_FILE_LABEL)]) == FLIGHTBOX_FILE_LABEL


# --- Writers ---


def dump_flightbox_document(cryptainer: dict) -> bytes:
    """Return the WA-CBOR bytes of a document of a flightbox file, refusing those above the size limit."""
    document_bytes = dump_to_cbor_bytes(cryptainer)
    if len(document_bytes) > MAX_FLIGHTBOX_DOCUMENT_SIZE:
        raise FlightboxFileError(
            "Cryptainer document of %d bytes exceeds the %d bytes allowed in a flightbox file"
            % (len(document_bytes), MAX_FLIGHTBOX_DOCUMENT_SIZE)
        )
    return document_bytes


DEFAULT_SYNC_INTERVAL = 10.0  # Seconds between two commits of a recording to the storage device


def _ensure_paths_not_existing(paths) -> None:
    """Raise FileExistsError, naming it, for the first of these paths which exists (a dangling symlink included)."""
    for path in paths:
        if os.path.lexists(path):
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), os.fspath(path))


def _ensure_flightbox_file_replaceable(filepath) -> None:
    """On Windows, raise PermissionError, naming it, if an existing file at `filepath` has the read-only attribute,
    which would make the final rename over it fail once the whole recording is written; the entry itself is tested,
    a symbolic link being replaced by the rename, not followed. Nothing is checked on POSIX systems, where a rename
    replaces a read-only file."""
    if os.name != "nt":
        return
    try:
        file_attributes = os.lstat(filepath).st_file_attributes
    except FileNotFoundError:
        return
    if file_attributes & stat.FILE_ATTRIBUTE_READONLY:
        raise PermissionError(errno.EACCES, "Read-only file can't be replaced", os.fspath(filepath))


def _remove_leftover_temporary_file(filepath) -> None:
    """Delete a leftover temporary file "<name>~" (of an unfinished recording) that an overwriting write is about
    to create again, exclusively: it is deleted as a directory entry, so that a symbolic link is removed and its
    target left untouched. A directory is left in place, the exclusive creation then refusing it with
    FileExistsError naming it; a leftover which can't be deleted (e.g. with the read-only attribute, on Windows)
    makes this call fail with the OSError naming it."""
    try:
        if stat.S_ISDIR(os.lstat(filepath).st_mode):
            return
    except FileNotFoundError:
        return
    os.unlink(filepath)


def _commit_to_storage_device(stream):
    stream.flush()
    os.fsync(stream.fileno())


def _check_sync_interval(sync_interval: Optional[float]) -> Optional[float]:
    if sync_interval is not None and not sync_interval >= 0:  # Also refuses NaN
        raise ValueError("Sync interval must be None or a number of seconds >= 0, not %r" % (sync_interval,))
    return sync_interval


class _PeriodicCommitClock:
    """Tell when a file being written must be committed again to the storage device: after a write, once
    `sync_interval` seconds (measured with time.monotonic()) passed since its last commit; never if it is None."""

    def __init__(self, sync_interval: Optional[float]):
        self._sync_interval = _check_sync_interval(sync_interval)
        self.mark_committed()

    def mark_committed(self):
        self._last_commit_time = time.monotonic()

    def commit_if_due(self, stream):
        if self._sync_interval is None:
            return
        if time.monotonic() - self._last_commit_time >= self._sync_interval:
            _commit_to_storage_device(stream)
            self.mark_committed()


class FlightboxFileStreamWriter:
    """Append-only writer of a flightbox file: label and head at creation (committed to the storage device), one
    chunk per non-empty `write()`, and the tail at `finish()`, before the file is closed.

    It is usable as the output stream of a payload encryption pipeline. It never seeks back.

    If the label and the head can't be written and committed, the file is closed and deleted, since it holds no
    loadable cryptainer; a file which couldn't even be opened is left untouched. With `exclusive`, an existing file
    is refused with FileExistsError instead of being truncated.

    Each chunk is handed to the operating system at once; the file is also committed to the storage device after a
    write when `sync_interval` seconds passed since its last commit (None: only the head and the tail are
    committed), so that a crash or a power cut loses at most about that much of a recording."""

    def __init__(
        self,
        filepath,
        head_bytes: bytes,
        exclusive: bool = False,
        sync_interval: Optional[float] = DEFAULT_SYNC_INTERVAL,
    ):
        _check_sync_interval(sync_interval)  # Before the file is created
        self._stream = open(filepath, "xb" if exclusive else "wb")
        try:
            self._stream.write(FLIGHTBOX_FILE_LABEL + head_bytes)
            _commit_to_storage_device(self._stream)
        except BaseException:
            self.close()
            with suppress(OSError):  # A cleanup failure must not replace the original error
                Path(filepath).unlink(missing_ok=True)
            raise
        self._commit_clock = _PeriodicCommitClock(sync_interval)  # The head was just committed

    @property
    def closed(self):
        return self._stream.closed

    def write(self, data) -> int:
        if data:
            self._stream.write(encode_flightbox_chunk_header(len(data)))
            self._stream.write(data)
            self._stream.flush()  # What the cipher produced goes to the operating system at once
            self._commit_clock.commit_if_due(self._stream)
        return len(data)

    def flush(self):
        self._stream.flush()

    def finish(self, tail_bytes: bytes):
        """Append the tail, commit the file to the storage device, and close it."""
        self._stream.write(tail_bytes)
        _commit_to_storage_device(self._stream)
        self._stream.close()

    def close(self):
        with suppress(OSError):
            self._stream.close()


def _iter_ciphertext_blocks(ciphertext: bytes, chunk_size: int):
    view = memoryview(ciphertext)
    for start in range(0, len(view), chunk_size):
        yield view[start : start + chunk_size]


def iter_file_blocks(filepath, chunk_size: int = DEFAULT_DATA_CHUNK_SIZE):
    """Yield the content of a file in blocks of `chunk_size` bytes (the last one shorter)."""
    with open(filepath, "rb") as stream:
        while True:
            block = stream.read(chunk_size)
            if not block:
                return
            yield block


def _prepare_one_call_flightbox_file(cryptainer, payload_ciphertext, ciphertext_blocks) -> tuple:
    """Return the head bytes, the ciphertext blocks and the tail bytes of a flightbox file written in one call."""
    if cryptainer.get("cryptainer_state") != CRYPTAINER_STATES.FINISHED:
        raise FlightboxFileError(
            "Only FINISHED cryptainers can be written as flightbox files in one call, not %r"
            % (cryptainer.get("cryptainer_state"),)
        )
    assert (payload_ciphertext is None) != (ciphertext_blocks is None), "Give the ciphertext in exactly one form"
    if payload_ciphertext is not None:
        ciphertext_blocks = _iter_ciphertext_blocks(payload_ciphertext, DEFAULT_DATA_CHUNK_SIZE)

    tail = dict(cryptainer, payload_ciphertext_struct=dict(OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER))
    head_bytes = dump_flightbox_document(build_flightbox_head(cryptainer))  # Both encoded before any write
    tail_bytes = dump_flightbox_document(tail)
    return head_bytes, ciphertext_blocks, tail_bytes


def write_flightbox_file_to_stream(
    output_stream, cryptainer: dict, payload_ciphertext: Optional[bytes] = None, ciphertext_blocks: Iterable = None
) -> None:
    """Write a FINISHED cryptainer as a flightbox file into an open binary stream, giving the same bytes as
    `write_flightbox_file()`, but without temporary file, renaming, nor commit to the storage device."""
    head_bytes, ciphertext_blocks, tail_bytes = _prepare_one_call_flightbox_file(
        cryptainer, payload_ciphertext=payload_ciphertext, ciphertext_blocks=ciphertext_blocks
    )
    output_stream.write(FLIGHTBOX_FILE_LABEL + head_bytes)
    for block in ciphertext_blocks:
        if block:
            output_stream.write(encode_flightbox_chunk_header(len(block)))
            output_stream.write(block)
    output_stream.write(tail_bytes)


def _rename_without_replacing(source, target):
    """Rename a file, refusing with FileExistsError (naming the target) a target which exists, atomically except on
    POSIX filesystems without hard links."""
    try:
        if os.name == "nt":
            os.rename(source, target)  # Refuses an existing target on Windows
            return
        try:
            os.link(source, target)  # Refuses an existing target
        except FileExistsError:
            raise
        except OSError:  # E.g. filesystems without hard links
            if os.path.lexists(target):
                raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), os.fspath(target))
            os.rename(source, target)
            return
    except FileExistsError:
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), os.fspath(target)) from None
    with suppress(OSError):  # The target is complete anyway
        os.unlink(source)


def write_flightbox_file(
    filepath,
    cryptainer: dict,
    payload_ciphertext: Optional[bytes] = None,
    ciphertext_blocks: Iterable = None,
    overwrite: bool = False,
) -> None:
    """Write a FINISHED cryptainer as a flightbox file, in one call: label, head, ciphertext in chunks of 1 MiB
    (`DEFAULT_DATA_CHUNK_SIZE`, the last one shorter), tail.

    The ciphertext is given either as bytes, or as an iterable of blocks of `DEFAULT_DATA_CHUNK_SIZE` bytes (the
    last one shorter), so that the output only depends on the cryptainer. The file is written under the final
    name followed by "~", then renamed; on failure, this temporary file is deleted, and an existing file of the
    final name is left untouched.

    Unless `overwrite` is True, an existing file of the final name, or of the temporary name, is refused with
    FileExistsError (naming it) before anything is encoded or written, and left untouched, even if it appears during
    the writing. With `overwrite`, the final file is replaced atomically, by the rename; on Windows, an existing
    final file with the read-only attribute, which this rename can't replace, is refused with PermissionError (naming
    it) before anything is encoded or written. A leftover temporary file is then deleted without following a
    symbolic link, and the temporary file is always created exclusively; a directory at its name is refused."""
    filepath = Path(filepath)
    temporary_filepath = filepath.with_name(filepath.name + CRYPTAINER_TEMP_SUFFIX)
    if overwrite:
        _ensure_flightbox_file_replaceable(filepath)
    else:
        _ensure_paths_not_existing([filepath, temporary_filepath])
    head_bytes, ciphertext_blocks, tail_bytes = _prepare_one_call_flightbox_file(
        cryptainer, payload_ciphertext=payload_ciphertext, ciphertext_blocks=ciphertext_blocks
    )

    if overwrite:  # Then created exclusively, so that a link at the temporary name is never followed
        _remove_leftover_temporary_file(temporary_filepath)
    writer = FlightboxFileStreamWriter(  # One quick call, committed once complete
        temporary_filepath, head_bytes=head_bytes, exclusive=True, sync_interval=None
    )
    try:
        for block in ciphertext_blocks:
            writer.write(block)
        writer.finish(tail_bytes)
        if overwrite:
            os.replace(temporary_filepath, filepath)
        else:
            _rename_without_replacing(temporary_filepath, filepath)
    except BaseException:
        writer.close()
        with suppress(OSError):  # A cleanup failure must not replace the original error
            temporary_filepath.unlink(missing_ok=True)
        raise
