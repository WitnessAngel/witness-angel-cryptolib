# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import io
import json
import math
import os
import pathlib
import re
from unittest import mock

import pytest

from wacryptolib.cryptainer import (
    CRYPTAINER_STATES,
    DEFAULT_DATA_CHUNK_SIZE,
    FLIGHTBOX_FILE_LABEL,
    LOCAL_KEYFACTORY_TRUSTEE_MARKER,
    OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER,
    build_flightbox_head,
    encode_flightbox_chunk_header,
    encrypt_payload_into_cryptainer,
    read_flightbox_file,
    write_flightbox_file,
)
from wacryptolib.cryptainer import _flightbox_file
from wacryptolib.exceptions import FlightboxFileError
from wacryptolib.keystore import InMemoryKeystorePool
from wacryptolib.utilities.wacbor import (
    WaCborDecodingError,
    WaCborTruncationError,
    _scan_well_formed_item,
    dump_to_cbor_bytes,
    load_from_cbor_bytes,
)

ERROR = "ERROR"
WARNING = "WARNING"


# --- Helpers building minimal documents, which the reader doesn't validate against the cryptainer schema ---


def _make_document(state="STARTED", metadata=None, macs=None, digest=None, signature=None, **extra):
    signature_entry = dict(payload_digest_algo="SHA256")
    if digest is not None:
        signature_entry["payload_digest_value"] = digest
    if signature is not None:
        signature_entry["payload_signature_struct"] = signature
    layer = dict(
        payload_cipher_algo="AES_EAX",
        key_ciphertext=b"wrapped-key",
        payload_macs=macs,
        payload_ciphertext_signatures=[signature_entry],
    )
    document = dict(
        cryptainer_state=state,
        payload_ciphertext_struct=dict(OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER),
        cryptainer_metadata=metadata,
        payload_cipher_layers=[layer],
    )
    document.update(extra)
    return document


def _head(**kwargs):
    return _make_document(state="STARTED", **kwargs)


def _tail(signature=None, **kwargs):
    kwargs.setdefault("macs", dict(tag=b"T" * 16))
    kwargs.setdefault("digest", b"D" * 32)
    return _make_document(state="FINISHED", signature=signature, **kwargs)


def _enc(document):
    return dump_to_cbor_bytes(document)


def _chunk(data):
    return encode_flightbox_chunk_header(len(data)) + data


def _write_file(tmp_path, name, *parts):
    path = tmp_path / name
    path.write_bytes(b"".join(parts))
    return path


def _get_messages(content, criticity=None):
    return [finding.message for finding in content.findings if criticity is None or finding.criticity == criticity]


CHUNKS = [b"a" * 300, b"b" * 300, b"c" * 300]


# --- Task 2.1: well-formedness scan ---


def test_scan_item_followed_by_other_bytes():
    assert _scan_well_formed_item(b"\xa1\x61a\x01" + b"garbage") == 4
    assert _scan_well_formed_item(b"xx\x82\x01\x02yy", offset=2) == 5
    assert _scan_well_formed_item(b"\x5f\x42ab\x41c\xff") == 7  # Indefinite-length byte string
    assert _scan_well_formed_item(b"\xbf\x61a\x01\xff") == 5
    assert _scan_well_formed_item(b"\xf8\x20") == 2
    assert _scan_well_formed_item(b"\xd8\x25\x50" + b"u" * 16) == 19  # Unknown tags are well-formed


def test_scan_truncated_items():
    for data in [b"", b"\xa2\x61a\x01", b"\x59\x01", b"\x5a\x00\x00\x10\x00abc", b"\x82\x01", b"\x9f\x01", b"\xd8"]:
        with pytest.raises(WaCborTruncationError):
            _scan_well_formed_item(data)


def test_scan_truncated_map_holding_duplicate_key():
    truncated = b"\xa3\x61a\x01\x61a\x02"  # Third entry missing, but key "a" already duplicated
    with pytest.raises(WaCborTruncationError):
        _scan_well_formed_item(truncated)
    with pytest.raises(WaCborDecodingError, match="Duplicate"):  # The WA-CBOR decoder would see the duplicate first
        load_from_cbor_bytes(b"\xa2\x61a\x01\x61a\x02")


@pytest.mark.parametrize(
    "data",
    [
        b"\xa1\x61a\x1c",  # Reserved additional information
        b"\x81\xff",  # Break inside a definite-length array
        b"\xff",
        b"\xbf\x61a\xff",  # Odd count of items in an indefinite-length map
        b"\x5f\x61a\xff",  # Text chunk inside a byte string
        b"\x5f\x5f\xff\xff",  # Indefinite chunk
        b"\xf8\x10",  # Two-byte simple value below 32
        b"\x1f",  # Indefinite length of an integer
        b"\xdf\x01",  # Indefinite length of a tag
    ],
)
def test_scan_ill_formed_items(data):
    with pytest.raises(WaCborDecodingError) as exc_info:
        _scan_well_formed_item(data + b"\x00" * 4)
    assert not isinstance(exc_info.value, WaCborTruncationError)


def test_scan_ill_formed_byte_before_truncation():
    with pytest.raises(WaCborDecodingError) as exc_info:
        _scan_well_formed_item(b"\x83\x1c\x5a\x00\x00\x10\x00")  # Ill-formed byte, then a truncated string
    assert not isinstance(exc_info.value, WaCborTruncationError)


def test_scan_nesting_depth_limit():
    from wacryptolib.utilities.wacbor import MAX_NESTING_DEPTH

    assert MAX_NESTING_DEPTH == 64
    assert _scan_well_formed_item(b"\x81" * 64 + b"\x00") == 65
    assert _scan_well_formed_item(b"\x9f" * 64 + b"\xff" * 64) == 128  # Indefinite lengths too
    assert _scan_well_formed_item(b"\xa1\x61a" * 63 + b"\x80") == 190

    for too_deep in [b"\x81" * 65 + b"\x00", b"\x9f" * 65, b"\xa1\x61a" * 64 + b"\x80", b"\x81" * 64 + b"\xbf"]:
        with pytest.raises(WaCborDecodingError, match="Nesting depth of arrays and maps exceeds 64") as exc_info:
            _scan_well_formed_item(too_deep)
        assert not isinstance(exc_info.value, WaCborTruncationError)

    # Bytes are examined in order: cut before the 65th level, the item is cut; cut after it, it is invalid
    with pytest.raises(WaCborTruncationError):
        _scan_well_formed_item(b"\x81" * 64)
    with pytest.raises(WaCborDecodingError, match="exceeds 64 \\(at byte offset 64\\)") as exc_info:
        _scan_well_formed_item(b"\x81" * 65)  # Even if the 65th array is cut
    assert not isinstance(exc_info.value, WaCborTruncationError)
    with pytest.raises(WaCborDecodingError, match="exceeds 64") as exc_info:
        _scan_well_formed_item(b"\x81" * 64 + b"\x98")  # Even if the argument of the 65th array is cut
    assert not isinstance(exc_info.value, WaCborTruncationError)

    # The content of a tag (e.g. the array of a decimal fraction, which WA-CBOR doesn't count) is at its depth
    decimal_fraction = b"\xc4\x82\x21\x0f"  # 0.15
    assert _scan_well_formed_item(b"\x81" * 64 + decimal_fraction) == 68
    assert load_from_cbor_bytes(b"\x81" * 64 + decimal_fraction)  # Accepted by the decoder too
    with pytest.raises(WaCborDecodingError, match="Nesting depth"):
        load_from_cbor_bytes(b"\x81" * 65 + b"\x00")

    # Tags are bounded among themselves
    assert _scan_well_formed_item(b"\xc6" * 64 + b"\x00") == 65
    with pytest.raises(WaCborDecodingError, match="Nesting depth of tags exceeds 64"):
        _scan_well_formed_item(b"\xc6" * 65 + b"\x00")
    assert _scan_well_formed_item(b"\x81\xc6" * 64 + b"\x00") == 129  # Arrays in tags don't count, tags do
    with pytest.raises(WaCborDecodingError, match="Nesting depth of tags exceeds 64"):
        _scan_well_formed_item(b"\x81\xc6" * 65 + b"\x00")

    # Deep nesting is refused quickly, whatever the size of the item
    with pytest.raises(WaCborDecodingError, match="Nesting depth"):
        _scan_well_formed_item(b"\xa1\x61a" + b"\x81" * (16 * 1024**2) + b"\x00")
    with pytest.raises(WaCborDecodingError, match="Nesting depth"):
        _scan_well_formed_item(b"\xc6" * (16 * 1024**2) + b"\x00")


def test_scan_byte_requests():
    data = b"\xa2\x61a\x59\x01\x00" + b"x" * 256 + b"\x61b\xf6" + b"after"
    requested_ends = []

    def _ensure_available(end):
        requested_ends.append(end)
        if end > len(data):
            raise WaCborTruncationError("beyond")

    end = _scan_well_formed_item(data, ensure_available=_ensure_available)
    assert end == len(data) - len(b"after")
    assert requested_ends == sorted(requested_ends)
    assert max(requested_ends) == end  # Never asks for bytes after the item


# --- Task 2.2: chunk headers ---


@pytest.mark.parametrize(
    "length, header_hex",
    [
        (0, "40"),
        (23, "57"),
        (24, "5818"),
        (255, "58ff"),
        (256, "590100"),
        (65535, "59ffff"),
        (65536, "5a00010000"),
        (2**32, "5b0000000100000000"),
    ],
)
def test_chunk_header_encoding(length, header_hex):
    assert encode_flightbox_chunk_header(length).hex() == header_hex


def test_chunk_header_of_specification():
    assert encode_flightbox_chunk_header(1000) == bytes.fromhex("5903e8")


def test_chunks_with_non_shortest_lengths_and_empty_chunks(tmp_path):
    path = _write_file(
        tmp_path,
        "x.flightbox~",
        FLIGHTBOX_FILE_LABEL,
        _enc(_head()),
        b"\x58\x03abc",
        b"\x40",
        b"\x5b" + (2).to_bytes(8, "big") + b"de",
        _chunk(b"f"),
    )
    content = read_flightbox_file(path)
    assert content.payload_ciphertext == b"abcdef"
    assert content.findings == []


def test_chunk_of_indefinite_length_is_invalid(tmp_path):
    head = _enc(_head())
    path = _write_file(tmp_path, "x.flightbox~", FLIGHTBOX_FILE_LABEL, head, _chunk(b"abc"), b"\x5f\x43def\xff")
    content = read_flightbox_file(path)
    assert content.payload_ciphertext == b"abc"
    offset = len(FLIGHTBOX_FILE_LABEL) + len(head) + 4
    assert [(finding.criticity, finding.offset) for finding in content.findings] == [(ERROR, offset)]


def test_chunking_does_not_matter(tmp_path):
    head, tail = _enc(_head()), _enc(_tail())
    first = _write_file(tmp_path, "a.flightbox", FLIGHTBOX_FILE_LABEL, head, _chunk(b"abcdef"), tail)
    second = _write_file(
        tmp_path, "b.flightbox", FLIGHTBOX_FILE_LABEL, head, _chunk(b"ab"), _chunk(b"c"), _chunk(b"def"), tail
    )
    first_content, second_content = read_flightbox_file(first), read_flightbox_file(second)
    assert first_content.cryptainer == second_content.cryptainer
    assert first_content.payload_ciphertext == second_content.payload_ciphertext == b"abcdef"


# --- Task 2.3: late fields and consistency check ---


def _check(*documents):
    return _flightbox_file._check_document_states_and_consistency(
        [(100 + index, document) for index, document in enumerate(documents)]
    )


def test_consistency_normal_finalization():
    assert _check(_head(), _tail(signature=b"S")) == []


def test_consistency_metadata_differs():
    (finding,) = _check(_head(metadata=dict(a=1)), _tail(metadata=dict(a=2)))
    assert finding.criticity == ERROR and finding.offset == 101
    assert "cryptainer_metadata" in finding.message


def test_consistency_nan_in_metadata():
    assert _check(_head(metadata=dict(a=math.nan)), _tail(metadata=dict(a=float("nan")))) == []


def test_consistency_integer_and_float():
    (finding,) = _check(_head(metadata=dict(a=1)), _tail(metadata=dict(a=1.0)))
    assert "cryptainer_metadata" in finding.message
    (finding,) = _check(_head(metadata=dict(a=1)), _tail(metadata=dict(a=True)))
    assert "cryptainer_metadata" in finding.message


def test_consistency_documents_of_maximal_nesting_depth(tmp_path):
    from wacryptolib.utilities.wacbor import MAX_NESTING_DEPTH, WaCborEncodingError

    def _nest(level_count):  # Arrays nested `level_count` levels deep
        value = []
        for _ in range(level_count - 1):
            value = [value]
        return value

    metadata = dict(deep=_nest(MAX_NESTING_DEPTH - 2))  # Under the document map and the metadata map
    head, tail = _head(metadata=metadata), _tail(metadata=metadata)
    with pytest.raises(WaCborEncodingError, match="nesting depth"):
        _enc(_head(metadata=dict(deep=_nest(MAX_NESTING_DEPTH - 1))))  # One level more is refused
    assert _check(head, tail) == []

    (finding,) = _check(head, _tail(metadata=dict(deep=_nest(MAX_NESTING_DEPTH - 3))))
    assert "cryptainer_metadata.deep" in finding.message  # The path of a real difference is still found

    path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, _enc(head), _chunk(b"abc"), _enc(tail))
    content = read_flightbox_file(path)
    assert content.findings == [] and content.cryptainer == tail


def test_consistency_tail_in_state_started():
    (finding,) = _check(_head(), _head())
    assert "cryptainer_state" in finding.message and finding.offset == 101


def test_consistency_head_in_state_finished():
    findings = _check(_tail(), _tail())
    assert len(findings) == 1 and "cryptainer_state" in findings[0].message and findings[0].offset == 100


def test_consistency_late_field_name_inside_metadata():
    (finding,) = _check(_head(metadata=dict(payload_macs=1)), _tail(metadata=dict(payload_macs=2)))
    assert "cryptainer_metadata" in finding.message


def test_consistency_wrapped_key_differs():
    tail = _tail()
    tail["payload_cipher_layers"][0]["key_ciphertext"] = b"other-key"
    (finding,) = _check(_head(), tail)
    assert "payload_cipher_layers[0].key_ciphertext" in finding.message


def test_consistency_amendment_adds_signature():
    assert _check(_head(), _tail(), _tail(signature=b"S")) == []


def test_consistency_amendment_replaces_signature():
    (finding,) = _check(_head(), _tail(signature=b"S"), _tail(signature=b"X"))
    assert "payload_signature_struct" in finding.message and finding.offset == 102


def test_consistency_amendment_removes_signature():
    (finding,) = _check(_head(), _tail(signature=b"S"), _tail())
    assert "payload_signature_struct" in finding.message


def test_consistency_amendment_changes_macs_and_digests():
    (finding,) = _check(_head(), _tail(), _tail(macs=dict(tag=b"X" * 16)))
    assert "payload_macs" in finding.message
    (finding,) = _check(_head(), _tail(), _tail(digest=b"X" * 32))
    assert "payload_digest_value" in finding.message


def test_consistency_amendment_keeps_missing_macs_and_digests():
    def _tail_without_macs_and_digest():
        tail = _tail(digest=None)
        del tail["payload_cipher_layers"][0]["payload_macs"]
        return tail

    # Missing from both FINISHED documents: unchanged
    assert _check(_head(), _tail_without_macs_and_digest(), _tail_without_macs_and_digest()) == []
    # Missing from one of them only: changed, both ways
    for documents in [(_tail(), _tail_without_macs_and_digest()), (_tail_without_macs_and_digest(), _tail())]:
        findings = _check(_head(), *documents)
        assert sorted(finding.message.split(" changes ")[1].split(",")[0] for finding in findings) == [
            "payload_cipher_layers[0].payload_ciphertext_signatures[0].payload_digest_value",
            "payload_cipher_layers[0].payload_macs",
        ]


def test_consistency_legacy_signature_field_name():
    def _legacy(document):
        layer = document["payload_cipher_layers"][0]
        layer["payload_signatures"] = layer.pop("payload_ciphertext_signatures")
        return document

    assert _check(_legacy(_head()), _legacy(_tail(signature=b"S"))) == []
    head = _legacy(_head())
    assert build_flightbox_head(_legacy(_tail(signature=b"S"))) == head


def test_consistency_plaintext_signatures():
    head = _head(payload_plaintext_signatures=[dict(payload_digest_algo="SHA256")])
    tail = _tail(payload_plaintext_signatures=[dict(payload_digest_algo="SHA256", payload_digest_value=b"P")])
    assert _check(head, tail) == []
    assert build_flightbox_head(tail) == head


@pytest.mark.parametrize(
    "document",
    [
        dict(payload_ciphertext_struct=dict(OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER)),
        dict(cryptainer_state="FINISHED", payload_cipher_layers="oops", payload_plaintext_signatures=3),
        dict(cryptainer_state="FINISHED", payload_cipher_layers=[1, dict(payload_ciphertext_signatures=[None])]),
    ],
)
def test_consistency_documents_of_unexpected_shapes(document):
    findings = _check(_head(), document, document)
    assert findings and all(finding.criticity == ERROR for finding in findings)
    build_flightbox_head(document)  # Doesn't raise either


def test_reset_leaves_argument_untouched():
    tail = _tail(signature=b"S")
    original = dump_to_cbor_bytes(tail)
    head = build_flightbox_head(tail)
    assert dump_to_cbor_bytes(tail) == original
    assert head == _head()


# --- Task 2.4: reader ---


def test_finished_file_layout_and_reading(tmp_path):
    head, tail = _enc(_head()), _enc(_tail())
    path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, head, *map(_chunk, CHUNKS), tail)
    content = read_flightbox_file(path)
    assert content.cryptainer == _tail()
    assert content.payload_ciphertext == b"".join(CHUNKS)
    assert content.ciphertext_size == 900
    assert content.document_count == 2
    assert content.findings == []


def test_amended_file_returns_last_document(tmp_path):
    path = _write_file(
        tmp_path,
        "x.flightbox",
        FLIGHTBOX_FILE_LABEL,
        _enc(_head()),
        _chunk(b"abc"),
        _enc(_tail()),
        _enc(_tail(signature=b"S")),
    )
    content = read_flightbox_file(path)
    assert content.cryptainer == _tail(signature=b"S")
    assert content.document_count == 3
    assert content.findings == []


def test_head_only_file(tmp_path):
    path = _write_file(tmp_path, "x.flightbox~", FLIGHTBOX_FILE_LABEL, _enc(_head()), *map(_chunk, CHUNKS))
    content = read_flightbox_file(path)
    assert content.cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    assert content.payload_ciphertext == b"".join(CHUNKS)
    assert content.findings == []


def test_other_label_refused(tmp_path):
    label = bytes.fromhex("d9d9f8da5741435443424f52")
    path = _write_file(tmp_path, "x.flightbox", label, _enc(_head()))
    with pytest.raises(FlightboxFileError, match="not a flightbox file"):
        read_flightbox_file(path)
    for data in [b"", FLIGHTBOX_FILE_LABEL[:5], _enc(_head())]:
        path = _write_file(tmp_path, "y.flightbox", data)
        with pytest.raises(FlightboxFileError, match="not a flightbox file"):
            read_flightbox_file(path)


def test_cut_inside_head_refused(tmp_path):
    head = _enc(_head())
    for cut in (0, 1, len(head) // 2, len(head) - 1):
        path = _write_file(tmp_path, "x.flightbox~", FLIGHTBOX_FILE_LABEL, head[:cut])
        with pytest.raises(FlightboxFileError, match="holds no complete cryptainer"):
            read_flightbox_file(path)


def test_chunk_before_head_refused(tmp_path):
    path = _write_file(tmp_path, "x.flightbox~", FLIGHTBOX_FILE_LABEL, _chunk(b"abc"), _enc(_head()))
    with pytest.raises(FlightboxFileError, match="offset 12"):
        read_flightbox_file(path)


@pytest.mark.parametrize(
    "head",
    [
        _enc(dict(_head(), payload_ciphertext_struct=dict(ciphertext_location="inline", ciphertext_value=b"x"))),
        b"\xa2\x61a\x01\x61a\x02",  # Duplicate key, refused by WA-CBOR decoding rules
        b"\xd9\xd9\xf7" + _enc(_head()),  # Self-described tag around the document
        b"\x82\x01\x02",  # Array
    ],
)
def test_invalid_head_refused(tmp_path, head):
    path = _write_file(tmp_path, "x.flightbox~", FLIGHTBOX_FILE_LABEL, head, _chunk(b"abc"))
    with pytest.raises(FlightboxFileError, match="holds no complete cryptainer"):
        read_flightbox_file(path)


def test_garbage_after_chunks_of_interrupted_recording(tmp_path):
    head = _enc(_head())
    garbage_offset = len(FLIGHTBOX_FILE_LABEL) + len(head) + sum(len(_chunk(chunk)) for chunk in CHUNKS)
    path = _write_file(
        tmp_path, "x.flightbox~", FLIGHTBOX_FILE_LABEL, head, *map(_chunk, CHUNKS), b"\x83\x01\x02\x03", _chunk(b"z")
    )
    content = read_flightbox_file(path)
    assert content.cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    assert content.payload_ciphertext == b"".join(CHUNKS)
    assert [(finding.criticity, finding.offset) for finding in content.findings] == [(ERROR, garbage_offset)]


def test_chunk_after_tail(tmp_path):
    head, tail = _enc(_head()), _enc(_tail())
    extra_offset = len(FLIGHTBOX_FILE_LABEL) + len(head) + len(_chunk(b"abc")) + len(tail)
    for extra_chunk in (_chunk(b"zzz"), _chunk(b"zzz")[:2]):  # Complete or cut, it's invalid
        path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, head, _chunk(b"abc"), tail, extra_chunk)
        content = read_flightbox_file(path)
        assert content.cryptainer == _tail()
        assert content.payload_ciphertext == b"abc"
        assert [(finding.criticity, finding.offset) for finding in content.findings] == [(ERROR, extra_offset)]


def test_inline_ciphertext_in_amendment(tmp_path):
    head, tail = _enc(_head()), _enc(_tail())
    amendment = _tail(signature=b"S")
    amendment["payload_ciphertext_struct"] = dict(ciphertext_location="inline", ciphertext_value=b"abc")
    amendment_offset = len(FLIGHTBOX_FILE_LABEL) + len(head) + len(_chunk(b"abc")) + len(tail)
    path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, head, _chunk(b"abc"), tail, _enc(amendment))
    content = read_flightbox_file(path)
    assert content.cryptainer == _tail()
    assert [(finding.criticity, finding.offset) for finding in content.findings] == [(ERROR, amendment_offset)]


def test_cut_inside_chunk(tmp_path):
    head = _enc(_head())
    data = b"".join([FLIGHTBOX_FILE_LABEL, head, _chunk(CHUNKS[0]), _chunk(CHUNKS[1]), _chunk(CHUNKS[2])])
    third_chunk_offset = len(data) - len(_chunk(CHUNKS[2]))
    path = _write_file(tmp_path, "x.flightbox~", data[: third_chunk_offset + 3 + 100])
    content = read_flightbox_file(path)
    assert content.cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    assert content.payload_ciphertext == CHUNKS[0] + CHUNKS[1] + CHUNKS[2][:100]
    ((criticity, offset, message),) = content.findings
    assert criticity == WARNING and offset == third_chunk_offset and "Incomplete chunk" in message

    path = _write_file(tmp_path, "y.flightbox~", data[: third_chunk_offset + 2])  # Cut in the chunk header
    content = read_flightbox_file(path)
    assert content.payload_ciphertext == CHUNKS[0] + CHUNKS[1]
    assert [finding.criticity for finding in content.findings] == [WARNING]


def test_cut_inside_tail(tmp_path):
    head, tail = _enc(_head()), _enc(_tail())
    data = b"".join([FLIGHTBOX_FILE_LABEL, head, *map(_chunk, CHUNKS), tail])
    path = _write_file(tmp_path, "x.flightbox~", data[: len(data) - len(tail) // 2])
    content = read_flightbox_file(path)
    assert content.cryptainer == _head()
    assert content.payload_ciphertext == b"".join(CHUNKS)
    ((criticity, offset, message),) = content.findings
    assert criticity == WARNING and offset == len(data) - len(tail) and "Incomplete document" in message


def test_truncated_tail_holding_duplicate_key_is_cut(tmp_path):
    path = _write_file(tmp_path, "x.flightbox~", FLIGHTBOX_FILE_LABEL, _enc(_head()), b"\xa3\x61a\x01\x61a\x02")
    content = read_flightbox_file(path)
    assert [finding.criticity for finding in content.findings] == [WARNING]


def test_unfinished_cryptainer_under_final_name(tmp_path):
    head, tail = _enc(_head()), _enc(_tail())
    data = b"".join([FLIGHTBOX_FILE_LABEL, head, *map(_chunk, CHUNKS)])
    content = read_flightbox_file(_write_file(tmp_path, "x.flightbox", data))
    ((criticity, offset, message),) = content.findings
    assert criticity == WARNING and offset == len(FLIGHTBOX_FILE_LABEL) and "final name" in message
    assert read_flightbox_file(_write_file(tmp_path, "y.flightbox~", data)).findings == []


def test_document_size_limit(tmp_path, monkeypatch):
    head, tail = _enc(_head()), _enc(_tail(metadata=dict(padding=b"p" * 300)))
    monkeypatch.setattr(_flightbox_file, "MAX_FLIGHTBOX_DOCUMENT_SIZE", len(tail) - 1)
    path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, head, _chunk(b"abc"), tail)
    content = read_flightbox_file(path)
    assert content.cryptainer == _head()
    assert [finding.criticity for finding in content.findings] == [WARNING, ERROR]  # Unfinished name, then tail
    assert "longer than" in content.findings[1].message

    # Above the limit, a document is invalid even when the file ends before it does
    path = _write_file(tmp_path, "y.flightbox~", FLIGHTBOX_FILE_LABEL, head, tail[:-1])
    assert "longer than" in read_flightbox_file(path).findings[0].message

    # Below the limit, a document cut by the end of the file is a cut item
    path = _write_file(tmp_path, "z.flightbox~", FLIGHTBOX_FILE_LABEL, head, tail[: len(head) - 10])
    assert "Incomplete document" in read_flightbox_file(path).findings[0].message


class _CountingStream(io.BytesIO):
    bytes_read = 0

    def read(self, count=-1):
        data = super().read(count)
        self.bytes_read += len(data)
        return data

    def readinto(self, buffer):
        count = super().readinto(buffer)
        self.bytes_read += count
        return count


def test_loading_without_ciphertext_reads_no_chunk_content():
    head, tail = _enc(_head()), _enc(_tail())
    chunks = [bytes([index % 256]) * 1000 for index in range(100)]
    data = b"".join([FLIGHTBOX_FILE_LABEL, head, *map(_chunk, chunks), tail])

    def _read(include_payload_ciphertext):
        stream = _CountingStream(data)
        reader = _flightbox_file._FlightboxFileReader(
            stream, file_size=len(data), include_payload_ciphertext=include_payload_ciphertext
        )
        return reader.read(filename="x.flightbox"), stream.bytes_read

    content, bytes_read = _read(include_payload_ciphertext=False)
    assert bytes_read == len(FLIGHTBOX_FILE_LABEL) + len(head) + len(tail) + 100 * 3
    assert content.payload_ciphertext is None and content.ciphertext_size == 100000

    full_content, full_bytes_read = _read(include_payload_ciphertext=True)
    assert full_bytes_read == len(data)
    assert full_content.cryptainer == content.cryptainer and full_content.findings == content.findings
    assert full_content.payload_ciphertext == b"".join(chunks)


@pytest.mark.parametrize("ciphertext_size", [0, 1, 2, 1000])
def test_reading_small_ciphertexts(tmp_path, ciphertext_size):
    ciphertext = os.urandom(ciphertext_size)
    chunks = [ciphertext[:1], ciphertext[1:]] if ciphertext_size > 1 else [ciphertext]
    path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, _enc(_head()), *map(_chunk, chunks), _enc(_tail()))
    content = read_flightbox_file(path)
    assert type(content.payload_ciphertext) is bytes and content.payload_ciphertext == ciphertext
    assert content.findings == []


def test_reading_ciphertext_into_a_single_buffer(tmp_path):
    import tracemalloc

    chunk_count, chunk_size = 16, 1024 * 1024
    chunks = [os.urandom(chunk_size) for _ in range(chunk_count)]
    path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, _enc(_head()), *map(_chunk, chunks), _enc(_tail()))
    del chunks[1:]

    tracemalloc.start()
    try:
        content = read_flightbox_file(path)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert type(content.payload_ciphertext) is bytes  # What the cryptainer structure requires
    assert len(content.payload_ciphertext) == content.ciphertext_size == chunk_count * chunk_size
    assert content.payload_ciphertext.startswith(chunks[0])
    assert peak < 1.25 * chunk_count * chunk_size, peak  # The ciphertext is held once, not twice

    # A file which shrinks while its ciphertext is read is refused
    class _ShrinkingStream(io.BytesIO):
        def readinto(self, buffer):
            return 0

    data = path.read_bytes()
    reader = _flightbox_file._FlightboxFileReader(
        _ShrinkingStream(data), file_size=len(data), include_payload_ciphertext=True
    )
    with pytest.raises(FlightboxFileError, match="shrank"):
        reader.read(filename="x.flightbox")


def test_findings_are_logged(tmp_path):
    head, tail = _enc(_head(metadata=dict(a=1))), _enc(_tail(metadata=dict(a=2)))
    path = _write_file(tmp_path, "x.flightbox", FLIGHTBOX_FILE_LABEL, head, _chunk(b"abc"), tail, _chunk(b"z")[:1])
    with mock.patch.object(_flightbox_file, "logger") as logger:
        content = read_flightbox_file(path)
    assert len(content.findings) == 2
    assert logger.error.call_count == 2  # Inconsistency, and chunk after the tail
    assert "cryptainer_metadata" in logger.error.call_args_list[0][0][2]
    assert logger.warning.call_count == 0


# --- Task 2.5: one-call writer ---


def _encrypt_cryptainer(payload, keystore_pool=None, **kwargs):
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="AES_CBC",
                key_cipher_layers=[
                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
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
    kwargs.setdefault("cryptoconf", cryptoconf)
    return encrypt_payload_into_cryptainer(
        payload,
        cryptainer_metadata=dict(a=1),
        keystore_pool=keystore_pool or InMemoryKeystorePool(),
        **kwargs,
    )


def _split_items(data):
    """Return the offsets and ends of the items of a flightbox file, after its label."""
    offset, items = len(FLIGHTBOX_FILE_LABEL), []
    while offset < len(data):
        end = _scan_well_formed_item(data, offset)
        items.append((offset, end))
        offset = end
    return items


def test_one_call_round_trip_and_determinism(tmp_path):
    cryptainer = _encrypt_cryptainer(b"hello" * 1000)
    path = tmp_path / "x.flightbox"
    write_flightbox_file(path, cryptainer, payload_ciphertext=cryptainer["payload_ciphertext_struct"]["ciphertext_value"])
    assert not (tmp_path / "x.flightbox~").exists()

    data = path.read_bytes()
    assert data[:12] == bytes.fromhex("d9d9f8da5741435343424f52")
    content = read_flightbox_file(path)
    assert content.findings == []
    assert content.payload_ciphertext == cryptainer["payload_ciphertext_struct"]["ciphertext_value"]
    assert content.cryptainer == dict(cryptainer, payload_ciphertext_struct=OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER)

    other_path = tmp_path / "y.flightbox"
    write_flightbox_file(
        other_path, cryptainer, payload_ciphertext=cryptainer["payload_ciphertext_struct"]["ciphertext_value"]
    )
    assert other_path.read_bytes() == data

    items = _split_items(data)
    head = load_from_cbor_bytes(data[items[0][0] : items[0][1]])
    assert head["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    assert head["payload_cipher_layers"][0]["payload_macs"] is None
    assert "payload_signature_struct" not in head["payload_cipher_layers"][0]["payload_ciphertext_signatures"][0]
    assert head["payload_cipher_layers"][0]["key_ciphertext"] == cryptainer["payload_cipher_layers"][0]["key_ciphertext"]


def test_one_call_chunk_sizes(tmp_path):
    ciphertext = os.urandom(2 * DEFAULT_DATA_CHUNK_SIZE + 5)
    cryptainer = _encrypt_cryptainer(b"x")
    path = tmp_path / "x.flightbox"
    write_flightbox_file(path, cryptainer, payload_ciphertext=ciphertext)
    data = path.read_bytes()
    items = _split_items(data)
    chunk_sizes = [end - offset for offset, end in items[1:-1]]
    assert chunk_sizes == [5 + DEFAULT_DATA_CHUNK_SIZE, 5 + DEFAULT_DATA_CHUNK_SIZE, 1 + 5]
    assert read_flightbox_file(path).payload_ciphertext == ciphertext

    blocks_path = tmp_path / "y.flightbox"
    payload_path = tmp_path / "payload.bin"
    payload_path.write_bytes(ciphertext)
    write_flightbox_file(blocks_path, cryptainer, ciphertext_blocks=_flightbox_file.iter_file_blocks(payload_path))
    assert blocks_path.read_bytes() == data


def test_one_call_empty_payload(tmp_path):
    cryptainer = _encrypt_cryptainer(b"x")
    path = tmp_path / "x.flightbox"
    write_flightbox_file(path, cryptainer, payload_ciphertext=b"")
    assert len(_split_items(path.read_bytes())) == 2  # Head and tail only
    content = read_flightbox_file(path)
    assert content.payload_ciphertext == b"" and content.findings == []


def test_one_call_refuses_unfinished_cryptainer(tmp_path):
    cryptainer = dict(_encrypt_cryptainer(b"x"), cryptainer_state=CRYPTAINER_STATES.STARTED)
    path = tmp_path / "x.flightbox"
    with pytest.raises(FlightboxFileError, match="FINISHED"):
        write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc")
    assert list(tmp_path.iterdir()) == []


def test_one_call_failed_write(tmp_path):
    cryptainer = _encrypt_cryptainer(b"x")
    path = tmp_path / "x.flightbox"
    path.write_bytes(b"existing")

    def _broken_blocks():
        yield b"abc"
        raise OSError("disk full")

    with pytest.raises(OSError, match="disk full"):
        write_flightbox_file(path, cryptainer, ciphertext_blocks=_broken_blocks(), overwrite=True)
    assert path.read_bytes() == b"existing"
    assert not (tmp_path / "x.flightbox~").exists()

    with mock.patch.object(_flightbox_file.os, "replace", side_effect=OSError("rename failed")):
        with pytest.raises(OSError, match="rename failed"):
            write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", overwrite=True)
    assert path.read_bytes() == b"existing"
    assert not (tmp_path / "x.flightbox~").exists()


def test_one_call_write_without_overwriting(tmp_path):
    cryptainer = _encrypt_cryptainer(b"x")
    path = tmp_path / "x.flightbox"
    write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", overwrite=False)
    expected_bytes = path.read_bytes()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]

    for existing_name in ("x.flightbox", "x.flightbox~"):
        (tmp_path / existing_name).write_bytes(b"existing")
        for extra_kwargs in (dict(overwrite=False), {}):  # Refused by default
            with pytest.raises(FileExistsError) as exc_info:
                write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", **extra_kwargs)
            assert exc_info.value.filename == str(tmp_path / existing_name)
            assert (tmp_path / existing_name).read_bytes() == b"existing"
        (tmp_path / existing_name).unlink()
        assert list(tmp_path.iterdir()) == []  # Nothing else left

    # Refused before anything is encoded: even a cryptainer unfit for a flightbox file gives FileExistsError
    path.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        write_flightbox_file(path, dict(cryptainer, cryptainer_state="STARTED"), payload_ciphertext=b"abc")
    path.unlink()

    # A temporary file appearing between the early check and the creation is refused, and left untouched
    original_ensure_paths_not_existing = _flightbox_file._ensure_paths_not_existing

    def _check_then_create_temporary_file(paths):
        original_ensure_paths_not_existing(paths)
        (tmp_path / "x.flightbox~").write_bytes(b"concurrent")

    with mock.patch.object(_flightbox_file, "_ensure_paths_not_existing", _check_then_create_temporary_file):
        with pytest.raises(FileExistsError):
            write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox~"]
    assert (tmp_path / "x.flightbox~").read_bytes() == b"concurrent"
    (tmp_path / "x.flightbox~").unlink()

    # With overwrite=True, an existing final file is replaced
    path.write_bytes(b"existing")
    write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", overwrite=True)
    assert path.read_bytes() == expected_bytes
    path.unlink()

    write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", overwrite=False)
    assert path.read_bytes() == expected_bytes


def test_one_call_write_with_overwrite_deletes_a_leftover_temporary_link(tmp_path):
    cryptainer = _encrypt_cryptainer(b"x")
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir()
    path = storage_dir / "x.flightbox"
    temporary_path = storage_dir / "x.flightbox~"
    victim_path = tmp_path / "victim.txt"
    victim_path.write_bytes(b"victim content")
    try:
        os.symlink(victim_path, temporary_path)
    except (OSError, NotImplementedError) as exc:  # E.g. Windows without the privilege of creating symbolic links
        pytest.skip("Symbolic links can't be created here: %s" % exc)

    write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", overwrite=True)
    assert victim_path.read_bytes() == b"victim content"  # The link was removed, not followed
    assert not path.is_symlink() and path.is_file()
    assert sorted(p.name for p in storage_dir.iterdir()) == ["x.flightbox"]
    assert read_flightbox_file(path).payload_ciphertext == b"abc"


def test_one_call_write_with_overwrite_refuses_a_directory_at_the_temporary_name(tmp_path):
    cryptainer = _encrypt_cryptainer(b"x")
    path = tmp_path / "x.flightbox"
    temporary_path = tmp_path / "x.flightbox~"
    temporary_path.mkdir()
    (temporary_path / "inside").write_bytes(b"inside")
    with pytest.raises(OSError) as exc_info:
        write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", overwrite=True)
    assert exc_info.value.filename == str(temporary_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox~"]
    assert (temporary_path / "inside").read_bytes() == b"inside"


@pytest.mark.parametrize("os_name", ["nt", "posix", "posix_without_hard_links"])
def test_rename_without_replacing(tmp_path, os_name):
    if os_name == "nt" and os.name != "nt":
        pytest.skip("os.rename() refuses an existing target on Windows only")
    source, target = tmp_path / "source", tmp_path / "target"
    with mock.patch.object(_flightbox_file.os, "name", os_name.split("_")[0]), mock.patch.object(
        _flightbox_file.os, "link", side_effect=PermissionError("no hard links") if "without" in os_name else os.link
    ):
        source.write_bytes(b"source")
        target.write_bytes(b"target")
        with pytest.raises(FileExistsError) as exc_info:
            _flightbox_file._rename_without_replacing(source, target)
        assert exc_info.value.filename == str(target)
        assert source.read_bytes() == b"source" and target.read_bytes() == b"target"

        target.unlink()
        _flightbox_file._rename_without_replacing(source, target)
        assert sorted(p.name for p in tmp_path.iterdir()) == ["target"]
        assert target.read_bytes() == b"source"


class _StreamWithFailingWrite:
    def __init__(self, stream):
        self._stream = stream

    @property
    def closed(self):
        return self._stream.closed

    def write(self, data):
        raise OSError(28, "Disk full")

    def close(self):
        self._stream.close()


def _make_head_write_fail(monkeypatch, failing_call):
    """Make the writing of the label and the head of flightbox files fail, at their write or at their commit."""
    if failing_call == "fsync":
        monkeypatch.setattr(_flightbox_file.os, "fsync", mock.Mock(side_effect=OSError(28, "Disk full")))
    else:
        monkeypatch.setattr(
            _flightbox_file, "open", lambda *args, **kwargs: _StreamWithFailingWrite(open(*args, **kwargs)), raising=False
        )


@pytest.mark.parametrize("failing_call", ["fsync", "write"])
def test_one_call_failed_head_write(tmp_path, monkeypatch, failing_call):
    cryptainer = _encrypt_cryptainer(b"x")
    path = tmp_path / "x.flightbox"
    path.write_bytes(b"existing")
    _make_head_write_fail(monkeypatch, failing_call)

    with pytest.raises(OSError, match="Disk full"):
        write_flightbox_file(path, cryptainer, payload_ciphertext=b"abc", overwrite=True)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]  # No orphan temporary file
    assert path.read_bytes() == b"existing"


# --- 3.1: suffix, format value and document reading ---


def test_flightbox_suffix_and_format_value():
    from wacryptolib.cryptainer import (
        CRYPTAINER_FILE_FORMATS,
        CRYPTAINER_SUFFIXES,
        FLIGHTBOX_FILE_FORMAT,
        FLIGHTBOX_FILE_SUFFIX,
        get_cryptainer_document_format,
        get_cryptainer_file_format_from_filename,
        get_cryptainer_suffix,
        split_cryptainer_suffix,
    )
    from wacryptolib.utilities import DocumentFormat

    assert FLIGHTBOX_FILE_SUFFIX == ".flightbox" and FLIGHTBOX_FILE_FORMAT == "flightbox"
    assert FLIGHTBOX_FILE_SUFFIX in CRYPTAINER_SUFFIXES
    assert CRYPTAINER_FILE_FORMATS == ("json", "cbor", "flightbox")
    assert get_cryptainer_suffix("flightbox") == ".flightbox"
    with pytest.raises(ValueError, match="Unknown cryptainer file format"):
        get_cryptainer_suffix("FLIGHTBOX")
    assert get_cryptainer_document_format("flightbox") == DocumentFormat.CBOR
    assert get_cryptainer_document_format("json") == DocumentFormat.JSON
    assert get_cryptainer_document_format("cbor") == DocumentFormat.CBOR

    for name, expected in [
        ("x.flightbox", ("x", "flightbox")),
        ("x.flightbox~", ("x", "flightbox")),
        ("Clip.MP4.FlightBox", ("Clip.MP4", "flightbox")),
        ("x.FLIGHTBOX~", ("x", "flightbox")),
        ("video.mp4.crypt.flightbox", ("video.mp4.crypt", "flightbox")),  # No ".crypt" part in this suffix
        (os.path.join("Dir", "x.Flightbox"), (os.path.join("Dir", "x"), "flightbox")),
    ]:
        assert split_cryptainer_suffix(name) == expected, name
        assert get_cryptainer_file_format_from_filename(name) == "flightbox", name

    for name in ["x.flightbox.payload", "x.flightboxes", "flightbox", "x.flight.box", "x.flightbox~~"]:
        assert split_cryptainer_suffix(name) is None, name
        assert get_cryptainer_file_format_from_filename(name) is None, name


def test_flightbox_extension_recognition_and_normalization():
    from wacryptolib.utilities import (
        FLIGHTBOX_FILE_EXTENSION,
        RECOGNIZED_EXTENSIONS,
        get_document_format_from_filename,
        get_recognized_extension,
        normalize_recognized_extension,
    )

    assert FLIGHTBOX_FILE_EXTENSION in RECOGNIZED_EXTENSIONS
    assert get_recognized_extension("x.FlightBox") == ".flightbox"
    assert get_recognized_extension("x.flightbox~") is None
    assert normalize_recognized_extension("Clip.MP4.FLIGHTBOX") == "Clip.MP4.flightbox"
    assert normalize_recognized_extension("Clip.MP4.FlightBox~") == "Clip.MP4.flightbox~"
    assert get_document_format_from_filename("x.flightbox") is None  # Not a document format


@pytest.mark.parametrize("name", ["x.flightbox", "X.FLIGHTBOX", "rec.FlightBox"])
def test_document_reading_refuses_flightbox_name(tmp_path, name):
    from wacryptolib.utilities import DocumentFormatError, load_from_document_bytes, load_from_document_file

    document_bytes = dump_to_cbor_bytes({"a": 1})  # Even a real document is refused under this name
    path = tmp_path / name
    path.write_bytes(document_bytes)
    with pytest.raises(DocumentFormatError, match="is a flightbox file, not a document") as exc_info:
        load_from_document_file(path)
    assert name in str(exc_info.value)
    with pytest.raises(DocumentFormatError, match="is a flightbox file, not a document"):
        load_from_document_bytes(document_bytes, filename=name, format="cbor")


def test_document_reading_refuses_flightbox_content(tmp_path):
    from wacryptolib.utilities import (
        DocumentFormatError,
        detect_document_format,
        load_from_document_bytes,
        load_from_document_file,
    )

    cryptainer = _encrypt_cryptainer(b"some data")
    flightbox_path = tmp_path / "rec.flightbox"
    write_flightbox_file(flightbox_path, cryptainer, payload_ciphertext=b"0123456789")
    data = flightbox_path.read_bytes()

    renamed_path = tmp_path / "x.cbor"  # A flightbox file renamed with a document extension
    renamed_path.write_bytes(data)
    with pytest.raises(DocumentFormatError, match="Document file 'x.cbor' is a flightbox file, not a document"):
        load_from_document_file(renamed_path)
    with pytest.raises(DocumentFormatError, match="is a flightbox file, not a document"):
        load_from_document_file(renamed_path, format="cbor")

    # Content without a name, as read from STDIN, and the label alone
    for content in [data, FLIGHTBOX_FILE_LABEL]:
        with pytest.raises(DocumentFormatError, match="Document content is a flightbox file, not a document"):
            detect_document_format(content)
        with pytest.raises(DocumentFormatError, match="Document content is a flightbox file, not a document"):
            load_from_document_bytes(content)

    # Other CBOR sequence labels are not flightbox files, but aren't documents either
    with pytest.raises(DocumentFormatError, match="couldn't be detected"):
        detect_document_format(bytes.fromhex("d9d9f8") + b"other")


def test_document_format_and_dumping_refuse_flightbox_value(tmp_path):
    from wacryptolib.utilities import (
        DOCUMENT_FORMATS,
        DocumentFormatError,
        dump_to_document_bytes,
        dump_to_document_file,
        load_from_document_bytes,
    )

    assert "flightbox" not in DOCUMENT_FORMATS
    with pytest.raises(ValueError, match="Unknown document format"):
        dump_to_document_bytes({"a": 1}, format="flightbox")
    with pytest.raises(ValueError, match="Unknown document format"):
        load_from_document_bytes(b"{}", format="flightbox")
    path = tmp_path / "x.flightbox"
    with pytest.raises(ValueError, match="Unknown document format"):
        dump_to_document_file(path, {"a": 1}, format="flightbox")
    with pytest.raises(DocumentFormatError, match="has no .json or .cbor extension"):
        dump_to_document_file(path, {"a": 1})
    assert not path.exists()


# --- 3.2: filesystem functions ---


def _make_flightbox_file(tmp_path, name="x.flightbox", payload=b"some payload data" * 1000, keystore_pool=None):
    from wacryptolib.cryptainer import dump_cryptainer_to_filesystem

    cryptainer = _encrypt_cryptainer(payload, keystore_pool=keystore_pool)
    path = tmp_path / name
    dump_cryptainer_to_filesystem(path, cryptainer)
    return path, cryptainer


@pytest.mark.parametrize("offload_payload_ciphertext", [True, False])
def test_filesystem_explicit_flightbox_path(tmp_path, offload_payload_ciphertext):
    from wacryptolib.cryptainer import (
        decrypt_payload_from_cryptainer,
        dump_cryptainer_to_filesystem,
        get_cryptainer_size_on_filesystem,
        load_cryptainer_from_filesystem,
    )

    keystore_pool = InMemoryKeystorePool()
    payload = b"some payload data" * 1000
    cryptainer = _encrypt_cryptainer(payload, keystore_pool=keystore_pool)
    path = tmp_path / "x.flightbox"
    dump_cryptainer_to_filesystem(path, cryptainer, offload_payload_ciphertext=offload_payload_ciphertext)

    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]  # No payload file, no temporary file
    data = path.read_bytes()
    assert data.startswith(FLIGHTBOX_FILE_LABEL)
    assert get_cryptainer_size_on_filesystem(path) == len(data)
    assert read_flightbox_file(path).findings == []

    loaded = load_cryptainer_from_filesystem(path)
    assert loaded == cryptainer  # Same tree, with the inline ciphertext
    result, _report = decrypt_payload_from_cryptainer(loaded, keystore_pool=keystore_pool)
    assert result == payload

    loaded_without_ciphertext = load_cryptainer_from_filesystem(path, include_payload_ciphertext=False)
    assert "payload_ciphertext_struct" not in loaded_without_ciphertext
    assert loaded_without_ciphertext == {k: v for k, v in cryptainer.items() if k != "payload_ciphertext_struct"}

    # Deterministic output, whatever the offloading argument
    other_path = tmp_path / "other" / "y.flightbox"
    other_path.parent.mkdir()
    dump_cryptainer_to_filesystem(other_path, cryptainer, offload_payload_ciphertext=not offload_payload_ciphertext)
    assert other_path.read_bytes() == data


def test_filesystem_refuses_unfinished_flightbox_dump(tmp_path):
    from wacryptolib.cryptainer import dump_cryptainer_to_filesystem

    cryptainer = dict(_encrypt_cryptainer(b"x"), cryptainer_state=CRYPTAINER_STATES.STARTED)
    with pytest.raises(FlightboxFileError, match="FINISHED"):
        dump_cryptainer_to_filesystem(tmp_path / "x.flightbox", cryptainer)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["c.FLIGHTBOX", "Clip.MP4.FlightBox", "x.flightbox~", "x.FLIGHTBOX~"])
def test_filesystem_flightbox_suffix_in_any_letter_case(tmp_path, name):
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem

    source, cryptainer = _make_flightbox_file(tmp_path, name="source.flightbox")
    path = tmp_path / name
    path.write_bytes(source.read_bytes())
    assert load_cryptainer_from_filesystem(path) == cryptainer


def test_filesystem_recognition_by_content(tmp_path):
    from wacryptolib.cryptainer import dump_cryptainer_to_filesystem, load_cryptainer_from_filesystem
    from wacryptolib.utilities import DocumentFormatError

    source, cryptainer = _make_flightbox_file(tmp_path)

    # Name without recognized extension: recognized by its label, also as a temporary name
    for name in ["recording.bin", "recording", "recording.bin~"]:
        path = tmp_path / name
        path.write_bytes(source.read_bytes())
        assert load_cryptainer_from_filesystem(path) == cryptainer, name

    # Name with a document extension: read as a document, which refuses the flightbox content
    for name in ["x.crypt.cbor", "x.CRYPT.JSON", "x.crypt", "x.cbor"]:
        path = tmp_path / name
        path.write_bytes(source.read_bytes())
        with pytest.raises(DocumentFormatError, match="is a flightbox file, not a document"):
            load_cryptainer_from_filesystem(path)

    # Documents without recognized extension are still detected from their content
    for name, format_path in [("doc.dat", "a.crypt.cbor"), ("doc2.dat", "a.crypt.json")]:
        dump_cryptainer_to_filesystem(tmp_path / format_path, cryptainer, offload_payload_ciphertext=False)
        path = tmp_path / name
        path.write_bytes((tmp_path / format_path).read_bytes())
        assert load_cryptainer_from_filesystem(path) == cryptainer, name


@pytest.mark.parametrize("name", ["x.flightbox", "X.FlightBox", "x.flightbox~"])
def test_filesystem_document_under_flightbox_name_refused(tmp_path, name):
    from wacryptolib.cryptainer import dump_cryptainer_to_filesystem, load_cryptainer_from_filesystem

    cryptainer = _encrypt_cryptainer(b"x")
    dump_cryptainer_to_filesystem(tmp_path / "a.crypt.cbor", cryptainer, offload_payload_ciphertext=False)
    path = tmp_path / name
    path.write_bytes((tmp_path / "a.crypt.cbor").read_bytes())
    with pytest.raises(FlightboxFileError, match="doesn't start with the flightbox label") as exc_info:
        load_cryptainer_from_filesystem(path)
    assert name in str(exc_info.value)


def test_filesystem_stray_payload_next_to_flightbox_file(tmp_path):
    from wacryptolib.cryptainer import (
        delete_cryptainer_from_filesystem,
        get_cryptainer_size_on_filesystem,
        load_cryptainer_from_filesystem,
    )

    path, cryptainer = _make_flightbox_file(tmp_path, name="X.FlightBox")
    stray_path = tmp_path / "X.FlightBox.payload"
    stray_path.write_bytes(b"unrelated" * 100)

    assert get_cryptainer_size_on_filesystem(path) == path.stat().st_size
    assert load_cryptainer_from_filesystem(path) == cryptainer  # Stray file not read
    delete_cryptainer_from_filesystem(path)
    assert not path.exists()
    assert stray_path.read_bytes() == b"unrelated" * 100


# --- 3.3: findings in the operation report ---


def _append_amendment(path, **changes):
    """Append to a flightbox file a copy of its last document, with some fields changed."""
    data = path.read_bytes()
    last_offset, last_end = _split_items(data)[-1]
    amendment = dict(load_from_cbor_bytes(data[last_offset:last_end]), **changes)
    path.write_bytes(data + dump_to_cbor_bytes(amendment))


def test_flightbox_findings_reach_the_operation_report(tmp_path):
    from wacryptolib.cryptainer import (
        DecryptionErrorCriticity,
        DecryptionErrorType,
        OperationReport,
        decrypt_payload_from_cryptainer,
        load_cryptainer_from_filesystem,
    )

    keystore_pool = InMemoryKeystorePool()
    payload = b"recorded data" * 500
    path, _cryptainer = _make_flightbox_file(tmp_path, payload=payload, keystore_pool=keystore_pool)
    _append_amendment(path, cryptainer_metadata=dict(a=2))

    operation_report = OperationReport()
    with mock.patch.object(_flightbox_file, "logger") as logger:
        cryptainer = load_cryptainer_from_filesystem(path, operation_report=operation_report)
    assert cryptainer["cryptainer_metadata"] == dict(a=2)  # The last document
    assert logger.error.call_count == 1 and "cryptainer_metadata" in logger.error.call_args[0][2]

    entries = operation_report.get_all_entries()
    assert len(entries) == 1
    assert entries[0]["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR
    assert entries[0]["entry_criticity"] == DecryptionErrorCriticity.ERROR
    assert "x.flightbox" in entries[0]["entry_message"] and "cryptainer_metadata" in entries[0]["entry_message"]

    result, returned_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, operation_report=operation_report
    )
    assert result == payload  # Still decrypted, with the last document
    assert returned_report is operation_report
    all_entries = operation_report.get_all_entries()
    assert all_entries[0] == entries[0]  # Decryption entries come after the findings
    assert len(all_entries) > 1
    assert all(entry["entry_type"] != DecryptionErrorType.FLIGHTBOX_FILE_ERROR for entry in all_entries[1:])


def test_flightbox_warnings_reach_the_operation_report(tmp_path):
    from wacryptolib.cryptainer import (
        DecryptionErrorCriticity,
        DecryptionErrorType,
        OperationReport,
        load_cryptainer_from_filesystem,
    )

    path, _cryptainer = _make_flightbox_file(tmp_path)
    data = path.read_bytes()
    tail_offset, tail_end = _split_items(data)[-1]
    path.write_bytes(data[: tail_offset + 10])  # Cut inside the tail, under a final name

    operation_report = OperationReport()
    with mock.patch.object(_flightbox_file, "logger") as logger:
        cryptainer = load_cryptainer_from_filesystem(path, operation_report=operation_report)
    assert cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    assert logger.warning.call_count == 2 and logger.error.call_count == 0
    entries = operation_report.get_all_entries()
    assert [entry["entry_criticity"] for entry in entries] == [DecryptionErrorCriticity.WARNING] * 2
    assert all(entry["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR for entry in entries)
    head_offset = len(FLIGHTBOX_FILE_LABEL)  # The unfinished cryptainer is the head, the last complete document
    assert "at offset %d" % head_offset in entries[0]["entry_message"] and "final name" in entries[0]["entry_message"]
    assert "at offset %d" % tail_offset in entries[1]["entry_message"]


def test_flightbox_findings_without_operation_report(tmp_path):
    from wacryptolib.cryptainer import (
        DecryptionErrorType,
        OperationReport,
        decrypt_payload_from_cryptainer,
        load_cryptainer_from_filesystem,
    )

    keystore_pool = InMemoryKeystorePool()
    payload = b"recorded data"
    path, _cryptainer = _make_flightbox_file(tmp_path, payload=payload, keystore_pool=keystore_pool)
    _append_amendment(path, cryptainer_metadata=dict(a=2))

    with mock.patch.object(_flightbox_file, "logger") as logger:
        cryptainer = load_cryptainer_from_filesystem(path)  # No report: the findings are only logged
    assert logger.error.call_count == 1 and "cryptainer_metadata" in logger.error.call_args[0][2]

    result, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
    assert result == payload
    assert isinstance(operation_report, OperationReport)  # A new report, as before
    assert all(
        entry["entry_type"] != DecryptionErrorType.FLIGHTBOX_FILE_ERROR for entry in operation_report.get_all_entries()
    )


def test_consistent_flightbox_file_gives_no_report_entry(tmp_path):
    from wacryptolib.cryptainer import OperationReport, load_cryptainer_from_filesystem

    path, cryptainer = _make_flightbox_file(tmp_path)
    operation_report = OperationReport()
    with mock.patch.object(_flightbox_file, "logger") as logger:
        assert load_cryptainer_from_filesystem(path, operation_report=operation_report) == cryptainer
    assert operation_report.get_all_entries() == []
    assert logger.error.call_count == 0 and logger.warning.call_count == 0


def test_document_cryptainers_ignore_the_operation_report(tmp_path):
    from wacryptolib.cryptainer import (
        OperationReport,
        dump_cryptainer_to_filesystem,
        load_cryptainer_from_filesystem,
    )

    cryptainer = _encrypt_cryptainer(b"data")
    path = tmp_path / "x.crypt.cbor"
    dump_cryptainer_to_filesystem(path, cryptainer)
    operation_report = OperationReport()
    assert load_cryptainer_from_filesystem(path, operation_report=operation_report) == cryptainer
    assert operation_report.get_all_entries() == []


# --- 4.1 and 4.2: streamed writing by the encryption pipeline ---


_STREAMABLE_CRYPTOCONF = dict(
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
        ),
        dict(
            payload_cipher_algo="AES_EAX",
            key_cipher_layers=[dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)],
            payload_ciphertext_signatures=[],
        ),
    ]
)


def _build_flightbox_pipeline(path, keystore_pool, dump_initial_cryptainer=True, **kwargs):
    from wacryptolib.cryptainer import CryptainerEncryptionPipeline

    kwargs.setdefault("cryptoconf", _STREAMABLE_CRYPTOCONF)
    return CryptainerEncryptionPipeline(
        path,
        cryptainer_metadata=dict(device="cam1"),
        signature_policy=None,
        keystore_pool=keystore_pool,
        dump_initial_cryptainer=dump_initial_cryptainer,
        **kwargs,
    )


def test_pipeline_flightbox_head_on_disk_before_the_ciphertext(tmp_path):
    path = tmp_path / "x.flightbox"
    temporary_path = tmp_path / "x.flightbox~"
    pipeline = _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool())

    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox~"]  # Only the temporary file
    data = temporary_path.read_bytes()
    assert data.startswith(FLIGHTBOX_FILE_LABEL)
    items = _split_items(data)
    assert len(items) == 1 and items[0][1] == len(data)  # The label and the complete head, nothing else
    head = load_from_cbor_bytes(data[items[0][0] :])
    assert head["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    assert head["payload_ciphertext_struct"] == OFFLOADED_PAYLOAD_CIPHERTEXT_MARKER
    assert head == build_flightbox_head(head)  # Late fields already reset
    content = read_flightbox_file(temporary_path)
    assert content.payload_ciphertext == b"" and content.findings == []
    pipeline.abort()


def test_pipeline_flightbox_append_only_and_finalized(tmp_path):
    from wacryptolib.cryptainer import decrypt_payload_from_cryptainer, load_cryptainer_from_filesystem

    keystore_pool = InMemoryKeystorePool()
    path = tmp_path / "x.flightbox"
    temporary_path = tmp_path / "x.flightbox~"
    pipeline = _build_flightbox_pipeline(path, keystore_pool=keystore_pool)

    chunks = [b"a" * 100, b"", b"b" * 5000, os.urandom(3 * 1024 * 1024 + 7), b"c"]
    contents = [temporary_path.read_bytes()]
    for chunk in chunks:
        pipeline.encrypt_chunk(chunk)
        contents.append(temporary_path.read_bytes())
    pipeline.finalize_cryptainer()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]  # No temporary file, no payload file
    contents.append(path.read_bytes())
    for previous, following in zip(contents, contents[1:]):
        assert following.startswith(previous)  # Bytes already written never change

    content = read_flightbox_file(path)
    assert content.findings == [] and content.document_count == 2
    cryptainer = load_cryptainer_from_filesystem(path)
    assert cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED
    assert cryptainer["cryptainer_metadata"] == dict(device="cam1")
    result, operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
    assert result == b"".join(chunks)
    assert not operation_report.has_errors()


def test_pipeline_flightbox_same_documents_as_one_call_dump(tmp_path):
    from wacryptolib.cryptainer import dump_cryptainer_to_filesystem, load_cryptainer_from_filesystem

    path = tmp_path / "streamed.flightbox"
    pipeline = _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool())
    for _ in range(3):
        pipeline.encrypt_chunk(b"x" * 1000)
    pipeline.finalize_cryptainer()

    other_path = tmp_path / "dumped.flightbox"
    dump_cryptainer_to_filesystem(other_path, load_cryptainer_from_filesystem(path))
    streamed_data, dumped_data = path.read_bytes(), other_path.read_bytes()
    streamed_items, dumped_items = _split_items(streamed_data), _split_items(dumped_data)
    for index in (0, -1):  # Head, then tail
        (streamed_start, streamed_end), (dumped_start, dumped_end) = streamed_items[index], dumped_items[index]
        assert streamed_data[streamed_start:streamed_end] == dumped_data[dumped_start:dumped_end]


def test_pipeline_flightbox_existing_file_kept_until_finalization(tmp_path):
    path = tmp_path / "x.flightbox"
    path.write_bytes(b"former bytes")

    # Refused by default
    with pytest.raises(FileExistsError) as exc_info:
        _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool())
    assert exc_info.value.filename == str(path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]
    assert path.read_bytes() == b"former bytes"

    pipeline = _build_flightbox_pipeline(
        path, keystore_pool=InMemoryKeystorePool(), dump_initial_cryptainer=False, overwrite=True
    )
    pipeline.encrypt_chunk(b"a" * 100)
    assert path.read_bytes() == b"former bytes"
    pipeline.abort()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]
    assert path.read_bytes() == b"former bytes"

    pipeline = _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool(), overwrite=True)
    pipeline.encrypt_chunk(b"a" * 100)
    pipeline.finalize_cryptainer()  # Only the rename replaces it
    assert read_flightbox_file(path).cryptainer["cryptainer_state"] == CRYPTAINER_STATES.FINISHED


def test_pipeline_flightbox_final_file_appearing_during_recording(tmp_path):
    from wacryptolib.cryptainer import load_cryptainer_from_filesystem

    path = tmp_path / "x.flightbox"
    temporary_path = tmp_path / "x.flightbox~"
    pipeline = _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool())
    pipeline.encrypt_chunk(b"a" * 1000)
    path.write_bytes(b"concurrent")  # E.g. by another recorder of the same name
    with pytest.raises(FileExistsError) as exc_info:
        pipeline.finalize_cryptainer()
    assert exc_info.value.filename == str(path)
    assert path.read_bytes() == b"concurrent"
    # The finished recording is kept under the temporary name, like after any failure of the final rename
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox", "x.flightbox~"]
    assert read_flightbox_file(temporary_path).findings == []
    assert load_cryptainer_from_filesystem(temporary_path)["cryptainer_state"] == CRYPTAINER_STATES.FINISHED


def test_pipeline_flightbox_failure_with_recovery(tmp_path):
    from wacryptolib.cryptainer import CryptainerEncryptor, load_cryptainer_from_filesystem
    from wacryptolib.exceptions import EncryptionError

    path = tmp_path / "x.flightbox"
    temporary_path = tmp_path / "x.flightbox~"
    pipeline = _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool(), dump_initial_cryptainer=True)
    pipeline.encrypt_chunk(b"a" * 1000)
    written = temporary_path.read_bytes()
    with mock.patch.object(pipeline._encryption_pipeline, "encrypt_chunk", side_effect=OSError(28, "Disk full")):
        with pytest.raises(OSError, match="Disk full"):
            pipeline.encrypt_chunk(b"b" * 1000)
    with pytest.raises(EncryptionError, match="has failed"):
        pipeline.finalize_cryptainer()
    assert pipeline._output_data_stream.closed

    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox~"]
    assert temporary_path.read_bytes() == written
    content = read_flightbox_file(temporary_path)
    assert content.findings == []  # A head and complete chunks, under a temporary name
    header_sizes = {24: 2, 25: 3, 26: 5, 27: 9}  # By additional information, else 1 byte
    chunk_contents = [
        written[start + header_sizes.get(written[start] & 0x1F, 1) : end] for start, end in _split_items(written)[1:]
    ]
    assert content.payload_ciphertext == b"".join(chunk_contents) and content.ciphertext_size > 0
    cryptainer = load_cryptainer_from_filesystem(temporary_path)
    assert cryptainer["cryptainer_state"] == CRYPTAINER_STATES.STARTED

    # Same at finalization, here when signing
    temporary_path.unlink()
    pipeline = _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool(), dump_initial_cryptainer=True)
    pipeline.encrypt_chunk(b"a" * 1000)
    with mock.patch.object(
        CryptainerEncryptor, "add_authentication_data_to_cryptainer", side_effect=RuntimeError("No signer")
    ):
        with pytest.raises(RuntimeError, match="No signer"):
            pipeline.finalize_cryptainer()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox~"]
    assert load_cryptainer_from_filesystem(temporary_path)["cryptainer_state"] == CRYPTAINER_STATES.STARTED


@pytest.mark.parametrize("failure", ["chunk", "finalization", "rename", "replace", "abort"])
def test_pipeline_flightbox_failure_without_recovery(tmp_path, failure):
    from wacryptolib.cryptainer import _encryption_pipeline

    path = tmp_path / "x.flightbox"
    pipeline = _build_flightbox_pipeline(
        path,
        keystore_pool=InMemoryKeystorePool(),
        dump_initial_cryptainer=False,
        overwrite=(failure == "replace"),
    )
    pipeline.encrypt_chunk(b"a" * 1000)
    if failure == "chunk":
        with mock.patch.object(pipeline._output_data_stream, "write", side_effect=OSError(28, "Disk full")):
            with pytest.raises(OSError, match="Disk full"):
                pipeline.encrypt_chunk(b"b" * 1000)
    elif failure == "finalization":
        with mock.patch.object(pipeline._output_data_stream, "finish", side_effect=OSError(28, "Disk full")):
            with pytest.raises(OSError, match="Disk full"):
                pipeline.finalize_cryptainer()
    elif failure == "rename":
        with mock.patch.object(_encryption_pipeline, "_rename_without_replacing", side_effect=OSError("rename failed")):
            with pytest.raises(OSError, match="rename failed"):
                pipeline.finalize_cryptainer()
    elif failure == "replace":  # With overwrite
        with mock.patch.object(_encryption_pipeline.os, "replace", side_effect=OSError("rename failed")):
            with pytest.raises(OSError, match="rename failed"):
                pipeline.finalize_cryptainer()
    else:
        pipeline.abort()
    assert pipeline._output_data_stream.closed
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("dump_initial_cryptainer", [True, False])
@pytest.mark.parametrize("failing_call", ["fsync", "write"])
def test_pipeline_flightbox_failed_head_write(tmp_path, monkeypatch, failing_call, dump_initial_cryptainer):
    path = tmp_path / "x.flightbox"
    path.write_bytes(b"existing")
    _make_head_write_fail(monkeypatch, failing_call)

    with pytest.raises(OSError, match="Disk full"):
        _build_flightbox_pipeline(
            path,
            keystore_pool=InMemoryKeystorePool(),
            dump_initial_cryptainer=dump_initial_cryptainer,
            overwrite=True,  # Else refused before any write
        )
    # Even with a recovery copy asked, since the temporary file holds no loadable cryptainer
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]
    assert path.read_bytes() == b"existing"


def test_pipeline_flightbox_refused_inputs_create_no_file(tmp_path):
    from wacryptolib.exceptions import SchemaValidationError

    path = tmp_path / "x.flightbox"
    invalid_cryptoconf = dict(payload_cipher_layers=[dict(payload_cipher_algo="AES_CBC", comment="unexpected")])
    with pytest.raises(SchemaValidationError):
        _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool(), cryptoconf=invalid_cryptoconf)
    assert list(tmp_path.iterdir()) == []

    from wacryptolib.cryptainer import CryptainerEncryptionPipeline

    with pytest.raises(SchemaValidationError, match="non-text map key"):
        CryptainerEncryptionPipeline(
            path,
            cryptoconf=_STREAMABLE_CRYPTOCONF,
            cryptainer_metadata={1: "integer key"},
            signature_policy=None,
            keystore_pool=InMemoryKeystorePool(),
        )
    assert list(tmp_path.iterdir()) == []

    # A head above the size limit of documents is refused before the file is created
    with mock.patch.object(_flightbox_file, "MAX_FLIGHTBOX_DOCUMENT_SIZE", 100):
        with pytest.raises(FlightboxFileError, match="exceeds"):
            _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool())
    assert list(tmp_path.iterdir()) == []


def test_pipeline_flightbox_commits_head_and_tail(tmp_path):
    from wacryptolib.cryptainer import _encryption_pipeline

    path = tmp_path / "x.flightbox"
    temporary_path = tmp_path / "x.flightbox~"
    events = []
    real_fsync, real_rename = os.fsync, _encryption_pipeline._rename_without_replacing

    def _fsync(fileno):
        events.append(("fsync", temporary_path.stat().st_size))
        return real_fsync(fileno)

    def _rename(source, target):
        events.append(("replace", os.path.getsize(source)))
        return real_rename(source, target)

    with mock.patch.object(_flightbox_file.os, "fsync", side_effect=_fsync), mock.patch.object(
        _encryption_pipeline, "_rename_without_replacing", side_effect=_rename
    ):
        pipeline = _build_flightbox_pipeline(path, keystore_pool=InMemoryKeystorePool())
        head_size = temporary_path.stat().st_size
        assert events == [("fsync", head_size)]  # Committed once the label and the head are written
        pipeline.encrypt_chunk(b"a" * 1000)
        pipeline.encrypt_chunk(b"b" * 1000)
        assert len(events) == 1  # No commit per chunk
        pipeline.finalize_cryptainer()

    final_size = path.stat().st_size
    assert events == [("fsync", head_size), ("fsync", final_size), ("replace", final_size)]


# --- 4.4: streaming shortcut ---


@pytest.mark.parametrize("payload_kind", ["bytes", "file"])
def test_stream_shortcut_to_flightbox_file(tmp_path, payload_kind):
    from wacryptolib.cryptainer import (
        decrypt_payload_from_cryptainer,
        encrypt_payload_and_stream_cryptainer_to_filesystem,
        load_cryptainer_from_filesystem,
    )

    keystore_pool = InMemoryKeystorePool()
    payload = os.urandom(DEFAULT_DATA_CHUNK_SIZE * 2 + 1234)
    source_path = tmp_path / "source.bin"
    source_path.write_bytes(payload)
    path = tmp_path / "out" / "x.flightbox"
    path.parent.mkdir()

    if payload_kind == "bytes":
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            payload,
            cryptainer_filepath=path,
            cryptoconf=_STREAMABLE_CRYPTOCONF,
            cryptainer_metadata=None,
            keystore_pool=keystore_pool,
        )
    else:
        with open(source_path, "rb") as payload_stream:
            encrypt_payload_and_stream_cryptainer_to_filesystem(
                payload_stream,
                cryptainer_filepath=path,
                cryptoconf=_STREAMABLE_CRYPTOCONF,
                cryptainer_metadata=None,
                keystore_pool=keystore_pool,
            )

    assert sorted(p.name for p in path.parent.iterdir()) == ["x.flightbox"]
    data = path.read_bytes()
    items = _split_items(data)
    assert len(items) >= 3 and items[-1][1] == len(data)  # Head, chunks and tail, nothing else
    assert read_flightbox_file(path).findings == []
    cryptainer = load_cryptainer_from_filesystem(path)
    result, _operation_report = decrypt_payload_from_cryptainer(cryptainer, keystore_pool=keystore_pool)
    assert result == payload


def test_stream_shortcut_empty_payload_with_stream_cipher(tmp_path):
    from wacryptolib.cryptainer import (
        decrypt_payload_from_cryptainer,
        encrypt_payload_and_stream_cryptainer_to_filesystem,
        load_cryptainer_from_filesystem,
    )

    keystore_pool = InMemoryKeystorePool()
    cryptoconf = dict(
        payload_cipher_layers=[
            dict(
                payload_cipher_algo="CHACHA20_POLY1305",
                key_cipher_layers=[
                    dict(key_cipher_algo="RSA_OAEP", key_cipher_trustee=LOCAL_KEYFACTORY_TRUSTEE_MARKER)
                ],
                payload_ciphertext_signatures=[],
            )
        ]
    )
    path = tmp_path / "empty.flightbox"
    encrypt_payload_and_stream_cryptainer_to_filesystem(
        b"", cryptainer_filepath=path, cryptoconf=cryptoconf, cryptainer_metadata=None, keystore_pool=keystore_pool
    )
    assert len(_split_items(path.read_bytes())) == 2  # Head and tail, without any chunk
    content = read_flightbox_file(path)
    assert content.payload_ciphertext == b"" and content.findings == []
    result, _operation_report = decrypt_payload_from_cryptainer(
        load_cryptainer_from_filesystem(path), keystore_pool=keystore_pool
    )
    assert result == b""


def test_stream_shortcut_leaves_nothing_on_source_failure(tmp_path):
    from wacryptolib.cryptainer import encrypt_payload_and_stream_cryptainer_to_filesystem

    class _BrokenPayloadStream:
        read_count = 0

        def read(self, size):
            self.read_count += 1
            if self.read_count >= 3:
                raise OSError(5, "Input/output error")
            return b"a" * size

    path = tmp_path / "x.flightbox"
    path.write_bytes(b"former bytes")
    with pytest.raises(OSError, match="Input/output error"):
        encrypt_payload_and_stream_cryptainer_to_filesystem(
            _BrokenPayloadStream(),
            cryptainer_filepath=path,
            cryptoconf=_STREAMABLE_CRYPTOCONF,
            cryptainer_metadata=None,
            keystore_pool=InMemoryKeystorePool(),
            overwrite=True,
        )
    assert sorted(p.name for p in tmp_path.iterdir()) == ["x.flightbox"]  # No temporary file left
    assert path.read_bytes() == b"former bytes"


# --- 5.1 to 5.3: cryptainer storage ---


def _sorted_names(directory):
    return sorted(p.name for p in directory.iterdir())


@pytest.mark.parametrize("offload_payload_ciphertext", [True, False])
def test_flightbox_storage_writes_single_files(tmp_path, offload_payload_ciphertext):
    from wacryptolib.cryptainer import CryptainerStorage, _storage

    keystore_pool = InMemoryKeystorePool()
    storage = CryptainerStorage(
        tmp_path,
        keystore_pool=keystore_pool,
        default_cryptoconf=_STREAMABLE_CRYPTOCONF,
        cryptainer_file_format="flightbox",
        offload_payload_ciphertext=offload_payload_ciphertext,
    )
    assert storage._key_ciphertext_format == "cbor"  # Default of flightbox storages

    # Streamed whatever the offloading setting, since the cryptoconf is streamable
    with mock.patch.object(_storage, "dump_cryptainer_to_filesystem") as one_call_dump:
        assert storage.encrypt_file("video.mp4", payload=b"video data", cryptainer_metadata=None) == (
            "video.mp4.flightbox"
        )
    assert one_call_dump.call_count == 0

    # Written in one call when the cryptoconf is not streamable
    with mock.patch.object(_storage, "is_cryptainer_cryptoconf_streamable", return_value=False):
        storage.enqueue_file_for_encryption("Clip.MP4", b"clip data", cryptainer_metadata=dict(a=1))
        storage.wait_for_idle_state()

    assert _sorted_names(tmp_path) == ["Clip.MP4.flightbox", "video.mp4.flightbox"]  # No payload file
    for name, payload in [("video.mp4.flightbox", b"video data"), ("Clip.MP4.flightbox", b"clip data")]:
        assert read_flightbox_file(tmp_path / name).findings == []
        result, operation_report = storage.decrypt_cryptainer_from_storage(name)
        assert result == payload and not operation_report.has_errors()


def test_flightbox_storage_recording_stream(tmp_path):
    from wacryptolib.cryptainer import CryptainerStorage

    storage = CryptainerStorage(
        tmp_path, keystore_pool=InMemoryKeystorePool(), default_cryptoconf=_STREAMABLE_CRYPTOCONF,
        cryptainer_file_format="flightbox",
    )
    stream = storage.create_cryptainer_encryption_stream("rec.mp4", cryptainer_metadata=None, signature_policy=None)
    assert storage.list_cryptainer_names(finished=False) == [pathlib.Path("rec.mp4.flightbox~")]
    assert storage.list_cryptainer_names() == []
    assert storage.load_cryptainer_from_storage("rec.mp4.flightbox~")["cryptainer_state"] == CRYPTAINER_STATES.STARTED
    chunks = [b"frame%d" % i * 100 for i in range(10)]
    for chunk in chunks:
        stream.encrypt_chunk(chunk)
    stream.finalize_cryptainer()

    assert storage.list_cryptainer_names(finished=None) == [pathlib.Path("rec.mp4.flightbox")]
    assert _sorted_names(tmp_path) == ["rec.mp4.flightbox"]
    result, operation_report = storage.decrypt_cryptainer_from_storage("rec.mp4.flightbox")
    assert result == b"".join(chunks) and not operation_report.has_errors()


@pytest.mark.parametrize("cryptainer_file_format", [None, "json", "cbor"])
def test_other_storages_read_flightbox_files(tmp_path, cryptainer_file_format):
    from wacryptolib.cryptainer import CryptainerStorage

    keystore_pool = InMemoryKeystorePool()
    _make_flightbox_file(tmp_path, name="c.flightbox", payload=b"payload c", keystore_pool=keystore_pool)
    _make_flightbox_file(tmp_path, name="d.FLIGHTBOX", payload=b"payload d", keystore_pool=keystore_pool)
    extra_kwargs = dict(cryptainer_file_format=cryptainer_file_format) if cryptainer_file_format else {}
    storage = CryptainerStorage(tmp_path, keystore_pool=keystore_pool, **extra_kwargs)
    assert storage.list_cryptainer_names(as_sorted_list=True) == [pathlib.Path("c.flightbox"), pathlib.Path("d.FLIGHTBOX")]
    assert storage.decrypt_cryptainer_from_storage("c.flightbox")[0] == b"payload c"
    assert storage.decrypt_cryptainer_from_storage("d.FLIGHTBOX")[0] == b"payload d"  # Any letter case


def test_flightbox_storage_warning_on_same_basename_in_another_format(tmp_path):
    from wacryptolib.cryptainer import CryptainerStorage, _storage, dump_cryptainer_to_filesystem

    keystore_pool = InMemoryKeystorePool()
    dump_cryptainer_to_filesystem(
        tmp_path / "video.mp4.crypt.cbor", _encrypt_cryptainer(b"old", keystore_pool=keystore_pool)
    )
    snapshot = {name: (tmp_path / name).read_bytes() for name in _sorted_names(tmp_path)}
    assert sorted(snapshot) == ["video.mp4.crypt.cbor", "video.mp4.crypt.cbor.payload"]

    storage = CryptainerStorage(
        tmp_path, keystore_pool=keystore_pool, default_cryptoconf=_STREAMABLE_CRYPTOCONF,
        cryptainer_file_format="flightbox",
    )
    with mock.patch.object(_storage, "logger") as logger:
        storage.encrypt_file("video.mp4", payload=b"new", cryptainer_metadata=None)
    warnings = [call[0][0] % call[0][1:] for call in logger.warning.call_args_list]
    assert len(warnings) == 1
    assert "video.mp4.flightbox" in warnings[0] and "existing cryptainer video.mp4.crypt.cbor," in warnings[0]
    for name, content in snapshot.items():
        assert (tmp_path / name).read_bytes() == content
    assert storage.decrypt_cryptainer_from_storage("video.mp4.crypt.cbor")[0] == b"old"
    assert storage.decrypt_cryptainer_from_storage("video.mp4.flightbox")[0] == b"new"

    # And the other way round
    cbor_storage = CryptainerStorage(
        tmp_path, keystore_pool=keystore_pool, default_cryptoconf=_STREAMABLE_CRYPTOCONF, cryptainer_file_format="cbor"
    )
    with mock.patch.object(_storage, "logger") as logger:
        cbor_storage.encrypt_file("video.mp4", payload=b"newer", cryptainer_metadata=None, overwrite=True)
    warnings = [call[0][0] % call[0][1:] for call in logger.warning.call_args_list]
    assert len(warnings) == 1 and "existing cryptainer video.mp4.flightbox," in warnings[0]
    assert storage.decrypt_cryptainer_from_storage("video.mp4.flightbox")[0] == b"new"


def test_flightbox_storage_listing_and_properties(tmp_path):
    from wacryptolib.cryptainer import CryptainerStorage, dump_cryptainer_to_filesystem

    cryptainer = _encrypt_cryptainer(b"some data")
    dump_cryptainer_to_filesystem(tmp_path / "c.crypt.cbor", cryptainer)  # With its payload file
    dump_cryptainer_to_filesystem(tmp_path / "c.flightbox", cryptainer)
    (tmp_path / "c.flightbox.payload").write_bytes(b"stray" * 1000)
    source_bytes = (tmp_path / "c.flightbox").read_bytes()
    (tmp_path / "e.flightbox~").write_bytes(source_bytes[: len(source_bytes) // 2])
    assert _sorted_names(tmp_path) == [
        "c.crypt.cbor", "c.crypt.cbor.payload", "c.flightbox", "c.flightbox.payload", "e.flightbox~"
    ]

    storage = CryptainerStorage(tmp_path)
    assert storage.list_cryptainer_names(as_sorted_list=True) == [pathlib.Path("c.crypt.cbor"), pathlib.Path("c.flightbox")]
    assert storage.list_cryptainer_names(finished=False) == [pathlib.Path("e.flightbox~")]
    properties = {
        str(entry["name"]): entry
        for entry in storage.list_cryptainer_properties(with_size=True, with_offloaded=True, finished=None)
    }
    assert properties["c.crypt.cbor"]["offloaded"] is True
    assert properties["c.flightbox"]["offloaded"] is False  # The stray payload file doesn't count
    assert properties["e.flightbox~"]["offloaded"] is False
    assert properties["c.flightbox"]["size"] == len(source_bytes)
    assert properties["e.flightbox~"]["size"] == len(source_bytes) // 2

    storage.delete_cryptainer("c.flightbox")
    storage.delete_cryptainer("e.flightbox~")
    assert _sorted_names(tmp_path) == ["c.crypt.cbor", "c.crypt.cbor.payload", "c.flightbox.payload"]


@pytest.mark.parametrize("purge_setting", ["age", "count", "quota"])
def test_flightbox_storage_purge_of_mixed_suffixes(tmp_path, purge_setting):
    import time
    from datetime import timedelta

    from wacryptolib.cryptainer import CryptainerStorage, dump_cryptainer_to_filesystem

    cryptainer = _encrypt_cryptainer(b"some data" * 100)
    now = time.time()
    ages_in_days = {"a.crypt": 10, "b.crypt.json": 8, "c.crypt.cbor": 6, "d.flightbox": 4, "e.flightbox~": 3,
                    "f.flightbox": 1}
    for name in ages_in_days:
        if name.endswith("~"):
            dump_cryptainer_to_filesystem(tmp_path / "tmp.flightbox", cryptainer)
            data = (tmp_path / "tmp.flightbox").read_bytes()
            (tmp_path / "tmp.flightbox").unlink()
            (tmp_path / name).write_bytes(data[: len(data) // 2])
        else:
            dump_cryptainer_to_filesystem(tmp_path / name, cryptainer)
    (tmp_path / "d.flightbox.payload").write_bytes(b"stray")  # Neither counted nor deleted
    for name, age_in_days in ages_in_days.items():
        timestamp = now - age_in_days * 24 * 3600
        os.utime(tmp_path / name, (timestamp, timestamp))

    sizes = {name: (tmp_path / name).stat().st_size for name in ages_in_days}
    for name in ["a.crypt", "b.crypt.json", "c.crypt.cbor"]:
        sizes[name] += (tmp_path / (name + ".payload")).stat().st_size

    if purge_setting == "age":
        storage = CryptainerStorage(tmp_path, max_cryptainer_age=timedelta(days=5))
    elif purge_setting == "count":
        storage = CryptainerStorage(tmp_path, max_cryptainer_count=3)
    else:
        storage = CryptainerStorage(tmp_path, max_cryptainer_quota=sizes["d.flightbox"] + sizes["e.flightbox~"]
                                    + sizes["f.flightbox"])
    assert storage.purge_exceeding_cryptainers() == 3
    assert _sorted_names(tmp_path) == ["d.flightbox", "d.flightbox.payload", "e.flightbox~", "f.flightbox"]


def _rewrite_head(path, **changes):
    """Rewrite the head of a flightbox file with some fields changed (the rest of the file is kept)."""
    data = path.read_bytes()
    head_start, head_end = _split_items(data)[0]
    head = dict(load_from_cbor_bytes(data[head_start:head_end]), **changes)
    path.write_bytes(data[:head_start] + dump_to_cbor_bytes(head) + data[head_end:])


def test_flightbox_storage_decryption_report(tmp_path):
    from wacryptolib.cryptainer import CryptainerStorage, DecryptionErrorCriticity, DecryptionErrorType

    keystore_pool = InMemoryKeystorePool()
    payload = b"recorded data" * 100
    path, _cryptainer = _make_flightbox_file(tmp_path, name="x.flightbox", payload=payload, keystore_pool=keystore_pool)
    storage = CryptainerStorage(tmp_path, keystore_pool=keystore_pool)

    # Consistent file: no entry of the flightbox file type
    result, operation_report = storage.decrypt_cryptainer_from_storage("x.flightbox")
    assert result == payload
    assert not [e for e in operation_report.get_all_entries() if e["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR]
    storage.check_cryptainer_sanity("x.flightbox")

    # Head and tail holding different metadata
    _rewrite_head(path, cryptainer_metadata=dict(a="forged"))
    result, operation_report = storage.decrypt_cryptainer_from_storage("x.flightbox")
    assert result == payload  # Decrypted with the tail
    first_entry = operation_report.get_all_entries()[0]
    assert first_entry["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR
    assert first_entry["entry_criticity"] == DecryptionErrorCriticity.ERROR
    assert "cryptainer_metadata" in first_entry["entry_message"]
    assert operation_report.has_errors()

    with pytest.raises(FlightboxFileError, match="cryptainer_metadata"):
        storage.check_cryptainer_sanity("x.flightbox")

    from wacryptolib.exceptions import ValidationError

    assert issubclass(FlightboxFileError, ValidationError)


def test_storage_decryption_with_override_of_former_signature(tmp_path):
    """Applications override `_decrypt_payload_from_cryptainer()` with its signature of older versions."""
    from wacryptolib.cryptainer import CryptainerStorage, DecryptionErrorType, OperationReport

    class _StorageWithFormerOverride(CryptainerStorage):
        calls = []

        def _decrypt_payload_from_cryptainer(
            self, cryptainer, passphrase_mapper, verify_integrity_tags, gateway_urls=None, revelation_requestor_uid=None
        ):
            self.calls.append(cryptainer["cryptainer_state"])
            return super()._decrypt_payload_from_cryptainer(
                cryptainer,
                passphrase_mapper=passphrase_mapper,
                verify_integrity_tags=verify_integrity_tags,
                gateway_urls=gateway_urls,
                revelation_requestor_uid=revelation_requestor_uid,
            )

    keystore_pool = InMemoryKeystorePool()
    payload = b"recorded data" * 100
    path, _cryptainer = _make_flightbox_file(tmp_path, name="x.flightbox", payload=payload, keystore_pool=keystore_pool)
    storage = _StorageWithFormerOverride(tmp_path, keystore_pool=keystore_pool)

    result, operation_report = storage.decrypt_cryptainer_from_storage("x.flightbox")
    assert result == payload and isinstance(operation_report, OperationReport)
    assert not [e for e in operation_report.get_all_entries() if e["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR]
    entry_count = len(operation_report)

    # The findings of the loading still come first in the report, before the entries of the decryption
    _rewrite_head(path, cryptainer_metadata=dict(a="forged"))
    result, operation_report = storage.decrypt_cryptainer_from_storage("x.flightbox")
    assert result == payload
    entries = operation_report.get_all_entries()
    assert len(entries) == entry_count + 1
    assert entries[0]["entry_type"] == DecryptionErrorType.FLIGHTBOX_FILE_ERROR
    assert "cryptainer_metadata" in entries[0]["entry_message"]
    assert DecryptionErrorType.FLIGHTBOX_FILE_ERROR not in [entry["entry_type"] for entry in entries[1:]]
    assert storage.calls == ["FINISHED", "FINISHED"]


def test_flightbox_storage_unfinished_file(tmp_path):
    from wacryptolib.cryptainer import CryptainerStorage
    from wacryptolib.exceptions import SchemaValidationError

    keystore_pool = InMemoryKeystorePool()
    path, _cryptainer = _make_flightbox_file(tmp_path, name="x.flightbox", keystore_pool=keystore_pool)
    data = path.read_bytes()
    tail_start, _tail_end = _split_items(data)[-1]
    path.write_bytes(data[: tail_start + 5])  # Cut inside the tail

    storage = CryptainerStorage(tmp_path, keystore_pool=keystore_pool)
    with mock.patch.object(_flightbox_file, "logger") as logger:
        with pytest.raises(SchemaValidationError):  # As for any STARTED cryptainer
            storage.decrypt_cryptainer_from_storage("x.flightbox")
    warnings = [call[0][2] for call in logger.warning.call_args_list]
    assert any("incomplete" in warning.lower() or "cut" in warning.lower() for warning in warnings), warnings
    assert any("final name" in warning for warning in warnings), warnings


# --- 5.4: memory use of a long recording ---


# The pure-python ciphers of the fallback backend take far more than the test timeout over 200 MiB; the streaming
# checked here does not depend on the backend
@pytest.mark.requires_pycryptodome
def test_pipeline_flightbox_streams_200_mib_in_bounded_memory(tmp_path):
    import tracemalloc

    from wacryptolib.cryptainer import CryptainerEncryptionPipeline

    chunk = os.urandom(1024 * 1024)
    chunk_count = 200
    path = tmp_path / "big.flightbox"

    tracemalloc.start()
    try:
        pipeline = CryptainerEncryptionPipeline(
            path,
            cryptoconf=_STREAMABLE_CRYPTOCONF,
            cryptainer_metadata=None,
            signature_policy=None,
            keystore_pool=InMemoryKeystorePool(),
        )
        for _ in range(chunk_count):
            pipeline.encrypt_chunk(chunk)
        pipeline.finalize_cryptainer()
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024, peak

    # The ciphertext is all there, without loading it in memory
    content = read_flightbox_file(path, include_payload_ciphertext=False)
    assert content.findings == [] and content.payload_ciphertext is None
    assert content.ciphertext_size >= chunk_count * len(chunk)


# --- Test vectors of the normative specification ---

FLIGHTBOX_FILE_SPECIFICATION_PATH = pathlib.Path(__file__).resolve().parents[1].joinpath(
    "docs", "specifications", "flightbox_file_format.md"
)


def _extract_flightbox_file_test_vectors(specification_text):
    match = re.search(
        r"^```json flightbox-file-test-vectors\n(.*?)^```", specification_text, re.MULTILINE | re.DOTALL
    )
    assert match, "No test vector block found in flightbox file specification"
    return json.loads(match.group(1))


def _check_flightbox_file_test_vectors(specification_text, directory):
    test_vectors = _extract_flightbox_file_test_vectors(specification_text)
    assert len(test_vectors) >= 30
    assert len({vector["name"] for vector in test_vectors}) == len(test_vectors)

    for index, vector in enumerate(test_vectors):
        name = vector["name"]
        file_bytes = bytes.fromhex(vector["file_hex"])
        vector_directory = directory / ("vector_%d" % index)
        vector_directory.mkdir(parents=True)
        path = vector_directory / vector["filename"]
        path.write_bytes(file_bytes)

        if vector["outcome"] == "refused":
            with pytest.raises(FlightboxFileError) as exc_info:
                read_flightbox_file(path)
            assert vector["reason"] in str(exc_info.value), (name, str(exc_info.value))
            continue

        assert vector["outcome"] == "loaded", name
        content = read_flightbox_file(path)
        document_offset = vector["document_offset"]
        document_end = _scan_well_formed_item(file_bytes, document_offset)
        expected_cryptainer = load_from_cbor_bytes(file_bytes[document_offset:document_end])
        assert dump_to_cbor_bytes(content.cryptainer) == dump_to_cbor_bytes(expected_cryptainer), name
        assert content.cryptainer["cryptainer_state"] == vector["cryptainer_state"], name
        assert content.payload_ciphertext == bytes.fromhex(vector["ciphertext_hex"]), name
        assert len(content.findings) == len(vector["findings"]), (name, content.findings)
        for finding, expected_finding in zip(content.findings, vector["findings"]):
            assert finding.criticity == expected_finding["criticity"], (name, finding)
            assert finding.offset == expected_finding["offset"], (name, finding)
            assert expected_finding["message"] in finding.message, (name, finding)

        # Reading without the ciphertext gives the same document and findings
        light_content = read_flightbox_file(path, include_payload_ciphertext=False)
        assert dump_to_cbor_bytes(light_content.cryptainer) == dump_to_cbor_bytes(content.cryptainer), name
        assert light_content.findings == content.findings, name

        if vector["one_call_writer"]:
            written_path = vector_directory / ("written_" + vector["filename"])
            write_flightbox_file(written_path, content.cryptainer, payload_ciphertext=content.payload_ciphertext)
            assert written_path.read_bytes() == file_bytes, "Test vector %s is not reproduced" % name


def test_flightbox_file_test_vectors_of_specification(tmp_path):
    specification_text = FLIGHTBOX_FILE_SPECIFICATION_PATH.read_text(encoding="utf8")
    _check_flightbox_file_test_vectors(specification_text, tmp_path / "original")

    # The check fails, naming the vector, as soon as one vector's ciphertext is altered
    vector_line_regex = re.compile(r'("name": "finished_two_chunks", .*"ciphertext_hex": "[0-9a-f]*)([0-9a-f]{2})"')
    altered_text, substitution_count = vector_line_regex.subn(
        lambda match: '%s%02x"' % (match.group(1), int(match.group(2), 16) ^ 0xFF), specification_text
    )
    assert substitution_count == 1
    with pytest.raises(AssertionError, match="finished_two_chunks"):
        _check_flightbox_file_test_vectors(altered_text, tmp_path / "altered")
