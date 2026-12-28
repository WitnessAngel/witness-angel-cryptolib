# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import os
import unicodedata
from pathlib import PurePath


def get_memory_rss_bytes():
    import psutil

    process = psutil.Process(os.getpid())
    rss = process.memory_info().rss  # in bytes
    return rss


def get_nice_size(size):
    """We're actually using KiB/MiB/... here"""
    filesize_units = ("B", "KB", "MB", "GB", "TB", "PB")
    for unit in filesize_units[:-1]:
        if size < 1024.0:
            return "%1.0f %s" % (size, unit)
        size /= 1024.0
    return "%1.0f %s" % (size, filesize_units[-1])


def is_file_basename(path):
    """Returns True iff path is a proper filename: not empty, not "." or "..", without the NUL character (which no
    system accepts in file names), and without path separators (nor drive nor colon, on Windows, where
    "name:stream" would name an NTFS alternate data stream of the file "name", invisible to directory listings, and
    "C:name" a path relative to the current directory of a drive).

    This is a pure string check, which doesn't depend on the files existing on disk, nor on their letter case
    or symlinks. It doesn't check for other forbidden characters or reserved filenames either."""
    path = os.fspath(path)
    if path in ("", ".", "..") or "\x00" in path:
        return False
    if any(separator in path for separator in ("/", os.sep, os.altsep) if separator):
        return False
    if os.name == "nt" and ":" in path:
        return False
    return PurePath(path).name == path  # E.g. rejects "C:" on Windows


def get_nfc_file_name(name: str) -> str:
    """Return the Unicode NFC form of a file name, e.g. to build the name of a new file, or to compare names.

    A name which isn't a valid Unicode string, because it contains surrogate code points (e.g. undecodable bytes of a
    POSIX file name, decoded with surrogate escapes, or unpaired UTF-16 of a Windows file name), is returned as given.

    NFC (not NFKC) never changes how a name reads: e.g. the ligature "ﬁ" and the superscript "²" are kept."""
    assert isinstance(name, str), repr(name)
    if name.isascii():
        return name  # Fast path, an ASCII string being already in NFC
    try:
        name.encode("utf-8")  # Fails on surrogates, which have no UTF-8 encoding
    except UnicodeEncodeError:
        return name
    return unicodedata.normalize("NFC", name)
