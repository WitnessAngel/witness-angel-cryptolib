# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""
Check that text strings are sequences of Unicode scalar values, as the cryptainer formats require.

A MicroPython str holds raw UTF-8 bytes, only checked for their structure: chr(0xD800), b"\\xed\\xa0\\x80".decode()
(an encoded surrogate), b"\\xc0\\x80".decode() (an overlong form) or str(b"\\xf4\\x90\\x80\\x80", "utf8") (above
U+10FFFF) are accepted, and its json module writes them as is. wacryptolib then can't load the cryptainer, nor decode
the key structs which hold the metadata inside every asymmetric ciphertext, so the payload is lost. The bytes given by
str.encode() are therefore validated strictly, which doesn't depend on how the interpreter stores strings (CPython
refuses to encode lone surrogates). This is cheap: ASCII strings are recognized by max(), in native code.
"""


def is_well_formed_utf8(data) -> bool:
    """Tell whether these bytes are well-formed UTF-8 (table 3-7 of the Unicode standard): no overlong form, no
    encoded surrogate (U+D800..U+DFFF), nothing above U+10FFFF, no truncated or stray continuation byte."""
    if not data or max(data) < 0x80:  # ASCII
        return True
    length = len(data)
    i = 0
    while i < length:
        lead = data[i]
        if lead < 0x80:
            i += 1
            continue
        # Count of continuation bytes, and allowed range of the first of them
        if 0xC2 <= lead <= 0xDF:
            count, low, high = 1, 0x80, 0xBF
        elif lead == 0xE0:
            count, low, high = 2, 0xA0, 0xBF  # Not overlong
        elif lead == 0xED:
            count, low, high = 2, 0x80, 0x9F  # Not a surrogate
        elif 0xE1 <= lead <= 0xEF:
            count, low, high = 2, 0x80, 0xBF
        elif lead == 0xF0:
            count, low, high = 3, 0x90, 0xBF  # Not overlong
        elif 0xF1 <= lead <= 0xF3:
            count, low, high = 3, 0x80, 0xBF
        elif lead == 0xF4:
            count, low, high = 3, 0x80, 0x8F  # Not above U+10FFFF
        else:  # Continuation byte, overlong lead byte 0xC0 or 0xC1, or 0xF5..0xFF
            return False
        end = i + 1 + count
        if end > length or not low <= data[i + 1] <= high:
            return False
        for j in range(i + 2, end):
            if not 0x80 <= data[j] <= 0xBF:
                return False
        i = end
    return True


def is_well_formed_text(text: str) -> bool:
    """Tell whether this str is a sequence of Unicode scalar values (so without lone surrogates)."""
    try:
        data = text.encode()
    except UnicodeError:  # CPython can't encode lone surrogates in UTF-8
        return False
    return is_well_formed_utf8(data)


# Levels of dicts, lists and tuples walked by find_ill_formed_text() and count_data_tree_nodes(), above every depth
# that the validation accepts (63 levels of metadata, a few levels per key cipher nesting level of a cryptoconf):
# deeper parts, and cyclic trees, are left to the depth checks, which refuse them
_MAX_TEXT_CHECK_DEPTH = 128


def _open_container(container, location):
    """Return the location of an ill-formed key of this container, if any, else None and an iterator over its
    (key or index, value) pairs."""
    if isinstance(container, dict):
        for key in container:
            if isinstance(key, str) and not is_well_formed_text(key):
                return location + " (a key)", None  # The key itself is not shown, it may be unprintable
        return None, iter(container.items())
    return None, iter(enumerate(container))


def find_ill_formed_text(tree):
    """Look for a str which is not a sequence of Unicode scalar values in a data tree, dict keys included, in its
    dicts, lists and tuples down to _MAX_TEXT_CHECK_DEPTH levels, depth first, the keys of a dict before its values.
    The walk uses an explicit stack, not recursion, so that deep trees can't exhaust the stack of a board.

    :return: None if there is none, else the location of the first one found, relative to the tree: e.g. "" for
        the tree itself, '["a"][2]' for a value, '["a"] (a key)' for a key of the dict at '["a"]'
    """
    if isinstance(tree, str):
        return None if is_well_formed_text(tree) else ""
    if not isinstance(tree, (dict, list, tuple)):  # Bytes, numbers, UUIDs... hold no text
        return None
    bad_location, items = _open_container(tree, "")
    if bad_location is not None:
        return bad_location
    pending = [(items, "")]  # Iterators of the containers being walked, with their locations
    while pending:
        items, location = pending[-1]
        for key, value in items:
            if isinstance(value, str):
                if not is_well_formed_text(value):
                    return "%s[%r]" % (location, key)
            elif isinstance(value, (dict, list, tuple)) and len(pending) < _MAX_TEXT_CHECK_DEPTH:
                child_location = "%s[%r]" % (location, key)
                bad_location, child_items = _open_container(value, child_location)
                if bad_location is not None:
                    return bad_location
                pending.append((child_items, child_location))
                break  # Walk the child first, then the rest of this container
        else:
            pending.pop()
    return None


def count_data_tree_nodes(tree, max_count: int) -> int:
    """Count the nodes of a data tree as an expanded tree: its dicts, lists and tuples, and the values they hold (not
    the dict keys), a container met through several paths being counted each time, down to _MAX_TEXT_CHECK_DEPTH
    levels like find_ill_formed_text(), in the same order and also with an explicit stack.

    The walk stops as soon as the count passes max_count, so that it takes O(max_count) steps whatever the sharing
    of the tree (a few shared containers can stand for an endless tree), and a cycle is only counted down to that
    depth.

    :return: the node count, or max_count + 1 if it is greater than max_count
    """
    count = 1
    if count > max_count:
        return max_count + 1
    if not isinstance(tree, (dict, list, tuple)):
        return count
    pending = [iter(tree.values()) if isinstance(tree, dict) else iter(tree)]  # Values of the containers being walked
    while pending:
        for value in pending[-1]:
            count += 1
            if count > max_count:
                return max_count + 1
            if isinstance(value, (dict, list, tuple)) and len(pending) < _MAX_TEXT_CHECK_DEPTH:
                pending.append(iter(value.values()) if isinstance(value, dict) else iter(value))
                break  # Walk the child first, then the rest of this container
        else:
            pending.pop()
    return count


def get_ill_formed_text_message(label: str, location: str) -> str:
    """Error message for a location returned by find_ill_formed_text() in the tree named label."""
    return (
        "Text string of %s%s is not a sequence of Unicode scalar values (lone surrogate, overlong form or invalid "
        "UTF-8), which cryptainers can't hold" % (label, location)
    )
