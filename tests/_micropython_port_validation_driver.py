# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

"""Driver running validation checks of the MicroPython flightbox port under CPython or MicroPython (hence no
f-strings, nor recursion on input trees), see _micropython_port_interpreters.py.

Arguments: the port directory, a JSON Lines request file holding a check case per line, and the JSON Lines output
file of their results. Each result has the name of its case, and either the observations of its check (e.g. the class name of the
error raised), or a "skipped" reason when its data can't be built by this interpreter (a str whose bytes its
bytes.decode() refuses)."""

import sys

IS_MICROPYTHON = sys.implementation.name == "micropython"


def _set_import_paths(port_dir):
    sys.path.insert(0, port_dir + "/src")
    if IS_MICROPYTHON:
        sys.path.insert(1, port_dir + "/lib")
    else:  # Like main.py: lib/ after the stdlib but ahead of site-packages
        import os
        import site

        site_dirs = [os.path.normcase(os.path.abspath(p)) for p in site.getsitepackages() + [site.getusersitepackages()]]
        lib_index = next(
            (i for i, p in enumerate(sys.path) if os.path.normcase(os.path.abspath(p)) in site_dirs), len(sys.path)
        )
        sys.path.insert(lib_index, port_dir + "/lib")


class UnbuildableValue(Exception):
    pass


class RandomDrawAttempted(Exception):
    pass


def _decode_text(raw):
    if IS_MICROPYTHON:  # Only checks the structure of UTF-8 sequences, so it accepts encoded surrogates, overlong forms
        try:
            return raw.decode()
        except UnicodeError:
            raise UnbuildableValue("MicroPython's bytes.decode() refuses %r" % (raw,))
    try:
        return raw.decode("utf-8", "surrogatepass")  # Lone surrogates
    except UnicodeError:
        raise UnbuildableValue("CPython can't hold %r in a str" % (raw,))


def _decode_scalar(tag, payload):
    import binascii
    from uuid import UUID

    if tag == "none":
        return None
    if tag == "bool":
        return payload
    if tag == "int":
        return int(payload)
    if tag == "float":
        return float(payload)
    if tag == "uuid":
        return UUID(bytes=binascii.unhexlify(payload))
    raw = binascii.unhexlify(payload)
    if tag == "bytes":
        return raw
    if tag == "bytearray":
        return bytearray(raw)
    if tag == "str":
        return _decode_text(raw)
    raise ValueError("Unknown tag %r" % tag)


def _build_container(tag, items):
    if tag == "list":
        return items
    if tag == "tuple":
        return tuple(items)
    if tag == "set":
        return set(items)
    return dict(zip(items[0::2], items[1::2]))


def decode_data_tree(tokens):
    """Rebuild the data tree flattened by encode_data_tree() of _micropython_port_interpreters.py, iteratively, with
    the same sharing of containers."""
    position = 0
    pending_containers = []  # [tag, items, remaining item count, index]
    containers = []  # In the order they are opened, None until complete
    while True:
        tag, payload = tokens[position], tokens[position + 1]
        position += 2
        if tag in ("list", "tuple", "set", "dict"):
            count = payload * 2 if tag == "dict" else payload
            containers.append(None)
            if count:
                pending_containers.append([tag, [], count, len(containers) - 1])
                continue
            value = containers[-1] = _build_container(tag, [])
        elif tag == "ref":
            value = containers[payload]
            if value is None:
                raise ValueError("Reference to container %d, which is not complete (a cycle)" % payload)
        else:
            value = _decode_scalar(tag, payload)
        while True:  # Add the value to its container, and close the containers which are complete
            if not pending_containers:
                return value
            container = pending_containers[-1]
            container[1].append(value)
            container[2] -= 1
            if container[2]:
                break
            pending_containers.pop()
            value = containers[container[3]] = _build_container(container[0], container[1])


def encode_data_tree(tree):
    """Flatten a data tree like encode_data_tree() of _micropython_port_interpreters.py, shared containers included,
    iteratively (to compare trees without recursion, nor a walk of each path of a DAG)."""
    import binascii
    from uuid import UUID

    tokens = []
    container_indexes = {}  # id() of each container written, the tree keeping them all alive
    pending_items = [tree]
    while pending_items:
        item = pending_items.pop()
        if isinstance(item, (list, tuple, set, dict)):
            index = container_indexes.get(id(item))
            if index is not None:
                tokens += ["ref", index]
                continue
            container_indexes[id(item)] = len(container_indexes)
        if item is None:
            tokens += ["none", 0]
        elif isinstance(item, bool):
            tokens += ["bool", item]
        elif isinstance(item, int):
            tokens += ["int", str(item)]
        elif isinstance(item, float):
            tokens += ["float", repr(item)]
        elif isinstance(item, str):
            raw = item.encode() if IS_MICROPYTHON else item.encode("utf-8", "surrogatepass")
            tokens += ["str", binascii.hexlify(raw).decode()]
        elif isinstance(item, (bytes, bytearray)):
            tokens += [type(item).__name__, binascii.hexlify(item).decode()]
        elif isinstance(item, UUID):
            tokens += ["uuid", item.hex]
        elif isinstance(item, dict):
            tokens += ["dict", len(item)]
            children = []
            for key, value in item.items():
                children += [key, value]
            pending_items.extend(reversed(children))
        else:  # Lists, tuples, sets
            tokens += [type(item).__name__, len(item)]
            pending_items.extend(reversed(list(item)))
    return tokens


class Port:
    """The modules of the port, imported once the import paths are set."""

    def __init__(self):
        from cryptainer import _flightbox, flightbox_utilities_implementation, input_validation, text_validation

        self.flightbox = _flightbox
        self.utilities = flightbox_utilities_implementation
        self.input_validation = input_validation
        self.text_validation = text_validation


def _observe_call(port, function, *args, **kwargs):
    try:
        value = function(*args, **kwargs)
    except Exception as exc:
        return dict(
            error=type(exc).__name__,
            message=str(exc),
            flightbox_error=isinstance(exc, port.input_validation.FlightboxError),
            runtime_error=isinstance(exc, RuntimeError),
        )
    return dict(error=None, value=value)


def _build_utilities(port, keystore_data, forbid_random_draws=True):
    import logging

    utilities = port.utilities.FlightboxUtilitiesImpl(logger=logging.getLogger("port"), keystore_data=keystore_data)
    if forbid_random_draws:  # Random draws all happen in these calls, or after them

        def _forbidden_call(*args, **kwargs):
            raise RandomDrawAttempted("Random draw attempted")

        utilities.generate_uuid0 = utilities.generate_symkey = utilities.encrypt_bytestring = _forbidden_call
        utilities.split_secret_into_shards = _forbidden_call
    return utilities


def check_flightbox(port, data, bare=False):
    """Call generate_cryptainer_base_and_secrets() of a ValidatingFlightBox (or of a bare FlightBox) whose random
    draws are forbidden, then, if data["then_valid"] is given, with these valid inputs."""
    utilities = _build_utilities(port, data.get("keystore_data", {}))
    flightbox_class = port.flightbox.FlightBox if bare else port.utilities.ValidatingFlightBox
    flightbox = flightbox_class(utilities)
    cryptoconf = data["cryptoconf"]
    cryptoconf_tokens = encode_data_tree(cryptoconf)
    observations = _observe_call(port, flightbox.generate_cryptainer_base_and_secrets, cryptoconf, **data["kwargs"])
    observations.pop("value", None)  # Not reached, unless the case is wrong
    observations["cryptoconf_unchanged"] = encode_data_tree(cryptoconf) == cryptoconf_tokens
    if "then_valid" in data:  # The defect was the cause of the rejection: valid inputs go as far as the first draw
        then_valid = data["then_valid"]
        observations["then_valid"] = _observe_call(
            port, flightbox.generate_cryptainer_base_and_secrets, then_valid["cryptoconf"], **then_valid["kwargs"]
        )["error"]
    return observations


def check_bare_flightbox(port, data):
    return check_flightbox(port, data, bare=True)


def check_get_public_key(port, data):
    """Call get_public_key() of the utilities directly, without upfront validation."""
    utilities = _build_utilities(port, data["keystore_data"])
    observations = _observe_call(
        port, utilities.get_public_key, trustee=data["trustee"], key_algo=data["key_algo"],
        keychain_uid=data["keychain_uid"]
    )
    public_key = observations.pop("value", None)
    if isinstance(public_key, bytes):
        observations["value"] = encode_data_tree(public_key)[1]
    elif public_key is not None:  # An RSA public key
        observations["value"] = "%d,%d" % (public_key.n, public_key.e)
    return observations


def check_seal(port, data):
    import hpke_x25519_seal

    observations = _observe_call(port, hpke_x25519_seal.seal, data["public_key"], b"plaintext")
    observations.pop("value", None)
    return observations


def check_is_well_formed_text(port, data):
    return dict(result=port.text_validation.is_well_formed_text(data["text"]))


def check_data_tree(port, data):
    """Flatten the data tree rebuilt from the request again, to check that it is the same, with the same sharing."""
    return dict(tokens=encode_data_tree(data["tree"]))


def check_find_ill_formed_text(port, data):
    return dict(result=port.text_validation.find_ill_formed_text(data["tree"]))


def check_count_data_tree_nodes(port, data):
    return dict(result=port.text_validation.count_data_tree_nodes(data["tree"], data["max_count"]))


def check_well_formed_utf8_sweep(port, data):
    """Verdicts of is_well_formed_utf8(), as "0" and "1" characters, on all sequences of 1 byte then of 2 bytes."""
    is_well_formed_utf8 = port.text_validation.is_well_formed_utf8
    verdicts = bytearray()  # Not a list of str, to spare the heap
    for first in range(256):
        verdicts.append(0x31 if is_well_formed_utf8(bytes([first])) else 0x30)
    for first in range(256):
        for second in range(256):
            verdicts.append(0x31 if is_well_formed_utf8(bytes([first, second])) else 0x30)
    return dict(verdicts=bytes(verdicts).decode())


def check_chr_sweep(port, data):
    """Verdicts of is_well_formed_text() on chr() of the code points of these ranges, as "0" and "1" characters."""
    is_well_formed_text = port.text_validation.is_well_formed_text
    verdicts = bytearray()
    for start, stop, step in data["code_point_ranges"]:
        for code_point in range(start, stop, step):
            verdicts.append(0x31 if is_well_formed_text(chr(code_point)) else 0x30)
    return dict(verdicts=bytes(verdicts).decode())


def check_dump_to_json_bytes(port, data):
    utilities = _build_utilities(port, {}, forbid_random_draws=False)
    observations = _observe_call(port, utilities.dump_to_json_bytes, data["data"])
    json_bytes = observations.pop("value", None)
    if json_bytes is not None:
        observations["value"] = encode_data_tree(json_bytes)[1]
    return observations


CHECKS = dict(
    flightbox=check_flightbox,
    bare_flightbox=check_bare_flightbox,
    get_public_key=check_get_public_key,
    seal=check_seal,
    is_well_formed_text=check_is_well_formed_text,
    data_tree=check_data_tree,
    find_ill_formed_text=check_find_ill_formed_text,
    count_data_tree_nodes=check_count_data_tree_nodes,
    well_formed_utf8_sweep=check_well_formed_utf8_sweep,
    chr_sweep=check_chr_sweep,
    dump_to_json_bytes=check_dump_to_json_bytes,
)


def main():
    port_dir, request_path, output_path = sys.argv[1:4]
    _set_import_paths(port_dir)
    import json

    port = Port()
    # One case per line, processed one at a time, to fit in the default heap of MicroPython's unix port
    with open(request_path) as request_file, open(output_path, "w") as output_file:
        for line in request_file:
            case = json.loads(line)
            result = dict(name=case["name"])
            try:
                data = decode_data_tree(case["data"])
            except UnbuildableValue as exc:
                result["skipped"] = str(exc)
            else:
                try:
                    result.update(CHECKS[case["check"]](port, data))
                except Exception as exc:  # Reported as a mismatch of this case, the others still run
                    result.update(error=type(exc).__name__, message="Unexpected error in the check: %s" % exc)
            output_file.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
