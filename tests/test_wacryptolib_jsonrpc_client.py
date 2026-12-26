# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import json
import socket
import uuid
from base64 import b64encode

import pytest
import responses
from jsonrpc_requests import ProtocolError
from pytest_socket import SocketBlockedError

from wacryptolib.jsonrpc_client import JsonRpcProxy, status_slugs_response_error_handler


@responses.activate
def test_jsonrpc_extended_json_calls():
    uid = uuid.UUID("450fc293-b702-42d3-ae65-e9cc58e5a62a")

    server = JsonRpcProxy("http://mock/xmlrpc", timeout=3.3, response_error_handler=None)
    assert server.request.keywords["timeout"] == 3.3

    # rpc call with positional args
    def callback1(request):
        request_message = json.loads(request.body)
        assert request_message["params"] == [
            42,  # RELAXED format: plain integer instead of {"$numberInt": "42"}
            {"$binary": {"base64": b64encode(b"xyz").decode("ascii"), "subType": "00"}},
            {"$uuid": "450fc293b70242d3ae65e9cc58e5a62a"},  # RELAXED format: UUID as hex string
        ]
        return (
            200,
            {},
            '{"jsonrpc": "2.0", "result": {"$uuid": "450fc293b70242d3ae65e9cc58e5a62a"}, "id": 1}',
        )

    responses.add_callback(responses.POST, "http://mock/xmlrpc", content_type="application/json", callback=callback1)
    assert server.foobar(42, b"xyz", uid) == uid
    responses.reset()

    # rpc call with named parameters
    def callback2(request):
        request_message = json.loads(request.body)
        assert request_message["params"] == {
            "x": 42,  # RELAXED format: plain integer
            "y": {"$binary": {"base64": "eHl6", "subType": "00"}},
            "z": {"$uuid": "450fc293b70242d3ae65e9cc58e5a62a"},  # RELAXED format: UUID as hex string
        }
        return (200, {}, '{"jsonrpc": "2.0", "result": {"$binary": {"base64": "eHl6", "subType": "00"}}, "id": 1}')

    responses.add_callback(responses.POST, "http://mock/xmlrpc", content_type="application/json", callback=callback2)
    assert server.foobar(x=42, y=b"xyz", z=uid) == b"xyz"
    responses.reset()

    # rpc call with a mapping type -> we disabled auto unpacking of arguments!!
    def callback3(request):
        request_message = json.loads(request.body)
        assert request_message["params"] == [{"foo": "bar"}]  # remains a LIST of 1 positional parameter!
        return 200, {}, '{"jsonrpc": "2.0", "result": null}'

    responses.add_callback(responses.POST, "http://mock/xmlrpc", content_type="application/json", callback=callback3)
    assert server.foobar({"foo": "bar"}) is None
    responses.reset()

    with pytest.raises(ProtocolError, match="spec forbids mixing arguments and keyword arguments"):
        server.foobar(33, a=22)

    def callback_protocol_error(request):
        return (200, {}, '{"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}, "id": null}')

    # Test exception handling

    responses.add_callback(
        responses.POST, "http://mock/xmlrpc", content_type="application/json", callback=callback_protocol_error
    )
    with pytest.raises(ProtocolError, match="Error: -32700 Parse error"):
        server.foobar({"foo": "bar"})

    must_raise = True

    def _response_error_handler(exc_to_handle):
        nonlocal must_raise
        if not must_raise:
            return "some error occurred"
        raise RuntimeError(str(exc_to_handle))

    server = JsonRpcProxy("http://mock/xmlrpc", response_error_handler=_response_error_handler)
    assert server.request.keywords["timeout"] == 10.0  # DEFAULT TIMEOUT

    with pytest.raises(RuntimeError, match="Error: -32700 Parse error"):
        server.foobar({"foo": "bar"})

    must_raise = False

    assert server.foobar({"foo": "bar"}) == "some error occurred"

    responses.reset()


def test_status_slugs_response_error_handler():
    exc = ProtocolError(
        "problems occurred",
        server_data={
            "error": {
                "code": 400,
                "data": {"data": None, "message_untranslated": "bigfailure", "status_slugs": ["RuntimeError"]},
            }
        },
    )
    with pytest.raises(RuntimeError, match="bigfailure"):
        status_slugs_response_error_handler(exc)

    exc = ProtocolError(
        "problems occurred",
        server_data={
            "error": {
                "code": 400,
                "data": {"data": None, "message_untranslated": "bigfailure", "status_slugs": ["UnknownClass"]},
            }
        },
    )
    with pytest.raises(Exception, match="bigfailure") as exc_info:
        status_slugs_response_error_handler(exc)
    assert exc_info.type is Exception  # Not a subclass, here

    exc = ProtocolError("problems occurred", server_data={"error": {"code": 400, "data": None}})
    with pytest.raises(ProtocolError, match="problems occurred"):
        status_slugs_response_error_handler(exc)

    # Malformed error responses of a server are reraised as such, never as KeyError or TypeError (CPY3-9)
    for server_data in [
        None,
        "garbage",
        {},
        {"error": None},
        {"error": "garbage"},
        {"error": {"code": 400}},
        {"error": {"code": 400, "data": {"message_untranslated": "bigfailure"}}},
        {"error": {"code": 400, "data": {"status_slugs": ["RuntimeError"]}}},
        {"error": {"code": 400, "data": {"status_slugs": "RuntimeError", "message_untranslated": "bigfailure"}}},
        {"error": {"code": 400, "data": {"status_slugs": [1], "message_untranslated": "bigfailure"}}},
        {"error": {"code": 400, "data": {"status_slugs": ["RuntimeError"], "message_untranslated": None}}},
    ]:
        exc = ProtocolError("problems occurred", server_data=server_data)
        with pytest.raises(ProtocolError, match="problems occurred"):
            status_slugs_response_error_handler(exc)


def test_real_network_is_blocked_during_tests():
    # Ensured by pytest-socket ("--disable-socket" in pyproject.toml), so that unmocked remote calls fail loudly
    with pytest.raises(SocketBlockedError):
        socket.getaddrinfo("example.com", 80)
    with pytest.raises(SocketBlockedError):
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server = JsonRpcProxy("http://example.com/jsonrpc", timeout=1, response_error_handler=None)
    with pytest.raises(SocketBlockedError):
        server.get_status()


def test_status_slugs_of_too_many_passphrases_error():
    from wacryptolib import exceptions as wacryptolib_exceptions
    from wacryptolib.error_handling import StatusSlugMapper
    from wacryptolib.exceptions import TooManyPassphrasesError, ValidationError
    from wacryptolib.jsonrpc_client import exception_mapper

    status_slugs = exception_mapper.slugify_exception_class(TooManyPassphrasesError)
    assert status_slugs[-2:] == [
        "wacryptolib.exceptions.ValidationError",
        "wacryptolib.exceptions.TooManyPassphrasesError",
    ], status_slugs
    exc = ProtocolError(
        "problems occurred",
        server_data={
            "error": {
                "code": 400,
                "data": {"data": None, "message_untranslated": "Too many passphrases", "status_slugs": status_slugs},
            }
        },
    )
    with pytest.raises(TooManyPassphrasesError, match="Too many passphrases"):
        status_slugs_response_error_handler(exc)

    # A client which doesn't know this class (e.g. an older release) gets its closest ancestor
    older_exception_classes = [
        exception_class
        for exception_class in StatusSlugMapper.gather_exception_subclasses(
            wacryptolib_exceptions, parent_classes=[wacryptolib_exceptions.FunctionalError]
        )
        if exception_class is not TooManyPassphrasesError
    ]
    older_exception_mapper = StatusSlugMapper(older_exception_classes, fallback_exception_class=Exception)
    assert older_exception_mapper.get_closest_exception_class_for_status_slugs(status_slugs) is ValidationError
