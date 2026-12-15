# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harness for the header and body redaction in ``http_api_tool.sanitize``.

The contract under test, in the module's own words:

- The module: "Every function here returns a value that is safe to
  display."
- ``sanitize_headers_for_logging``: "Redact the values of headers that
  commonly carry secrets." Input it cannot show as a JSON object comes
  back as ``*** (invalid JSON - potentially sensitive)``.
- ``sanitize_request_body_for_logging``: "Truncate a request body, or
  withhold it when it looks sensitive."

A header is matched by its name with the HTTP whitespace (space and tab)
around it removed, since ``curl_client._build_headers`` sends the key as
written and a lenient server may trim it.

Safe to display means the CLI can write the value on a strict UTF-8
stream. ``os.environ`` turns undecodable bytes into lone surrogates,
which such a stream refuses, so a shown body carries U+FFFD in their
place and is otherwise the value the contract names.

The first input byte picks a layout, by its value modulo three: raw
header JSON, header JSON planted with known secret headers and with
integers and nesting at the decoder's limits, or a request body with an
optional planted secret word. Text is decoded as ``os.environ`` decodes
an ``INPUT_*`` variable.

Run by hand from the repository root, after ``uv sync --frozen``::

    uv run --with atheris python tests/fuzz/fuzz_header_body_redaction.py \\
        -max_total_time=60
"""

import io
import json
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar, cast

_SRC = str(Path(__file__).resolve().parents[2] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import typer  # noqa: E402

from http_api_tool.sanitize import (  # noqa: E402
    SENSITIVE_BODY_PATTERNS,
    SENSITIVE_HEADERS,
    sanitize_headers_for_logging,
    sanitize_request_body_for_logging,
)

HEADER_PLACEHOLDER = "*** (invalid JSON - potentially sensitive)"
REDACTED = "*** (redacted)"
BODY_PLACEHOLDER = "*** (request body contains potentially sensitive data)"
TRUNCATION_SUFFIX = "... (truncated)"
MAX_BODY_LENGTH = 300

# Planted independently of the module's own lists, so dropping one of
# these from them fails the harness.
KNOWN_SECRET_HEADERS = (
    "authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "set-cookie",
    "x-access-token",
    "api-key",
    "x-csrf-token",
    "auth",
    "bearer",
    "access-token",
    "x-session-token",
)
KNOWN_SECRET_WORDS = ("password", "secret", "token", "key", "auth", "credential")
_PADDING = ("", " ", "\t", " \t ")
_LITERALS = ("true", "false", "null", "0", "1", "-0.5", "1e400", "NaN", "{}", "[]")
_HTTP_WHITESPACE = " \t"
# Digits and brackets the generator may emit for one input, so a short
# input cannot ask for gigabytes; well past the decoder's limits.
GENERATED_BUDGET = 4_000_000
# On Python 3.11 the JSON decoder and encoder count their nesting against
# the interpreter's recursion limit, so the oracle, a few calls deeper
# than the code under test, would run out of room first at the decoder's
# limit. It decodes with this much more room than the code under test
# has, and asks what is too deep to show with this much less. From 3.12
# that nesting has a budget of its own, which Python calls leave alone.
ORACLE_ROOM = 50

_T = TypeVar("_T")


class ContractBreach(AssertionError):
    """An input made the code under test break its documented contract."""


class OracleExhausted(Exception):
    """The oracle ran out of room decoding an input, despite its extra room."""


def _require(condition: bool, message: str, value: str) -> None:
    if not condition:
        raise ContractBreach(f"{message}: {value[:200]!r}")


def decode_input(raw: bytes) -> str:
    """Decode bytes the way ``os.environ`` decodes them on POSIX."""
    return raw.decode("utf-8", "surrogateescape")


def displayable(text: str) -> str:
    """Return *text* with each lone surrogate shown as U+FFFD."""
    return "".join("\ufffd" if "\ud800" <= char <= "\udfff" else char for char in text)


class _Pairs(list[tuple[str, Any]]):
    """A JSON object kept as its key/value pairs, in order."""


def _with_room(extra: int, call: Callable[[Any], _T], arg: Any) -> _T:
    """Return ``call(arg)`` with the recursion limit moved by *extra*."""
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(limit + extra)
    try:
        return call(arg)
    finally:
        sys.setrecursionlimit(limit)


def _object_or_none(text: str) -> dict[str, Any] | None:
    """Decode *text* as production does; None unless it is a JSON object.

    Raises:
        OracleExhausted: *text* nests deeper than the oracle can decode
            with more room than the code under test has.
    """
    try:
        loaded = _with_room(ORACLE_ROOM, json.loads, text)
    except RecursionError:
        raise OracleExhausted from None
    except ValueError:
        return None
    return cast(dict[str, Any], loaded) if isinstance(loaded, dict) else None


def _too_deep_to_show(text: str, value: dict[str, Any]) -> bool:
    """Tell whether the code under test may run out of room on *text*.

    It decodes *text* and encodes the result. With less room than it
    has, the oracle does the same with *value*, decoded from *text*.
    """
    try:
        _ = _with_room(-ORACLE_ROOM, json.loads, text)
        _ = _with_room(-ORACLE_ROOM, json.dumps, value)
    except RecursionError:
        return True
    return False


def _is_secret_name(name: str) -> bool:
    # The module may add names; it may not drop one of ours.
    return name in KNOWN_SECRET_HEADERS or name in SENSITIVE_HEADERS


def _has_secret_word(lowered: str) -> bool:
    # The module may add words; it may not drop one of ours.
    return any(word in lowered for word in KNOWN_SECRET_WORDS) or any(
        pattern in lowered for pattern in SENSITIVE_BODY_PATTERNS
    )


def _same_json(left: Any, right: Any) -> bool:
    # Serialised text tells true from 1 and compares NaN equal to NaN.
    return _with_room(ORACLE_ROOM, json.dumps, left) == _with_room(
        ORACLE_ROOM, json.dumps, right
    )


def _object_pairs(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_Pairs)


def check_sanitized_headers(text: str, result: str) -> None:
    """Check one ``sanitize_headers_for_logging`` result against its contract."""
    if not text:
        _require(result == text, "empty headers changed", text)
        return
    try:
        source = _object_or_none(text)
    except OracleExhausted:
        # The code under test has no more room than the oracle had.
        _require(result == HEADER_PLACEHOLDER, "too deep to decode, yet shown", text)
        return
    if source is None:
        _require(result == HEADER_PLACEHOLDER, "no placeholder for non-object", text)
        return
    if result == HEADER_PLACEHOLDER:
        _require(_too_deep_to_show(text, source), "placeholder for a JSON object", text)
        return
    try:
        pairs = _with_room(ORACLE_ROOM, _object_pairs, result)
        shown = _with_room(ORACLE_ROOM, json.loads, result)
    except ValueError:
        raise ContractBreach(f"result is not JSON: {text[:200]!r}") from None
    _require(isinstance(pairs, _Pairs), "result is not a JSON object", text)
    _require(
        [key for key, _ in pairs] == list(source), "result keys differ from input", text
    )
    for key, value in source.items():
        if _is_secret_name(key.strip(_HTTP_WHITESPACE).lower()):
            _require(shown[key] == REDACTED, f"header {key!r} not redacted", text)
        elif _is_secret_name(key.strip().lower()):
            _require(
                shown[key] == REDACTED or _same_json(shown[key], value),
                f"header {key!r} changed",
                text,
            )
        else:
            _require(_same_json(shown[key], value), f"header {key!r} changed", text)


def check_planted_headers(text: str, secret_keys: list[str], result: str) -> None:
    """Check that every planted secret header is redacted."""
    if not secret_keys or result == HEADER_PLACEHOLDER:
        return
    shown = _with_room(ORACLE_ROOM, json.loads, result)
    for key in secret_keys:
        _require(shown.get(key) == REDACTED, f"planted {key!r} not redacted", text)


def _planted_key(field: bytes) -> tuple[str, bool]:
    """Return a header name built from *field*, and whether it is a secret."""
    if not field or not field[0] & 1:
        return decode_input(field[1:]), False
    selector = (field[0] >> 1) & 7 | (field[0] >> 4) & 8
    name = KNOWN_SECRET_HEADERS[selector % len(KNOWN_SECRET_HEADERS)]
    mask = int.from_bytes(field[1:], "little")
    name = "".join(
        char.upper() if mask >> index & 1 else char for index, char in enumerate(name)
    )
    padding = _PADDING[(field[0] >> 4) & 3]
    return (padding + name if field[0] & 0x40 else name + padding), True


def _planted_value(field: bytes, budget: int) -> str:
    """Return JSON text for a value built from *field*.

    Digits and brackets stay within *budget* characters.
    """
    kind = field[0] % 4 if field else 0
    rest = field[1:]
    if kind == 1:
        digits = int.from_bytes(rest[:2].ljust(2, b"\x00"), "big") + 1
        return "7" * max(1, min(digits, budget))
    if kind == 2:
        # Little-endian, so a depth below 65,536, where the decoder's
        # limit lies, needs no NUL byte, which would end the field.
        depth = int.from_bytes(rest[:3], "little") % 1_000_001
        depth = min(depth, budget // 2)
        return "[" * depth + "]" * depth
    if kind == 3:
        return _LITERALS[rest[0] % len(_LITERALS)] if rest else "null"
    return json.dumps(decode_input(rest))


def plant_headers(payload: bytes) -> tuple[str, list[str]]:
    """Build header JSON from *payload*; return it and its secret keys.

    The payload holds alternating key and value fields, separated by NUL
    bytes. The digits and brackets of all values together stay within
    ``GENERATED_BUDGET`` characters.
    """
    fields = payload.split(b"\x00")
    members: list[str] = []
    secret_keys: list[str] = []
    budget = GENERATED_BUDGET
    for index in range(0, len(fields), 2):
        key, secret = _planted_key(fields[index])
        field = fields[index + 1] if index + 1 < len(fields) else b""
        value = _planted_value(field, budget)
        if field and field[0] % 4 in (1, 2):
            budget = max(0, budget - len(value))
        members.append(f"{json.dumps(key)}: {value}")
        if secret:
            secret_keys.append(key)
    return "{" + ", ".join(members) + "}", secret_keys


def check_sanitized_body(body: str, max_length: int, result: str) -> None:
    """Check one ``sanitize_request_body_for_logging`` result."""
    if not body:
        _require(result == body, "empty body changed", body)
        return
    if _has_secret_word(body.lower()):
        _require(result == BODY_PLACEHOLDER, "sensitive body shown", body)
        return
    expected = displayable(body)
    if len(body) > max_length:
        expected = displayable(body[:max_length]) + TRUNCATION_SUFFIX
    _require(result == expected, "body not shown as truncated input", body)


def plant_body(flags: int, position: int, body: str) -> tuple[str, bool]:
    """Insert a known secret word into *body* when *flags* asks for one."""
    if not flags & 1:
        return body, False
    word = KNOWN_SECRET_WORDS[(flags >> 1) % len(KNOWN_SECRET_WORDS)]
    if flags & 0x80:
        word = word.upper()
    at = position % (len(body) + 1)
    return body[:at] + word + body[at:], True


def emit(label: str, shown: str) -> None:
    """Write *shown* as the CLI does, on a strict UTF-8 stream."""
    stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    typer.echo(f"   {label}: {shown}", file=stream)
    stream.flush()


def check_one_input(data: bytes) -> None:
    """Run one fuzz input through the header or body redaction contract."""
    mode = data[0] % 3 if data else 0
    if mode == 2:
        header = data[1:5].ljust(4, b"\x00")
        max_length = int.from_bytes(header[2:4], "big") % (MAX_BODY_LENGTH + 1)
        body, planted = plant_body(header[0], header[1], decode_input(data[5:]))
        result = sanitize_request_body_for_logging(body, max_length)
        check_sanitized_body(body, max_length, result)
        _require(not planted or result == BODY_PLACEHOLDER, "planted word shown", body)
        emit("Request Body", result)
        return
    secret_keys: list[str] = []
    if mode == 1:
        text, secret_keys = plant_headers(data[1:])
    else:
        text = decode_input(data[1:])
    result = sanitize_headers_for_logging(text)
    check_sanitized_headers(text, result)
    check_planted_headers(text, secret_keys, result)
    emit("Custom Headers", result)


_LONG_TEXT = b"lorem ipsum dolor sit amet " * 12

SEEDS: dict[str, bytes] = {
    "empty": b"",
    "headers": b'\x00{"Authorization": "Bearer t", "X-Custom": "v"}',
    "headers-case": b'\x00{"x-API-key": "k", "Cookie": "c=1", "Accept": "*/*"}',
    "headers-trailing-space": b'\x00{"X-Api-Key ": "s"}',
    "headers-tab": b'\x00{"\\tAuthorization": "s"}',
    "headers-duplicate": b'\x00{"Auth": "a", "x": 1, "AUTH": "b", "Auth": "c"}',
    "headers-types": b'\x00{"a": true, "b": 1, "c": null, "d": [1, {"e": NaN}]}',
    "headers-not-object": b"\x00[1, 2]",
    "headers-invalid": b'\x00{"a": ',
    "headers-surrogate": b'\x00{"a": "\\udc80", "\xff": "x"}',
    "headers-big-int": b'\x00{"a": ' + b"1" * 4301 + b"}",
    "planted-secrets": b"\x01\x01\x00\x00tok\x00\x13\xff\x00\x00\x00\x51\x00\x00v",
    "planted-big-int": b"\x01\x05\x00\x01\x10\xcd\x00tok\x00x",
    "planted-deep": b"\x01\x05\x00\x02\x40\x0d\x03\x00tok\x00x",
    "planted-literals": b"\x01x\x00\x03\x06\x00y\x00\x03\x07",
    "planted-late-names": (
        b"\x01\x81\x00\x04s\x00\x93\x00\x04s\x00\xe5\x00\x04s\x00\x87\x00\x04s"
    ),
    "planted-many-deep": b"\x01" + b"\x00\x02\x40\x42\x0f\x00" * 600,
    # A secret header nested near the decoder's limit on 3.11, on 3.12
    # and 3.13, and on 3.14.
    "planted-deep-auth-992": b"\x01\x01\x00\x02\xe0\x03",
    "planted-deep-auth-9996": b"\x01\x01\x00\x02\x0c\x27",
    "planted-deep-auth-116121": b"\x01\x01\x00\x02\x99\xc5\x01",
    "body": b"\x02\x00\x00\x00\x64" + _LONG_TEXT,
    "body-short": b"\x02\x00\x00\x00\x64hello",
    "body-secret": b'\x02\x00\x00\x00\x64{"password": "x"}',
    "body-kelvin": b"\x02\x00\x00\x00\x64api \xe2\x84\xaaey",
    "body-planted": b"\x02\x83\x10\x01\x2c" + _LONG_TEXT,
    "body-surrogate": b"\x02\x00\x00\x00\x03ab\xffcd",
    "body-surrogate-whole": b"\x02\x00\x00\x00\x64ab\xffcd\xed\xa0\x80",
}


def _write_seeds(directory: str) -> str:
    for name, data in SEEDS.items():
        Path(directory, name).write_bytes(data)
    return directory


def main() -> None:
    """Fuzz from the given corpus directories, or replay the given files."""
    import atheris  # pyright: ignore[reportMissingModuleSource]

    argv = list(sys.argv)
    if not any(os.path.isfile(arg) for arg in argv[1:]):
        argv.append(_write_seeds(tempfile.mkdtemp(prefix="fuzz-header-seeds-")))
    instrument_all_name = "instrument_all"
    instrument_all = cast(Callable[[], None], getattr(atheris, instrument_all_name))
    instrument_all()
    atheris.Setup(argv, check_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
