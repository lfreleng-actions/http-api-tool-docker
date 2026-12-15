# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harness for the URL credential redaction in ``http_api_tool.sanitize``.

The contract under test, in the module's own words:

- The module: "Every function here returns a value that is safe to
  display."
- ``sanitize_url_for_logging``: "Remove credentials from a URL so it is
  safe to display." On ``ValueError`` it returns
  ``[URL parsing failed - credentials may be present]``.
- ``parse_url``: "The ``clean_url`` entry and every other value returned
  here are safe to log." It raises ``ValueError`` when "the standard
  library cannot parse the URL or its port, ... or the host name holds a
  bracket that does not delimit an IP literal."
- ``extract_url_credentials``: "Return the ``(username, password)``
  embedded in a URL."

Safe to display means the CLI can write the value on a strict UTF-8
stream. ``os.environ`` turns undecodable bytes into lone surrogates,
which such a stream refuses, so a shown value carries U+FFFD in their
place and is otherwise the value the contract names.

The first input byte picks a layout. An even byte passes the rest of the
input, decoded as ``os.environ`` decodes an ``INPUT_URL`` variable, as
the URL. An odd byte also serves as the flags of ``plant_url``, which
plants known credentials, host, port and path in a URL built here, so
the expected results follow from the construction.

Run by hand from the repository root, after ``uv sync --frozen``::

    uv run --with atheris python tests/fuzz/fuzz_url_redaction.py \\
        -max_total_time=60
"""

import io
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple, cast
from urllib.parse import ParseResult, urlparse

_SRC = str(Path(__file__).resolve().parents[2] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import typer  # noqa: E402

from http_api_tool.sanitize import (  # noqa: E402
    extract_url_credentials,
    parse_url,
    sanitize_url_for_logging,
)

URL_PLACEHOLDER = "[URL parsing failed - credentials may be present]"

# Characters a planted user name or password may hold. The characters
# that end or split an authority (":/?#@") and IPv6 brackets are left
# out so the planted values are known exactly.
_USERINFO_CHARS = "".join(
    chr(code) for code in range(0x20, 0x7F) if chr(code) not in ":/?#@[]"
)
_HOST_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-"
# urlparse splits ";" parameters, "?" queries and "#" fragments out of
# the path, and urlunparse drops an empty one, so the planted path
# holds none of them.
_PATH_CHARS = "".join(chr(code) for code in range(0x21, 0x7F) if chr(code) not in "?#;")


class ContractBreach(AssertionError):
    """An input made the code under test break its documented contract."""


def _require(condition: bool, message: str, url: str) -> None:
    if not condition:
        raise ContractBreach(f"{message}: {url!r}")


def decode_input(raw: bytes) -> str:
    """Decode bytes the way ``os.environ`` decodes them on POSIX."""
    return raw.decode("utf-8", "surrogateescape")


def displayable(text: str) -> str:
    """Return *text* with each lone surrogate shown as U+FFFD."""
    return "".join("\ufffd" if "\ud800" <= char <= "\udfff" else char for char in text)


def _parse_fails(url: str) -> bool:
    """Return True when *url* has no host and port that can be shown.

    That is when the standard library rejects the URL or its port, or
    leaves a bracket in the host name: it does that only for a bracket
    that does not delimit an IP literal, and no URL built from such a
    host parses.
    """
    try:
        parsed = urlparse(url)
        _ = parsed.port
    except ValueError:
        return True
    host = parsed.hostname or ""
    return "[" in host or "]" in host


def _port_or_error(parsed: ParseResult) -> int | str | None:
    try:
        return parsed.port
    except ValueError:
        return "unparsable port"


def _without_authority(parsed: ParseResult) -> tuple[str, ...]:
    return (parsed.scheme, parsed.path, parsed.params, parsed.query, parsed.fragment)


def _require_same_target(url: str, source: ParseResult, shown: str, what: str) -> None:
    """Require *shown* to name the target of *source* with no userinfo."""
    try:
        cleaned = urlparse(shown)
    except ValueError:
        raise ContractBreach(f"{what} does not parse: {url!r}") from None
    _require("@" not in cleaned.netloc, f"{what} keeps a userinfo part", url)
    _require(cleaned.hostname == source.hostname, f"{what} changes the host", url)
    _require(
        _port_or_error(cleaned) == _port_or_error(source),
        f"{what} changes the port",
        url,
    )
    _require(
        _without_authority(cleaned) == _without_authority(source),
        f"{what} changes the scheme, path, query or fragment",
        url,
    )


def check_sanitized_url(url: str, result: str) -> None:
    """Check one ``sanitize_url_for_logging`` result against its contract."""
    if result == URL_PLACEHOLDER and url != URL_PLACEHOLDER:
        _require(
            _parse_fails(url), "placeholder for a URL the standard library parses", url
        )
        return
    try:
        source = urlparse(url)
        has_credentials = bool(source.username or source.password)
    except ValueError:
        raise ContractBreach(f"no placeholder for an unparsable URL: {url!r}") from None
    if not has_credentials:
        _require(result == displayable(url), "URL without credentials changed", url)
        return
    _require(
        not _parse_fails(url), "no placeholder for a URL whose port fails to parse", url
    )
    _require_same_target(url, urlparse(displayable(url)), result, "sanitized URL")


def check_parse_url(url: str, parts: dict[str, Any]) -> None:
    """Check one ``parse_url`` result against its contract."""
    _require(not _parse_fails(url), "parse_url accepted an unparsable URL", url)
    source = urlparse(url)
    default_port = 443 if source.scheme == "https" else 80
    expected_port = default_port if source.port is None else source.port
    _require(
        type(parts["port"]) is int and parts["port"] == expected_port,
        "parse_url reports the wrong port",
        url,
    )
    shown = urlparse(displayable(url))
    _require(parts["host"] == shown.hostname, "parse_url reports the wrong host", url)
    expected = {
        "protocol": shown.scheme,
        "path": shown.path or "/",
        "query": shown.query,
        "fragment": shown.fragment,
    }
    _require(
        _typed({key: parts[key] for key in expected}) == _typed(expected),
        "parse_url reports the wrong scheme, path, query or fragment",
        url,
    )
    _require_same_target(url, shown, parts["clean_url"], "parse_url clean_url")


def check_parse_url_refusal(url: str) -> None:
    """Check that ``parse_url`` raised ValueError only for an unparsable URL."""
    _require(_parse_fails(url), "parse_url raised for a URL that parses", url)


class PlantedUrl(NamedTuple):
    """A URL built from known parts, with the results the contract implies."""

    url: str
    sanitized: str
    parts: dict[str, Any]
    credentials: tuple[str | None, str]


def _pick(raw: bytes, alphabet: str) -> str:
    """Map each byte into *alphabet*, keeping bytes that are already in it."""
    return "".join(
        chr(byte) if chr(byte) in alphabet else alphabet[byte % len(alphabet)]
        for byte in raw
    )


def _planted_host(kind: int, raw: bytes) -> tuple[str, str]:
    """Return a host as urlparse reports it and as the URL spells it."""
    if kind == 1:
        host = ".".join(str(byte) for byte in raw[:4].ljust(4, b"\x00"))
        return host, host
    if kind in (2, 3):
        padded = raw[:16].ljust(16, b"\x00")
        groups = [
            f"{int.from_bytes(padded[i : i + 2], 'big'):x}" for i in range(0, 16, 2)
        ]
        host = ":".join(groups) if kind == 2 else f"{groups[0]}::{groups[1]}"
        return host, f"[{host}]"
    host = _pick(raw, _HOST_CHARS) or "h"
    return host, host


def plant_url(flags: int, payload: bytes) -> PlantedUrl:
    """Build a URL from *flags* and *payload*, with the results they dictate.

    The flag bits choose the credential form (1-2), the host kind (3-4),
    the port form (5-6) and the scheme (7). The payload holds the user
    name, password, host, port and path, separated by NUL bytes.
    """
    fields = (payload.split(b"\x00") + [b""] * 5)[:5]
    scheme = "https" if flags & 0x80 else "http"
    user = _pick(fields[0], _USERINFO_CHARS)
    password = _pick(fields[1], _USERINFO_CHARS + ":")
    host, host_text = _planted_host((flags >> 3) & 3, fields[2])
    port_number = int.from_bytes(fields[3][:2].ljust(2, b"\x00"), "big")
    port_form = (flags >> 5) & 3
    port: int | None = None if port_form in (0, 2) else port_number
    port_text = {0: "", 1: f":{port_number}", 2: ":", 3: f":00{port_number}"}
    path = "/" + _pick(fields[4], _PATH_CHARS) if fields[4] else ""

    userinfo, credentials = {
        0: ("", (None, "")),
        1: (f"{user}@", (user, "")),
        2: (f"{user}:{password}@", (user, password)),
        3: (f":{password}@", ("", password)),
    }[(flags >> 1) & 3]
    url = f"{scheme}://{userinfo}{host_text}{port_text[port_form]}{path}"
    clean = f"{scheme}://{host_text}{'' if port is None else f':{port}'}{path}"
    default_port = 443 if scheme == "https" else 80
    return PlantedUrl(
        url=url,
        sanitized=clean if any(credentials) else url,
        parts={
            "protocol": scheme,
            "host": host,
            "port": default_port if port is None else port,
            "path": path or "/",
            "query": "",
            "fragment": "",
            "clean_url": clean,
        },
        credentials=credentials,
    )


def _typed(value: dict[str, Any]) -> dict[str, tuple[type, Any]]:
    # Python's True == 1, so compare types as well as values.
    return {key: (type(item), item) for key, item in value.items()}


def check_planted_url(
    planted: PlantedUrl,
    sanitized: str,
    parts: dict[str, Any],
    credentials: tuple[str | None, str],
) -> None:
    """Check the results for a planted URL against the planted parts."""
    url = planted.url
    _require(sanitized == planted.sanitized, "sanitized URL differs from planted", url)
    _require(
        _typed(parts) == _typed(planted.parts), "parse_url differs from planted", url
    )
    _require(credentials == planted.credentials, "credentials differ from planted", url)


def emit(*shown: str) -> None:
    """Write *shown* as the CLI does, on a strict UTF-8 stream."""
    stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    for text in shown:
        typer.echo(f"   URL: {text}", file=stream)
    stream.flush()


def _check_raw_url(url: str) -> None:
    sanitized = sanitize_url_for_logging(url)
    check_sanitized_url(url, sanitized)
    shown = [sanitized]
    try:
        parts = parse_url(url)
    except ValueError:
        check_parse_url_refusal(url)
    else:
        check_parse_url(url, parts)
        # The verifier logs every part, and the job summary its target.
        shown.extend(str(value) for value in parts.values())
    emit(*shown)


def check_one_input(data: bytes) -> None:
    """Run one fuzz input through the URL redaction contract."""
    if not data or data[0] % 2 == 0:
        _check_raw_url(decode_input(data[1:]))
        return
    planted = plant_url(data[0], data[1:])
    check_planted_url(
        planted,
        sanitize_url_for_logging(planted.url),
        parse_url(planted.url),
        extract_url_credentials(planted.url),
    )
    _check_raw_url(planted.url)


SEEDS: dict[str, bytes] = {
    "plain": b"\x00https://example.com/api/v1?q=1#top",
    "credentials": b"\x00http://user:secret@example.com:8080/path",
    "user-only": b"\x00https://token@example.com/",
    "empty-userinfo": b"\x00http://:@example.com/",
    "at-in-password": b"\x00http://user:p%40ss@a@example.com/x",
    "ipv6-credentials": b"\x00http://u:p@[::1]:8080/x",
    "ipv6-zone": b"\x00http://u:p@[fe80::1%25eth0]/x",
    "port-zero": b"\x00http://u:p@example.com:0/x",
    "port-out-of-range": b"\x00http://example.com:99999/",
    "port-out-of-range-credentials": b"\x00http://u:p@example.com:99999/",
    "bad-bracket": b"\x00http://u:p@[::1/x",
    "ipvfuture": b"\x00bp://]:p@[ve8.\x00\x00[?/",
    "stray-bracket": b"\x00bj://]h[ \xff.@v8.]",
    "no-scheme": b"\x00//u:p@example.com/x",
    "tab-in-userinfo": b"\x00http://u\t:p@example.com/",
    "undecodable": b"\x00http://u:p@example.com/\xff\xfe",
    "undecodable-no-credentials": b"\x00http://example.com/p\xff?q\xfe#f\xfd",
    "undecodable-host": b"\x00http://u:p@ex\xffample.com/",
    "non-ascii-host": b"\x00http://u:p@ex\xc3\xa4mple.com/",
    "planted-credentials": b"\x25alice\x00s3cr3t:x\x00host\x00\x1f\x90\x00api",
    "planted-ipv6": b"\x35bob\x00pw\x00\x20\x01\x0d\xb8\x00\x01\xbb\x00v",
    "planted-ipv6-compressed": b"\x9dbob\x00pw\x00\xfe\x80\x01\x01\x00\x00v",
    "planted-port-zero": b"\x25u\x00p\x00h\x00\x00/x",
    "planted-empty-port": b"\x45u\x00p\x00h\x00\x00x",
    "planted-padded-port": b"\xe3u\x00\x00h\x00\x01\xbb\x00",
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
        argv.append(_write_seeds(tempfile.mkdtemp(prefix="fuzz-url-seeds-")))
    instrument_all_name = "instrument_all"
    instrument_all = cast(Callable[[], None], getattr(atheris, instrument_all_name))
    instrument_all()
    atheris.Setup(argv, check_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
