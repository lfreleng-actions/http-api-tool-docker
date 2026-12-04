# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2025 The Linux Foundation

"""
Redaction helpers for values that reach logs or the job summary.

Every function here returns a value that is safe to display. Credential
extraction lives in ``extract_url_credentials``, whose result must never
reach a logging call.

``os.environ`` turns undecodable bytes into lone surrogates, which a
strict UTF-8 stream refuses to write, so a displayed value shows U+FFFD
in their place.
"""

import json
import re
from typing import Any
from urllib.parse import ParseResult, urlparse, urlunparse

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "auth",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "cookie",
        "set-cookie",
        "x-csrf-token",
        "x-session-token",
        "bearer",
        "api-key",
        "access-token",
    }
)

SENSITIVE_BODY_PATTERNS = (
    "password",
    "secret",
    "token",
    "key",
    "auth",
    "credential",
)

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _displayable(text: str) -> str:
    """Replace each lone surrogate in *text* with U+FFFD."""
    return _LONE_SURROGATE.sub("\ufffd", text)


def _netloc_without_credentials(parsed: ParseResult) -> str:
    """Rebuild the host and port of *parsed*, leaving out any credentials."""
    hostname = parsed.hostname or ""
    # urlparse leaves a bracket in the host name only when it did not
    # delimit an IP literal there; no rebuilt URL would parse.
    if "[" in hostname or "]" in hostname:
        raise ValueError("Invalid host in URL")
    # urlparse strips the brackets that delimit an IPv6 literal, so a
    # round trip through urlunparse must put them back.
    if ":" in hostname:
        hostname = f"[{hostname}]"
    if parsed.port is not None:
        hostname += f":{parsed.port}"
    return hostname


def sanitize_url_for_logging(url: str) -> str:
    """Remove credentials from a URL so it is safe to display."""
    if not url:
        return url

    try:
        parsed = urlparse(url)
        if not (parsed.username or parsed.password):
            return _displayable(url)
        netloc = _netloc_without_credentials(parsed)
        return _displayable(urlunparse(parsed._replace(netloc=netloc)))
    except ValueError:
        return "[URL parsing failed - credentials may be present]"


def sanitize_headers_for_logging(headers_json: str) -> str:
    """Redact the values of headers that commonly carry secrets."""
    if not headers_json:
        return headers_json

    try:
        headers: dict[str, str] = json.loads(headers_json)
        # The key goes on the wire as written, and a lenient server may
        # trim the whitespace around it, so match it without that.
        sanitized = {
            key: "*** (redacted)" if key.strip().lower() in SENSITIVE_HEADERS else value
            for key, value in headers.items()
        }
        return json.dumps(sanitized)
    # ValueError covers JSONDecodeError and the integer digit limit;
    # RecursionError covers nesting deeper than the decoder allows.
    except (ValueError, RecursionError, TypeError, AttributeError):
        return "*** (invalid JSON - potentially sensitive)"


def sanitize_request_body_for_logging(body: str, max_length: int = 100) -> str:
    """Truncate a request body, or withhold it when it looks sensitive."""
    if not body:
        return body

    body_lower = body.lower()
    if any(pattern in body_lower for pattern in SENSITIVE_BODY_PATTERNS):
        return "*** (request body contains potentially sensitive data)"

    if len(body) > max_length:
        return _displayable(body[:max_length]) + "... (truncated)"
    return _displayable(body)


def parse_url(url: str) -> dict[str, Any]:
    """Split a URL into display components, dropping any credentials.

    The ``clean_url`` entry and every other value returned here are safe
    to log. Use ``extract_url_credentials`` when the credentials
    themselves are needed.

    Raises:
        ValueError: The standard library cannot parse the URL or its
            port, for example a port outside 0-65535, or the host name
            holds a bracket that does not delimit an IP literal.
    """
    parsed = urlparse(url)

    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    clean_url = urlunparse(parsed._replace(netloc=_netloc_without_credentials(parsed)))

    host = parsed.hostname
    return {
        "protocol": parsed.scheme,
        "host": None if host is None else _displayable(host),
        "port": port,
        "path": _displayable(parsed.path or "/"),
        "query": _displayable(parsed.query),
        "fragment": _displayable(parsed.fragment),
        "clean_url": _displayable(clean_url),
    }


def extract_url_credentials(url: str) -> tuple[str | None, str]:
    """Return the ``(username, password)`` embedded in a URL.

    The return value feeds authentication setup only, and must never be
    passed to a logging function.

    Args:
        url: The URL that may carry embedded credentials.

    Returns:
        A tuple of ``(username, password)``. *username* is ``None`` when
        the URL carries no credentials; *password* defaults to an empty
        string.
    """
    parsed = urlparse(url)
    if parsed.username is not None or parsed.password is not None:
        return (parsed.username, parsed.password or "")
    return (None, "")
