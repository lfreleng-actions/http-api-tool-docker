# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Static checks on docker/Containerfile.

The image is built from the committed uv.lock, on a Debian 13 Python
3.14 base, with a production stage that carries no build tooling.
These tests read the file; building and running the image is left to
the container jobs in CI.
"""

import re
from pathlib import Path

CONTAINERFILE = Path(__file__).resolve().parent.parent / "docker" / "Containerfile"


def _text() -> str:
    return CONTAINERFILE.read_text(encoding="utf-8")


def _stages() -> dict[str, str]:
    """Map each named stage to its body, up to the next FROM."""
    stages: dict[str, str] = {}
    name = None
    body: list[str] = []
    for line in _text().splitlines():
        match = re.match(r"^FROM\s+\S+\s+AS\s+(\S+)", line, re.IGNORECASE)
        if match:
            if name:
                stages[name] = "\n".join(body)
            name, body = match.group(1), []
        elif name:
            body.append(line)
    if name:
        stages[name] = "\n".join(body)
    return stages


def _runs(stage: str) -> str:
    """The stage's RUN instructions, with line continuations joined."""
    return _stages()[stage].replace("\\\n", " ")


def test_base_is_digest_pinned_python_314_trixie() -> None:
    """The base image is Python 3.14 on Debian 13, pinned by digest."""
    bases = re.findall(r"^FROM\s+(python:\S+)", _text(), re.MULTILINE)
    assert bases, "no python base image"
    for ref in bases:
        assert re.fullmatch(r"python:3\.14-slim-trixie@sha256:[0-9a-f]{64}", ref), ref


def test_build_never_relocks() -> None:
    """No stage runs `uv lock`: the image installs the committed lock."""
    assert not re.search(r"\buv\s+lock\b", _text())


def test_dependencies_install_from_the_committed_lock() -> None:
    """Every `uv sync` is --locked, after uv.lock is copied in."""
    deps = _stages()["deps"]
    assert re.search(r"^COPY\s+.*\buv\.lock\b", deps, re.MULTILINE)
    syncs = re.findall(r"\buv\s+sync\b[^\n]*", _runs("deps"))
    assert syncs, "the deps stage runs no uv sync"
    for sync in syncs:
        assert "--locked" in sync, sync
        assert "--no-dev" in sync, sync


def test_production_stage_has_no_build_tooling() -> None:
    """The production stage installs only what the CLI calls."""
    production = _runs("production")
    for tool in ("build-essential", "-dev", "pkg-config", "curl"):
        assert tool not in production, tool
    assert not re.search(
        r"^COPY\s+--from=\S+\s+\S*/uvx?\s", _stages()["production"], re.MULTILINE
    )
    assert "iproute2" in production


def test_production_stage_applies_security_updates() -> None:
    """Debian fixes published after the base image build are applied."""
    assert re.search(r"apt-get\s+upgrade\s+-y", _runs("production"))


def test_production_stage_removes_base_pip() -> None:
    """The base image's pip is removed; the tool runs from /app/.venv."""
    assert re.search(r"pip\s+uninstall\s+.*\bpip\b", _runs("production"))


def test_apt_sources_are_switched_to_https() -> None:
    """The shared base stage moves APT to HTTPS and checks it did."""
    body = _runs("base")
    assert "URIs: https://" in body
    assert "An APT source still uses plain HTTP" in body
