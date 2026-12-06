"""
Small hardening helpers shared by the CLI, ingestion and report writers.

- write_private(): reports and exports contain AD object names, SIDs and
  any credentials found in descriptions, so they are created 0600 (owner
  read/write only) instead of inheriting a world-readable umask.
- strip_control(): object names / descriptions come from the target AD
  (attacker-influenced). C0/C1 control characters, in particular ESC, are
  removed before anything is stored, so a crafted description can't inject
  ANSI escape sequences into the operator's terminal.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def strip_control(value, _depth: int = 0):
    """Remove terminal-control characters from a string (tabs/newlines kept).
    Strings are cleaned, and lists/dicts of them recursively (depth-bounded, since the
    value is attacker-shaped JSON); everything else is returned as-is."""
    if isinstance(value, str):
        return _CONTROL.sub("", value)
    if _depth >= 8:
        return value
    if isinstance(value, list):
        return [strip_control(v, _depth + 1) for v in value]
    if isinstance(value, dict):
        return {(_CONTROL.sub("", k) if isinstance(k, str) else k): strip_control(v, _depth + 1)
                for k, v in value.items()}
    return value


def write_private(path: str | os.PathLike, text: str, encoding: str = "utf-8") -> Path:
    """Write text to path with mode 0600 (existing file permissions are tightened too)."""
    p = Path(path)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding=encoding, newline="") as fh:
            fd = -1
            fh.write(text)
    finally:
        if fd != -1:
            os.close(fd)
    return p
