"""
ANSI colour helpers. Colour is applied by *compromise severity*, not just
for decoration:

  - Edge colour tracks the edge's operational cost tier from explain.py
    (0 = free/passive -> green, 1 = quiet -> cyan, 2-3 = active ACL/DCSync
    abuse -> yellow, 4+ = loud/high-impact like ForceChangePassword or a
    GPO push -> red), so at a glance you can see where a path gets
    "expensive" instead of reading every cost number.
  - Quick-win severities (critical/high/medium) get the same red/yellow/
    cyan treatment, bold for critical, matching how most vuln scanners
    colour severity.
  - Node type gets a colour too (User/Computer/Group/Domain) purely for
    scannability, not severity.

Respects NO_COLOR (https://no-color.org) and auto-disables when stdout
isn't a terminal (e.g. piped to a file) unless --color forces it on.
"""

from __future__ import annotations

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"

FG = {
    "red": "\033[31m",
    "bright_red": "\033[91m",
    "yellow": "\033[33m",
    "green": "\033[32m",
    "cyan": "\033[36m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "white": "\033[37m",
    "grey": "\033[90m",
}

NODE_TYPE_COLOR = {
    "User": "cyan",
    "Computer": "magenta",
    "Group": "blue",
    "Domain": "white",
    "GPO": "yellow",
    "OU": "grey",
    "Container": "grey",
    "VirtualSource": "grey",
}

SEVERITY_COLOR = {
    "critical": "bright_red",
    "high": "red",
    "medium": "yellow",
    "low": "grey",
    "info": "grey",
}


def _cost_color(cost: int) -> str:
    if cost <= 0:
        return "green"
    if cost == 1:
        return "cyan"
    if cost <= 3:
        return "yellow"
    return "bright_red"


class Painter:
    """Call sites pass through a Painter instead of raw ANSI codes, so
    colour can be switched off cleanly (NO_COLOR, --no-color, non-tty)."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, text: str, color: str, bold: bool = False) -> str:
        if not self.enabled:
            return text
        code = FG.get(color, "")
        prefix = (BOLD if bold else "") + code
        return f"{prefix}{text}{RESET}" if prefix else text

    def node(self, label: str, node_type: str, *, owned: bool = False, target: bool = False) -> str:
        if owned:
            return self.wrap(label, "green", bold=True)
        if target:
            return self.wrap(label, "bright_red", bold=True)
        return self.wrap(label, NODE_TYPE_COLOR.get(node_type, "white"))

    def edge(self, label: str, cost: int) -> str:
        return self.wrap(label, _cost_color(cost), bold=cost >= 4)

    def severity(self, text: str, severity: str) -> str:
        return self.wrap(text, SEVERITY_COLOR.get(severity, "white"), bold=severity == "critical")


def resolve_color_enabled(flag: str) -> bool:
    """flag: 'auto' | 'always' | 'never' (mirrors --color)."""
    if flag == "always":
        return True
    if flag == "never":
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()
