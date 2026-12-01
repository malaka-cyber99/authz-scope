"""Load the scanner's configuration: the scope rules (allowlist + rate limit).

For Day 2 the lab helper logs in to VAmPI itself, so we do not need tokens in
a file yet. This module loads config/scope.yaml, which keeps the scanner from
touching anything outside localhost.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class Scope:
    allowlist: list[str]
    rate_limit_per_second: float
    allow_write_tests: bool


def load_scope(path: str = "config/scope.yaml") -> Scope:
    """Read config/scope.yaml into a Scope object (with safe defaults)."""
    data = {}
    p = Path(path)
    if p.exists():
        data = yaml.safe_load(p.read_text()) or {}
    return Scope(
        allowlist=data.get("allowlist", ["localhost", "127.0.0.1"]),
        rate_limit_per_second=float(data.get("rate_limit_per_second", 5)),
        allow_write_tests=bool(data.get("allow_write_tests", False)),
    )
