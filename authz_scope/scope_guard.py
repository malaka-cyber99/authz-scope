"""Safety layer: never send a request outside the allowlist, and never too fast.

This is what makes the scanner safe to run. Even if the engine is told to scan
something, the scope guard blocks any host that is not in config/scope.yaml and
keeps the request rate under the configured limit.
"""

from __future__ import annotations

import time
from urllib.parse import urlparse

from .config import Scope


class ScopeError(Exception):
    """Raised when a request targets a host that is not allowed."""


class ScopeGuard:
    def __init__(self, scope: Scope):
        self.scope = scope
        self._min_interval = 1.0 / scope.rate_limit_per_second if scope.rate_limit_per_second else 0
        self._last_request_at = 0.0

    def check_host(self, url: str) -> None:
        """Raise ScopeError if the URL's host is not in the allowlist."""
        host = urlparse(url).hostname or ""
        if host not in self.scope.allowlist:
            raise ScopeError(
                f"Refusing to send a request to '{host}'. "
                f"Allowed hosts: {', '.join(self.scope.allowlist)}. "
                f"Add it to config/scope.yaml only if you are authorized to test it."
            )

    def wait_for_rate_limit(self) -> None:
        """Sleep if needed so we stay under rate_limit_per_second."""
        if self._min_interval <= 0:
            return
        elapsed = time.monotonic() - self._last_request_at
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_request_at = time.monotonic()
