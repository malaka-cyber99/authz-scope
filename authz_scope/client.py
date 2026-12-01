"""A thin HTTP client that goes through the scope guard before every request.

Every request the scanner makes passes through here, so the allowlist and the
rate limit are always enforced -- there is no way to bypass them by accident.
"""

from __future__ import annotations

import httpx

from .models import Replay
from .scope_guard import ScopeGuard


class ScopedClient:
    def __init__(self, guard: ScopeGuard, timeout: float = 10.0):
        self.guard = guard
        self._client = httpx.Client(timeout=timeout)

    def request(self, method: str, url: str, identity_name: str,
                token: str | None = None, json: dict | None = None) -> Replay:
        """Send one request as a given identity and return a Replay."""
        self.guard.check_host(url)        # safety: allowlist
        self.guard.wait_for_rate_limit()  # safety: rate limit

        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        resp = self._client.request(method, url, headers=headers, json=json)

        # Try to parse JSON; keep None if the body is not JSON.
        parsed = None
        try:
            parsed = resp.json()
        except Exception:
            parsed = None

        return Replay(
            identity=identity_name,
            method=method.upper(),
            url=url,
            status=resp.status_code,
            body_text=resp.text,
            json=parsed,
        )

    def close(self) -> None:
        self._client.close()
