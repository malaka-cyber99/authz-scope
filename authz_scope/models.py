"""Small data holders used across the scanner.

These are plain dataclasses (just containers for values), so the rest of the
code can pass around a "Replay" or a "Finding" instead of loose variables.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


@dataclass
class Identity:
    """One user the scanner can act as, e.g. User A, User B, admin, anonymous."""

    name: str              # "owner", "other", "admin", "anonymous"
    token: str | None      # the Bearer token, or None for no token
    markers: list[str] = field(default_factory=list)  # strings that identify this user in a body


@dataclass
class Replay:
    """The result of sending one request as one identity."""

    identity: str          # which identity sent it
    method: str
    url: str
    status: int            # HTTP status code, e.g. 200, 401, 404
    body_text: str         # the raw response body as text
    json: Any = None       # the parsed JSON body, or None if it was not JSON

    @property
    def is_success(self) -> bool:
        """True for 2xx status codes (200-299)."""
        return 200 <= self.status < 300

    @property
    def is_blocked(self) -> bool:
        """True when the server refused: 401, 403 or 404.

        404 counts as blocked: a secure API returns 404 instead of 403 so it
        does not even confirm that the object exists.
        """
        return self.status in (401, 403, 404)


class Verdict(str, Enum):
    """The detector's decision for one test case."""

    CONFIRMED = "CONFIRMED"          # a real finding, backed by evidence
    BLOCKED = "BLOCKED"              # the server correctly refused
    NOT_A_FINDING = "NOT_A_FINDING"  # 2xx, but no real access-control problem
    NEEDS_REVIEW = "NEEDS_REVIEW"    # looks like a leak, but might be public data
    SKIP = "SKIP"                    # could not run the test (e.g. owner cannot read own object)


@dataclass
class Finding:
    """A detector result, with the evidence that supports it."""

    test_type: str          # "BOLA-read", "BFLA", ...
    endpoint: str           # "GET /books/v1/{book_title}"
    verdict: Verdict
    reason: str             # short human explanation
    evidence: list[Replay] = field(default_factory=list)
