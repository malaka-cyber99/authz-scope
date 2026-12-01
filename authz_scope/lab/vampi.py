"""VAmPI-specific setup so the Day 2 scan 'just works' without pasting tokens.

It registers two users, logs them in to get fresh tokens, and creates a book
owned by User A with a secret inside. Then the generic engine can test it.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..client import ScopedClient

USER_A = {"username": "user_a", "password": "PassA-123", "email": "user_a@example.com"}
USER_B = {"username": "user_b", "password": "PassB-123", "email": "user_b@example.com"}
BOOK = {"book_title": "a_private_book", "secret": "only user_a should see this"}


@dataclass
class LabState:
    base: str
    token_a: str
    token_b: str
    owner_markers: list[str]
    book_title: str


def _register(client: ScopedClient, base: str, user: dict) -> None:
    # 200 with "already exists" is fine on a re-run; we ignore the result.
    client.request("POST", f"{base}/users/v1/register", "setup", json=user)


def _login(client: ScopedClient, base: str, user: dict) -> str:
    creds = {"username": user["username"], "password": user["password"]}
    reply = client.request("POST", f"{base}/users/v1/login", "setup", json=creds)
    if not reply.is_success or not reply.json or "auth_token" not in reply.json:
        raise RuntimeError(f"Login failed for {user['username']}: status {reply.status}, body {reply.body_text[:200]}")
    return reply.json["auth_token"]


def seed(client: ScopedClient, base: str) -> LabState:
    """Set up the VAmPI lab and return the tokens and markers the engine needs."""
    # VAmPI starts empty; make sure the database exists.
    client.request("GET", f"{base}/createdb", "setup")

    _register(client, base, USER_A)
    _register(client, base, USER_B)
    token_a = _login(client, base, USER_A)
    token_b = _login(client, base, USER_B)

    # User A creates a private book (ignore "already exists" on a re-run).
    client.request("POST", f"{base}/books/v1", "setup", token=token_a, json=BOOK)

    return LabState(
        base=base,
        token_a=token_a,
        token_b=token_b,
        owner_markers=[USER_A["username"], USER_A["email"]],
        book_title=BOOK["book_title"],
    )
