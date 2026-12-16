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


# ---------------------------------------------------------------------------
# Scan plan: each function runs one check and returns a Finding.
# These use the generic detectors in detector.py. Only the setup is VAmPI-specific.
# ---------------------------------------------------------------------------

from ..detector import check_bfla, check_bola_read, check_bola_write  # noqa: E402


def scan_bola_read(client: ScopedClient, lab: LabState):
    """BOLA (read): can User B read User A's private book?"""
    url = f"{lab.base}/books/v1/{lab.book_title}"
    endpoint = "GET /books/v1/{book_title}"
    baseline = client.request("GET", url, "owner", token=lab.token_a)
    attack = client.request("GET", url, "other", token=lab.token_b)
    anon = client.request("GET", url, "anonymous", token=None)
    return check_bola_read(baseline, attack, anon, lab.owner_markers, endpoint)


def scan_bfla_delete(client: ScopedClient, lab: LabState):
    """BFLA: can User B (not an admin) delete a user?"""
    endpoint = "DELETE /users/v1/{username}"
    # Create a throwaway user so we are not deleting a real test user.
    throwaway = {"username": "throwaway", "password": "Throw-123", "email": "throwaway@example.com"}
    client.request("POST", f"{lab.base}/users/v1/register", "setup", json=throwaway)
    url = f"{lab.base}/users/v1/throwaway"
    attack = client.request("DELETE", url, "other", token=lab.token_b)
    return check_bfla(attack, endpoint)


def scan_bola_write_email(client: ScopedClient, lab: LabState):
    """BOLA (write): can User B change User A's email? Verify the effect."""
    endpoint = "PUT /users/v1/{username}/email"
    url = f"{lab.base}/users/v1/{USER_A['username']}/email"
    attack = client.request("PUT", url, "other", token=lab.token_b,
                            json={"email": "changed_by_b@example.com"})
    # Verify: did User A's email actually change?
    check = client.request("GET", f"{lab.base}/users/v1/{USER_A['username']}", "verify")
    current_email = (check.json or {}).get("email")
    victim_affected = current_email is not None and current_email != USER_A["email"]
    return check_bola_write(attack, victim_affected, endpoint, evidence=[attack, check])


def scan_bola_write_password(client: ScopedClient, lab: LabState):
    """BOLA (write): can User B change User A's password? (destructive, run last)."""
    endpoint = "PUT /users/v1/{username}/password"
    url = f"{lab.base}/users/v1/{USER_A['username']}/password"
    attack = client.request("PUT", url, "other", token=lab.token_b,
                            json={"password": "ChangedByB-123"})
    # Verify: can User A still log in with the ORIGINAL password?
    relogin = client.request("POST", f"{lab.base}/users/v1/login", "verify",
                             json={"username": USER_A["username"], "password": USER_A["password"]})
    old_password_works = relogin.is_success and bool(relogin.json) and "auth_token" in relogin.json
    victim_affected = not old_password_works  # old password broken => it was changed
    return check_bola_write(attack, victim_affected, endpoint, evidence=[attack, relogin])


def run_all_checks(client: ScopedClient, base: str):
    """Set up the lab, then run every check in a safe order (destructive last)."""
    lab = seed(client, base)
    findings = [
        scan_bola_read(client, lab),
        scan_bfla_delete(client, lab),
        scan_bola_write_email(client, lab),
        scan_bola_write_password(client, lab),  # changes User A's password -> last
    ]
    return findings
