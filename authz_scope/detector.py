"""The detection logic: decide whether a response proves broken access control.

This is the heart of AuthZ-Scope. It takes the replays (the same request sent
as different users) and decides a Verdict. The rule is: AI suggests, the engine
decides -- and the engine decides here, using plain, checkable logic.
"""

from __future__ import annotations

from .models import Finding, Replay, Verdict


def _json_similarity(a, b) -> float:
    """How alike are two JSON values, from 0.0 (nothing shared) to 1.0 (identical)?

    Used to tell whether User B got back the SAME object as User A. We compare
    the set of (key, value) pairs for dict bodies; for anything else we compare
    equality.
    """
    if isinstance(a, dict) and isinstance(b, dict):
        if not a and not b:
            return 1.0
        a_pairs = {(k, str(v)) for k, v in a.items()}
        b_pairs = {(k, str(v)) for k, v in b.items()}
        if not a_pairs:
            return 0.0
        shared = a_pairs & b_pairs
        return len(shared) / len(a_pairs)
    return 1.0 if a == b else 0.0


def _owned_by(owner_markers: list[str], replay: Replay) -> bool:
    """Does the response body contain a marker that identifies the OWNER?

    If User B's response still contains User A's email/username, then User B
    received User A's object -- the sign of a real BOLA leak.
    """
    text = replay.body_text.lower()
    return any(marker.lower() in text for marker in owner_markers if marker)


def check_bola_read(
    baseline: Replay,     # owner (User A) reading their own object
    attack: Replay,       # other user (User B) reading the same object
    anon: Replay | None,  # no token reading the same object (optional)
    owner_markers: list[str],
    endpoint: str,
) -> Finding:
    """Run the BOLA (read) checks in order and return a Finding.

    The order matters: each check can rule the finding in or out before the
    next one runs.
    """

    # 1. Baseline must work. If the owner cannot read their own object, the
    #    test target is broken, so we cannot judge BOLA here.
    if not baseline.is_success:
        return Finding(
            "BOLA-read", endpoint, Verdict.SKIP,
            f"Owner could not read their own object (status {baseline.status}).",
            evidence=[baseline],
        )

    # 2. Blocked? 401 / 403 / 404 from the other user means access control works.
    if attack.is_blocked:
        return Finding(
            "BOLA-read", endpoint, Verdict.BLOCKED,
            f"Other user was refused (status {attack.status}).",
            evidence=[baseline, attack],
        )

    # 3. Any non-2xx that is not a block (e.g. 400, 500) is not a finding.
    if not attack.is_success:
        return Finding(
            "BOLA-read", endpoint, Verdict.NOT_A_FINDING,
            f"Other user got status {attack.status}, not a successful leak.",
            evidence=[baseline, attack],
        )

    # 4. The other user got 2xx. Is it really the owner's object?
    similar = _json_similarity(baseline.json, attack.json) >= 0.90
    owned = _owned_by(owner_markers, attack)
    if not (similar and owned):
        return Finding(
            "BOLA-read", endpoint, Verdict.NOT_A_FINDING,
            "Other user got 2xx, but the body was not the owner's object "
            f"(similar={similar}, owner markers present={owned}).",
            evidence=[baseline, attack],
        )

    # 5. Could this just be public data? If no token also succeeds, flag for review.
    if anon is not None and anon.is_success:
        return Finding(
            "BOLA-read", endpoint, Verdict.NEEDS_REVIEW,
            "Other user read the owner's object, but no-token also succeeds, "
            "so this may be public data.",
            evidence=[baseline, attack, anon],
        )

    # 6. All checks passed: the other user read the owner's private object.
    evidence = [baseline, attack] + ([anon] if anon is not None else [])
    return Finding(
        "BOLA-read", endpoint, Verdict.CONFIRMED,
        "Another user read the owner's object. The response contained the "
        "owner's data and no token was refused.",
        evidence=evidence,
    )


def check_bfla(attack: Replay, endpoint: str) -> Finding:
    """BFLA: a non-admin user calling an admin-only action.

    baseline is not needed here: if the server lets a normal user perform an
    admin-only action (2xx), that is the finding. 401/403 means it is protected.
    """
    if attack.is_blocked:
        return Finding(
            "BFLA", endpoint, Verdict.BLOCKED,
            f"Non-admin user was refused (status {attack.status}).",
            evidence=[attack],
        )
    if attack.is_success:
        return Finding(
            "BFLA", endpoint, Verdict.CONFIRMED,
            "A non-admin user performed an admin-only action and the server allowed it.",
            evidence=[attack],
        )
    return Finding(
        "BFLA", endpoint, Verdict.NOT_A_FINDING,
        f"Non-admin user got status {attack.status}, not a successful admin action.",
        evidence=[attack],
    )


def check_bola_write(attack: Replay, victim_affected: bool, endpoint: str,
                     evidence: list[Replay] | None = None) -> Finding:
    """BOLA (write): another user tries to CHANGE the owner's object.

    A write is different from a read: the status code lies. The server can
    answer 200/204 ("success") even when nothing happened to the victim. So the
    decision depends on `victim_affected` -- did the owner's data actually change?
    This is the Day 1 lesson encoded in code.
    """
    ev = evidence or [attack]

    if attack.is_blocked:
        return Finding(
            "BOLA-write", endpoint, Verdict.BLOCKED,
            f"Other user was refused (status {attack.status}).",
            evidence=ev,
        )
    if not attack.is_success:
        return Finding(
            "BOLA-write", endpoint, Verdict.NOT_A_FINDING,
            f"Other user got status {attack.status}, not a successful write.",
            evidence=ev,
        )
    # 2xx. The key question: did the victim's data actually change?
    if victim_affected:
        return Finding(
            "BOLA-write", endpoint, Verdict.CONFIRMED,
            "Another user changed the owner's data. The change was verified on the victim.",
            evidence=ev,
        )
    return Finding(
        "BOLA-write", endpoint, Verdict.NOT_A_FINDING,
        "Status was a success, but the victim's data did not change. "
        "A status-only scanner would report a false positive here.",
        evidence=ev,
    )
