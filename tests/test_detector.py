"""Unit tests for the BOLA-read detector.

These use fake (mock) responses, so they run without VAmPI or the network.
Run them with:  python -m pytest -q
"""

from authz_scope.detector import check_bola_read
from authz_scope.models import Replay, Verdict

EP = "GET /books/v1/{book_title}"

OWNER_BOOK = {"book_title": "a_private_book", "owner": "user_a", "secret": "only user_a should see this"}
OWNER_MARKERS = ["user_a", "user_a@example.com"]


def r(identity, status, json=None, text=""):
    """Helper to build a Replay quickly."""
    return Replay(identity=identity, method="GET", url="http://localhost:5000/books/v1/a_private_book",
                  status=status, body_text=text or str(json or ""), json=json)


def test_confirmed_bola():
    # User A reads own book (200), User B reads the SAME book (200), no token = 401.
    baseline = r("owner", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    attack = r("other", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    anon = r("anonymous", 401, text="unauthorized")
    finding = check_bola_read(baseline, attack, anon, OWNER_MARKERS, EP)
    assert finding.verdict is Verdict.CONFIRMED


def test_blocked_404():
    # Secure version: User B gets 404. This must NOT be a finding.
    baseline = r("owner", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    attack = r("other", 404, {"status": "fail", "message": "Book not found!"}, text="Book not found!")
    finding = check_bola_read(baseline, attack, None, OWNER_MARKERS, EP)
    assert finding.verdict is Verdict.BLOCKED


def test_blocked_403():
    baseline = r("owner", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    attack = r("other", 403, {"message": "forbidden"}, text="forbidden")
    finding = check_bola_read(baseline, attack, None, OWNER_MARKERS, EP)
    assert finding.verdict is Verdict.BLOCKED


def test_not_a_finding_when_body_is_not_owners():
    # User B gets 200 but it is User B's OWN object (no owner markers) -> not a finding.
    baseline = r("owner", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    other_book = {"book_title": "a_private_book", "owner": "user_b", "secret": "user_b data"}
    attack = r("other", 200, other_book, text=str(other_book))
    finding = check_bola_read(baseline, attack, None, OWNER_MARKERS, EP)
    assert finding.verdict is Verdict.NOT_A_FINDING


def test_needs_review_when_public():
    # User B gets the owner's object, but no-token ALSO succeeds -> maybe public.
    baseline = r("owner", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    attack = r("other", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    anon = r("anonymous", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    finding = check_bola_read(baseline, attack, anon, OWNER_MARKERS, EP)
    assert finding.verdict is Verdict.NEEDS_REVIEW


def test_skip_when_owner_cannot_read_own():
    baseline = r("owner", 404, text="not found")
    attack = r("other", 200, OWNER_BOOK, text=str(OWNER_BOOK))
    finding = check_bola_read(baseline, attack, None, OWNER_MARKERS, EP)
    assert finding.verdict is Verdict.SKIP


# --- BFLA tests ---

from authz_scope.detector import check_bfla, check_bola_write  # noqa: E402

BFLA_EP = "DELETE /users/v1/{username}"


def test_bfla_blocked():
    attack = r("other", 401, text="Only Admins may delete users!")
    assert check_bfla(attack, BFLA_EP).verdict is Verdict.BLOCKED


def test_bfla_confirmed():
    attack = r("other", 200, {"message": "User deleted."}, text="User deleted.")
    assert check_bfla(attack, BFLA_EP).verdict is Verdict.CONFIRMED


# --- BOLA-write tests ---

PW_EP = "PUT /users/v1/{username}/password"


def test_bola_write_confirmed_when_victim_affected():
    # 204 success AND the victim's data changed -> CONFIRMED
    attack = r("other", 204, text="")
    assert check_bola_write(attack, victim_affected=True, endpoint=PW_EP).verdict is Verdict.CONFIRMED


def test_bola_write_not_a_finding_when_no_effect():
    # 204 success BUT the victim did not change -> NOT a finding (the Day 1 trap)
    attack = r("other", 204, text="")
    assert check_bola_write(attack, victim_affected=False, endpoint=PW_EP).verdict is Verdict.NOT_A_FINDING


def test_bola_write_blocked():
    attack = r("other", 403, text="forbidden")
    assert check_bola_write(attack, victim_affected=False, endpoint=PW_EP).verdict is Verdict.BLOCKED
