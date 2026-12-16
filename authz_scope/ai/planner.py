"""AI planner: look at an endpoint and decide which access-control tests to run.

The LLM SUGGESTS a plan (which params are object IDs, whether the route is
admin-only). Guardrails: the output must pass a Pydantic schema, and if the LLM
is unavailable or wrong, a deterministic rule-based planner takes over. The plan
only chooses WHICH tests to run; the engine still decides every verdict.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from pydantic import BaseModel, ValidationError

# Parameter names that are almost always object identifiers.
_ID_HINTS = re.compile(r"(^id$|_id$|username|book_title|email|uuid|guid)", re.IGNORECASE)
# Path or method signals for admin-only actions.
_ADMIN_HINTS = re.compile(r"(admin|/users/v1/\{[^}]+\}$)", re.IGNORECASE)


class PlanSchema(BaseModel):
    object_id_params: list[str]
    is_admin_only: bool
    tests: list[str]


@dataclass
class EndpointPlan:
    method: str
    path: str
    object_id_params: list[str]
    is_admin_only: bool
    tests: list[str]
    source: str = "fallback"
    reason: str = ""
    owner_markers: list[str] = field(default_factory=list)


def _rule_based(method: str, path: str, params: list[str]) -> EndpointPlan:
    """Deterministic plan: used as the fallback and as a safety net."""
    id_params = [p for p in params if _ID_HINTS.search(p)]
    admin = bool(_ADMIN_HINTS.search(path)) and method.upper() in ("DELETE", "PUT", "POST")

    tests: list[str] = []
    if id_params and method.upper() == "GET":
        tests.append("bola_read")
    if id_params and method.upper() in ("PUT", "PATCH"):
        tests.append("bola_write")
    if admin:
        tests.append("bfla")
    return EndpointPlan(method.upper(), path, id_params, admin, tests,
                        source="fallback", reason="rule-based heuristics")


def plan_endpoint(method: str, path: str, params: list[str], generate_fn=None) -> EndpointPlan:
    """Return a test plan for one endpoint. generate_fn(prompt) -> JSON string (LLM)."""
    if generate_fn is None:
        return _rule_based(method, path, params)

    prompt = (
        "You are an API security planner. Given one endpoint, decide which "
        "access-control tests apply. Do NOT invent endpoints.\n\n"
        f"method: {method}\npath: {path}\nparameters: {params}\n\n"
        'Reply with JSON only: {"object_id_params": [str], "is_admin_only": bool, '
        '"tests": [str]} where tests is a subset of '
        '["bola_read", "bola_write", "bfla"].'
    )
    try:
        data = json.loads(generate_fn(prompt))
        parsed = PlanSchema(**data)
        # Safety net: keep only tests we actually support.
        tests = [t for t in parsed.tests if t in ("bola_read", "bola_write", "bfla")]
        return EndpointPlan(method.upper(), path, parsed.object_id_params,
                            parsed.is_admin_only, tests, source="ai",
                            reason="planned by local LLM")
    except (ValidationError, json.JSONDecodeError, Exception):
        return _rule_based(method, path, params)
