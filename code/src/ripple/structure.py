"""Structural facts read from a definition, shared by the rules and by `ripple learn`."""

from __future__ import annotations

import ast
import re
from typing import Any

from .index import _call_name

REJECT_NAMES = ("PermissionDenied", "Unauthorized", "Forbidden", "NotAuthenticated", "AuthenticationFailed", "HttpResponseForbidden")
FORBID_NAMES = ("PermissionDenied", "Forbidden", "HttpResponseForbidden")


def _const(node: ast.AST | None) -> Any:
    return node.value if isinstance(node, ast.Constant) else None


def refusal(node: ast.AST, codes: tuple[int, ...] = (401, 403)) -> tuple[int, str] | None:
    """Does this definition refuse a request? Returns (line, how) for the first refusal found.

    ``codes`` selects what counts: (401, 403) for "is this a guard", (403,) for "is this an access check".
    """
    names = REJECT_NAMES if 401 in codes else FORBID_NAMES
    status = "|".join(str(c) for c in codes)
    for n in ast.walk(node):
        if isinstance(n, ast.Raise) and n.exc is not None:
            text = ast.unparse(n.exc)
            if any(k in text for k in names) or re.search(rf"\b({status})\b|HTTP_({status})", text):
                return n.lineno, f"raises {text[:60]}"
        elif isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple) and n.value.elts and _const(n.value.elts[-1]) in codes:
            return n.lineno, f"answers {_const(n.value.elts[-1])}"
        elif isinstance(n, ast.Call):
            name = (_call_name(n.func) or "").split(".")[-1]
            if name == "abort" and n.args and _const(n.args[0]) in codes:
                return n.lineno, f"abort({_const(n.args[0])})"
            if name == "HttpResponseForbidden" and 403 in codes:
                return n.lineno, "answers 403"
            if name == "redirect" and 401 in codes and "login" in ast.unparse(n).lower():
                return n.lineno, "redirects to the login page"
            code = next((_const(k.value) for k in n.keywords if k.arg in {"status", "status_code"}), None)
            if code in codes:
                return n.lineno, f"answers {code}"
    return None
