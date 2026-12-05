"""Access control for the ledger service."""

from functools import wraps

from flask import g, jsonify, request

from .sessions import lookup_session


def staff_only(view):
    """Allow the call only for a signed-in member of staff."""

    @wraps(view)
    def guarded(*args, **kwargs):
        session = lookup_session(request.headers.get("X-Session", ""))
        if session is None or not session.is_staff:
            return jsonify(error="staff sign-in required"), 401
        g.staff = session.user
        return view(*args, **kwargs)

    return guarded


def audited(view):
    """Record the call. This is not a guard: it never refuses a request."""

    @wraps(view)
    def recorded(*args, **kwargs):
        g.audit = request.path
        return view(*args, **kwargs)

    return recorded
