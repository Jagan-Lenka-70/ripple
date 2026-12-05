"""Session lookup (in memory for the sample)."""

from dataclasses import dataclass


@dataclass
class Session:
    user: str
    is_staff: bool


SESSIONS: dict[str, Session] = {}


def lookup_session(token: str) -> Session | None:
    return SESSIONS.get(token)
