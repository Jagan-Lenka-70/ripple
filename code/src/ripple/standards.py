"""Cite the repository's own secure coding standard.

A finding should name the rule it rests on. When the repository carries a secure coding standard (a Markdown file
whose name says so, or the file the organisation pack names under ``standard:``), each rule family is matched to the
bullet of that document that covers it, and the finding quotes it with file and line. No standard, no citation.
"""

from __future__ import annotations

import re
from typing import Any

NAME = re.compile(r"(secure[-_ ]?coding|coding[-_ ]?standard|security[-_ ]?standard)", re.I)
TOPIC_PATTERNS = {
    "input_binding": r"bind values|parameteri[sz]ed",
    "file_paths": r"resolve file locations|storage root",
    "outbound": r"destination polic",
    "logging": r"minimum necessary request context|do not store credentials",
    "errors": r"stable client errors",
    "credentials": r"credentials in managed configuration|operational credentials",
    "authentication": r"authenticate requests",
    "authorization": r"authorization decisions|policy helpers",
    "least_privilege": r"least[- ]privilege",
    "dependencies": r"pin and inventory",
    "probes": r"health and readiness",
    "config": r"managed configuration",
}


def clauses(index: Any) -> dict[str, str]:
    """topic -> 'file:line "clause"' for the first standard document found in the repository."""
    cached = getattr(index, "_standard_clauses", None)
    if cached is not None:
        return cached
    named = index.packs.org.get("standard") if index.packs.org else None
    docs = [i for i in index.files.values() if i.rel == named] or sorted(
        (i for i in index.files.values() if i.language == "docs" and NAME.search(i.rel)), key=lambda i: i.rel)
    found: dict[str, str] = {}
    for info in docs[:1]:
        for n, line in enumerate(info.text.splitlines(), 1):
            text = line.strip()
            if not text.startswith(("-", "*")):
                continue
            text = text.lstrip("-* ").strip()
            for topic, pattern in TOPIC_PATTERNS.items():
                if topic not in found and re.search(pattern, text, re.I):
                    found[topic] = f'{info.rel}:{n} "{text}"'
    index._standard_clauses = found
    return found
