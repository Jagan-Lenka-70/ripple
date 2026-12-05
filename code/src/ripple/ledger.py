"""Append-only, hash-chained JSON-lines ledger (decisions and audit log).

Each record stores ``prev_hash`` and ``chain_hash = sha256(prev_hash + canonical
JSON of the record body)``. ``verify()`` recomputes the chain and reports the
first broken link, so an edited or deleted line is detected.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(body: dict[str, Any]) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)


class Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path

    def records(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def append(self, body: dict[str, Any]) -> dict[str, Any]:
        records = self.records()
        prev = records[-1]["chain_hash"] if records else GENESIS
        body = {k: v for k, v in body.items() if k not in {"prev_hash", "chain_hash"}}
        body.setdefault("recorded_at", datetime.now(UTC).isoformat(timespec="seconds"))
        record = {**body, "prev_hash": prev, "chain_hash": hashlib.sha256((prev + canonical(body)).encode()).hexdigest()}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")
        return record

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        records = self.records()
        for n, record in enumerate(records, start=1):
            body = {k: v for k, v in record.items() if k not in {"prev_hash", "chain_hash"}}
            expected = hashlib.sha256((prev + canonical(body)).encode()).hexdigest()
            if record.get("prev_hash") != prev or record.get("chain_hash") != expected:
                return False, f"chain broken at record {n} ({self.path.name})"
            prev = record["chain_hash"]
        return True, f"{len(records)} record(s), chain intact"


class AuditLog(Ledger):
    def event(self, kind: str, **fields: Any) -> dict[str, Any]:
        return self.append({"event": kind, **fields})
