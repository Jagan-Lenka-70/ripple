"""Decision-memory artifact: the committed JSON Schema matches the module, and the export is reviewable."""

from __future__ import annotations

import json

from conftest import ROOT

from ripple.memory import Decision, MemoryStore, decision_schema, export_markdown

SCHEMA = ROOT / "code" / "schemas" / "decision-record.schema.json"


def test_committed_schema_is_current() -> None:
    # Regenerate with: python -m ripple memory schema -o code/schemas/decision-record.schema.json
    assert json.loads(SCHEMA.read_text()) == decision_schema()


def test_schema_describes_governance_fields() -> None:
    s = decision_schema()
    for field in ("disposition", "rationale", "assumptions", "valid_until", "author", "approver", "status", "fix", "scope"):
        assert field in s["properties"], field
    assert set(s["required"]) >= {"decision_id", "disposition", "rationale", "author"}


def test_every_stored_record_matches_the_schema(seeded_memory) -> None:
    store = MemoryStore(seeded_memory)
    props = set(decision_schema()["properties"])
    for r in store.ledger.records():
        body = {k: v for k, v in r.items() if k not in {"prev_hash", "chain_hash", "recorded_at"}}
        assert set(body) <= props
        Decision.model_validate(body)


def test_markdown_export_shows_who_why_until_when(seeded_memory) -> None:
    md = export_markdown(MemoryStore(seeded_memory))
    for d in ("D1", "D2", "D3", "D4", "D5"):
        assert f"### {d}:" in md
    assert "alice.appsec → bob.lead" in md           # four-eyes approval visible
    assert "chain intact" in md                       # integrity stated
    assert "only_called_via" in md and "machine-checked" in md
    assert "a person confirms it" in md               # manual assumption labelled honestly
    assert "Fix memory:" in md and "verified: yes" in md
    assert "Precedents from other systems" in md and "never applied" in md
