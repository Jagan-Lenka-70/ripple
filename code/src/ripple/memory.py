"""Human-governed contextual decision memory (deliverable #20: schema + module).

Rules this module enforces:

* Memory never changes a finding's status, severity or the gate by itself.
  A matching decision is surfaced as context with an *applicability* verdict;
  resolution needs an engineer to confirm, which writes a NEW linked record.
* Every decision carries machine-checkable assumptions. They are re-run on
  every reuse and on every diff scan (decision drift). A failing assumption,
  an expired validity or an out-of-scope match routes to human review.
* Precedents imported from other systems (the historical CSV) are context
  only: they are never applicable to a finding in this repository.
* Risk acceptance on high/critical needs an approver who is not the author.
* Storage is an append-only hash-chained JSON-lines ledger that can live in
  the repository, so a decision change is reviewed in a pull request.
"""

from __future__ import annotations

import ast
import csv
import fnmatch
import hashlib
import re
import uuid
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from .index import RepoIndex
from .ledger import AuditLog, Ledger
from .models import Finding, InvalidatedDecision, MemoryMatch, Precedent

Disposition = Literal[
    "true_positive_fix_required", "fixed", "false_positive", "mitigated_by_control", "accepted_risk", "needs_context", "not_applicable",
]
HTTP_PREFIXES = ("requests.", "httpx.", "urllib.request", "urlopen", "aiohttp.")
CATEGORY_FAMILY = {"dependency inventory": "dependency_not_installed", "configuration review": "probe_exposure"}


class Assumption(BaseModel):
    id: str
    description: str
    check: dict[str, Any]  # {"type": ..., "params": {...}}; type "manual" = human confirmation only


class EvidenceRef(BaseModel):
    type: Literal["file_ref", "test", "ticket", "link", "control_id", "comment"]
    value: str
    anchor: dict[str, str] | None = None  # {"file":..., "symbol":...}
    content_hash: str | None = None


class DecisionScope(BaseModel):
    repos: list[str] = Field(default_factory=list)
    path_globs: list[str] = Field(default_factory=lambda: ["**"])
    environments: list[str] = Field(default_factory=list)
    system: str | None = None


class FixRecord(BaseModel):
    summary: str
    patch: str | None = None
    regression_test: str | None = None
    verified: bool = False
    outcome: str | None = None


class Decision(BaseModel):
    decision_id: str
    version: int = 1
    kind: Literal["decision", "precedent"] = "decision"
    links_to: str | None = None  # reuse of an earlier decision
    finding_fingerprint: str | None = None
    finding_id: str | None = None
    pattern: dict[str, Any] = Field(default_factory=dict)  # rule_family, cwe, sink_api, tokens
    disposition: Disposition
    rationale: str
    comments: list[str] = Field(default_factory=list)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    assumptions: list[Assumption] = Field(default_factory=list)
    scope: DecisionScope = Field(default_factory=DecisionScope)
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))
    valid_until: date | None = None
    severity_at_decision: str | None = None
    author: str
    approver: str | None = None
    status: Literal["active", "suspended", "expired", "superseded", "revoked", "pending_approval"] = "active"
    status_reason: str | None = None
    fix: FixRecord | None = None
    source_record: str | None = None
    verification_status: str | None = None


class PrecedentRow(BaseModel):
    """Schema for one row of the organisers' historical_findings.csv (validated, never guessed)."""

    record_id: str = Field(pattern=r"^[A-Z]+-\d+$")
    system_alias: str = Field(min_length=2)
    review_period: str = Field(pattern=r"^\d{4}-Q[1-4]$")
    category: str
    cwe: str = Field(pattern=r"^(CWE-\d+|none)$")
    owasp_2025: str = Field(pattern=r"^A(0[1-9]|10):2025$")
    severity: Literal["critical", "high", "medium", "low", "informational"]
    disposition: Literal["true_positive", "false_positive", "needs_context", "non_actionable"]
    confidence: Literal["high", "medium", "low"]
    evidence_summary: str = Field(min_length=5)
    recommendation_summary: str = Field(min_length=5)
    verification_status: Literal["verified", "pending_engineer_confirmation"]

    @field_validator("*", mode="before")
    @classmethod
    def strip(cls, v: Any) -> Any:
        return v.strip() if isinstance(v, str) else v


def tokens(snippet: str) -> list[str]:
    return sorted(set(re.findall(r"[A-Za-z_]{3,}", snippet.lower())) - {"self", "return", "the", "and"})


def anchor_hash(index: RepoIndex, symbol: str) -> str | None:
    fn = _find_fn(index, symbol)
    if fn is None:
        return None
    src = ast.get_source_segment(index.files[fn.file].text, fn.node) or ""
    return hashlib.sha256(re.sub(r"\s+", " ", src).encode()).hexdigest()[:16]


def _find_fn(index: RepoIndex, symbol: str):  # type: ignore[no-untyped-def]
    for q, fn in index.functions.items():
        if fn.short == symbol or q.endswith("." + symbol):
            return fn
    return None


class MemoryStore:
    """Decision memory backed by ``<home>/decisions.jsonl``; audit events in ``audit.jsonl``."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.ledger = Ledger(home / "decisions.jsonl")
        self.audit = AuditLog(home / "audit.jsonl")

    # ------------------------------------------------------------ state
    def all_versions(self) -> list[Decision]:
        out = []
        for r in self.ledger.records():
            body = {k: v for k, v in r.items() if k not in {"prev_hash", "chain_hash", "recorded_at"}}
            out.append(Decision.model_validate(body))
        return out

    def current(self) -> dict[str, Decision]:
        latest: dict[str, Decision] = {}
        for d in self.all_versions():
            latest[d.decision_id] = d
        today = date.today()
        for d in latest.values():
            if d.status == "active" and d.valid_until and d.valid_until < today:
                d.status, d.status_reason = "expired", f"valid_until {d.valid_until} has passed"
        return latest

    def get(self, decision_id: str) -> Decision:
        cur = self.current()
        if decision_id not in cur:
            raise KeyError(f"unknown decision {decision_id}")
        return cur[decision_id]

    def _write(self, d: Decision, event: str, actor: str) -> Decision:
        self.ledger.append(d.model_dump(mode="json"))
        self.audit.event(event, decision_id=d.decision_id, version=d.version, actor=actor, status=d.status, disposition=d.disposition)
        return d

    # ------------------------------------------------------------ commands
    def record(self, finding: Finding, *, disposition: Disposition, rationale: str, author: str, assumptions: list[Assumption] | None = None,
               evidence: list[EvidenceRef] | None = None, valid_days: int | None = 90, repo: str = "", index: RepoIndex | None = None,
               fix: FixRecord | None = None, decision_id: str | None = None, max_validity_days: int = 90) -> Decision:
        if valid_days is not None and valid_days > max_validity_days:
            raise ValueError(f"validity {valid_days}d exceeds policy maximum {max_validity_days}d")
        evidence = list(evidence or [])
        if index is not None and finding.location.symbol:
            evidence.append(EvidenceRef(type="file_ref", value=f"{finding.location.file}:{finding.location.start_line}",
                                        anchor={"file": finding.location.file, "symbol": finding.location.symbol},
                                        content_hash=anchor_hash(index, finding.location.symbol)))
        needs_approval = disposition in {"accepted_risk", "mitigated_by_control"} and finding.severity.level in {"critical", "high"}
        d = Decision(
            decision_id=decision_id or f"D-{uuid.uuid4().hex[:6]}", finding_fingerprint=finding.fingerprint, finding_id=finding.id,
            pattern={"rule_family": finding.rule_family, "cwe": finding.cwe, "sink_api": finding.sink_api, "tokens": tokens(finding.snippet)},
            disposition=disposition, rationale=rationale, evidence=evidence, assumptions=assumptions or [],
            scope=DecisionScope(repos=[repo] if repo else [], path_globs=[finding.location.file.rsplit("/", 1)[0] + "/**" if "/" in finding.location.file else "**"]),
            valid_until=date.today() + timedelta(days=valid_days) if valid_days else None, severity_at_decision=finding.severity.level,
            author=author, status="pending_approval" if needs_approval else "active", fix=fix,
            status_reason="four-eyes: high/critical exception needs a second approver" if needs_approval else None,
        )
        return self._write(d, "decision.recorded", author)

    def approve(self, decision_id: str, approver: str) -> Decision:
        d = self.get(decision_id)
        if approver == d.author:
            self.audit.event("decision.self_approval_rejected", decision_id=decision_id, actor=approver)
            raise PermissionError("four-eyes rule: the author cannot approve their own decision")
        new = d.model_copy(update={"version": d.version + 1, "approver": approver, "status": "active", "status_reason": f"approved by {approver}"})
        return self._write(new, "decision.approved", approver)

    def set_status(self, decision_id: str, status: str, reason: str, actor: str) -> Decision:
        d = self.get(decision_id)
        new = d.model_copy(update={"version": d.version + 1, "status": status, "status_reason": reason})
        return self._write(new, f"decision.{status}", actor)

    def confirm_reuse(self, decision_id: str, finding: Finding, engineer: str, comment: str, applicability: str) -> Decision:
        """An engineer confirms an earlier decision applies to a new finding. Writes a NEW linked decision."""
        if not applicability.startswith("likely_applicable"):
            self.audit.event("decision.reuse_rejected", decision_id=decision_id, actor=engineer, applicability=applicability)
            raise PermissionError(f"cannot reuse: applicability is {applicability}; record a new decision after review")
        if not comment.strip():
            raise ValueError("confirmation needs a comment")
        orig = self.get(decision_id)
        d = orig.model_copy(update={
            "decision_id": f"D-{uuid.uuid4().hex[:6]}", "version": 1, "links_to": orig.decision_id, "finding_fingerprint": finding.fingerprint,
            "finding_id": finding.id, "comments": [comment], "author": engineer, "approver": None, "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "pattern": {**orig.pattern, "tokens": tokens(finding.snippet)}, "status": "active", "status_reason": f"reuse of {orig.decision_id} confirmed by {engineer}",
        })
        return self._write(d, "decision.reuse_confirmed", engineer)

    # ------------------------------------------------------------ precedents (CSV)
    def import_csv(self, path: Path) -> tuple[int, list[str]]:
        """Import historical findings as precedents. Returns (accepted, rejection reasons)."""
        accepted, rejected = 0, []
        existing = {d.source_record for d in self.current().values()}
        with path.open(encoding="utf-8", newline="") as handle:
            for n, row in enumerate(csv.DictReader(handle), start=2):
                try:
                    p = PrecedentRow.model_validate(row)
                except ValidationError as exc:
                    reasons = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
                    rejected.append(f"line {n} ({row.get('record_id', '?')}): {reasons}")
                    self.audit.event("precedent.rejected", line=n, record_id=row.get("record_id"), reasons=reasons)
                    continue
                if p.record_id in existing:
                    continue
                disposition: Disposition = {"true_positive": "fixed" if p.verification_status == "verified" else "true_positive_fix_required",
                                            "false_positive": "false_positive", "needs_context": "needs_context", "non_actionable": "not_applicable"}[p.disposition]
                d = Decision(
                    decision_id=p.record_id, kind="precedent", disposition=disposition, rationale=p.evidence_summary,
                    pattern={"rule_family": CATEGORY_FAMILY.get(p.category.lower()), "cwe": None if p.cwe == "none" else p.cwe, "category": p.category},
                    scope=DecisionScope(system=p.system_alias), author=f"import:{path.name}", severity_at_decision=p.severity,
                    fix=FixRecord(summary=p.recommendation_summary, verified=p.verification_status == "verified", outcome=p.verification_status),
                    source_record=p.record_id, verification_status=p.verification_status,
                )
                self._write(d, "precedent.imported", f"import:{path.name}")
                accepted += 1
        return accepted, rejected

    # ------------------------------------------------------------ matching
    def annotate(self, findings: list[Finding], index: RepoIndex, repo: str, suspended: dict[str, str] | None = None) -> dict[str, str]:
        """Attach memory matches and precedents. Returns valid approved exceptions {fingerprint: decision_id}.

        ``suspended`` = decisions this scan found drifted ({id: reason}); they are treated as suspended
        for this result even when the suspension is not persisted (e.g. an unmerged pull request).
        """
        current = self.current()
        for decision_id, reason in (suspended or {}).items():
            if decision_id in current:
                current[decision_id] = current[decision_id].model_copy(update={"status": "suspended", "status_reason": reason})
        exceptions: dict[str, str] = {}
        for f in findings:
            for d in current.values():
                if d.kind == "precedent":
                    if self._precedent_matches(d, f):
                        f.precedents.append(Precedent(
                            source="csv", id=d.decision_id, system=d.scope.system or "?", disposition=d.disposition, summary=d.rationale,
                            fix_summary=d.fix.summary if d.fix else None, verified=bool(d.fix and d.fix.verified), applicable=False,
                            note=f"Different system ({d.scope.system}): shown as context, never applied" + ("" if d.fix and d.fix.verified else "; unconfirmed (pending engineer confirmation)"),
                        ))
                    continue
                if d.status == "superseded":
                    continue
                sim, reasons = self._similarity(d, f)
                if sim < 0.5:
                    continue
                exact = d.finding_fingerprint == f.fingerprint
                has_exact = any(o.kind == "decision" and o.status in {"active", "suspended"} and o.finding_fingerprint == f.fingerprint
                                and o.decision_id != d.decision_id for o in current.values())
                if not exact and (has_exact or d.disposition == "fixed"):
                    # a more specific decision exists, or this is fix memory: show it as a precedent only
                    if d.fix and d.disposition == "fixed":
                        f.precedents.append(Precedent(source="decision", id=d.decision_id, system=repo or "this repository", disposition="fixed",
                                                      summary=d.rationale, fix_summary=d.fix.summary, verified=d.fix.verified, applicable=False,
                                                      note="How this repository fixed the same pattern before" + (" (verified by test)" if d.fix.verified else "")))
                    continue
                verdict, why = self._applicability(d, f, index, repo, current)
                f.memory_matches.append(MemoryMatch(decision_id=d.decision_id, applicability=verdict, similarity=round(sim, 2),
                                                    reasons=reasons + why, disposition=d.disposition, rationale=d.rationale))
                if d.fix and d.disposition == "fixed":
                    f.precedents.append(Precedent(source="decision", id=d.decision_id, system=repo or "this repository", disposition="fixed",
                                                  summary=d.rationale, fix_summary=d.fix.summary, verified=d.fix.verified, applicable=False,
                                                  note="How this repository fixed the same pattern before" + (" (verified by test)" if d.fix.verified else "")))
                if (d.disposition == "accepted_risk" and verdict == "likely_applicable" and d.finding_fingerprint == f.fingerprint
                        and d.approver and d.approver != d.author):
                    exceptions[f.fingerprint] = d.decision_id
            f.memory_matches.sort(key=lambda m: -m.similarity)
        return exceptions

    @staticmethod
    def _precedent_matches(d: Decision, f: Finding) -> bool:
        if d.pattern.get("cwe"):
            return d.pattern["cwe"] == f.cwe
        return d.pattern.get("rule_family") == f.rule_family

    @staticmethod
    def _similarity(d: Decision, f: Finding) -> tuple[float, list[str]]:
        if d.pattern.get("rule_family") != f.rule_family and d.pattern.get("cwe") != f.cwe:
            return 0.0, []
        score, reasons = 0.4, [f"same rule family/CWE ({f.rule_family}, {f.cwe})"]
        if d.finding_fingerprint == f.fingerprint:
            return 1.0, ["same finding fingerprint (identical code)"]
        if d.pattern.get("sink_api") and d.pattern.get("sink_api") == f.sink_api:
            score += 0.2
            reasons.append(f"same sink API ({f.sink_api})")
        a, b = set(d.pattern.get("tokens", [])), set(tokens(f.snippet))
        jac = len(a & b) / len(a | b) if a | b else 0.0
        score += 0.4 * jac
        reasons.append(f"code-skeleton token similarity {jac:.2f}")
        return score, reasons

    def _applicability(self, d: Decision, f: Finding, index: RepoIndex, repo: str, current: dict[str, Decision]) -> tuple[str, list[str]]:
        if d.status == "suspended":
            return "needs_review_drift", [f"decision suspended: {d.status_reason}"]
        if d.status == "expired":
            return "needs_review_expired", [d.status_reason or "validity expired"]
        if d.status == "pending_approval":
            return "needs_review_conflict", ["decision still awaits a second approver (four-eyes)"]
        if d.scope.repos and repo and repo not in d.scope.repos:
            return "needs_review_out_of_scope", [f"decision scoped to {d.scope.repos}, finding is in {repo}"]
        if d.scope.path_globs and not any(fnmatch.fnmatch(f.location.file, g) for g in d.scope.path_globs):
            return "needs_review_out_of_scope", [f"file {f.location.file} outside decision path scope {d.scope.path_globs}"]
        for a in d.assumptions:
            ok, detail = check_assumption(a, index, f if d.finding_fingerprint != f.fingerprint else None)
            if ok is False:
                return "needs_review_conflict", [f"assumption failed: {a.description} ({detail})"]
        sev_rank = ["info", "low", "medium", "high", "critical"]
        if d.severity_at_decision in sev_rank and sev_rank.index(f.severity.level) > sev_rank.index(d.severity_at_decision):
            return "needs_review_conflict", [f"severity rose from {d.severity_at_decision} to {f.severity.level}"]
        others = [o for o in current.values() if o.kind == "decision" and o.decision_id != d.decision_id and o.status == "active"
                  and o.finding_fingerprint == f.fingerprint and o.disposition != d.disposition and o.links_to != d.decision_id]
        if others:
            return "needs_review_conflict", [f"conflicts with {others[0].decision_id} ({others[0].disposition})"]
        for ev in d.evidence:
            if ev.anchor and ev.content_hash:
                now = anchor_hash(index, ev.anchor["symbol"])
                if now is None:
                    return "needs_review_conflict", [f"evidence anchor {ev.anchor['symbol']} no longer exists"]
                if now != ev.content_hash:
                    return "likely_applicable_evidence_changed", [f"evidence anchor {ev.anchor['symbol']} changed; assumptions re-checked and hold"]
        return "likely_applicable", ["assumptions re-checked and hold; engineer confirmation still required"]

    # ------------------------------------------------------------ drift
    def drift(self, index: RepoIndex, changed_functions: set[str], actor: str = "ripple", persist: bool = False) -> list[InvalidatedDecision]:
        """Re-check active decisions whose evidence the change touched; suspend on failure.

        ``persist=False`` (pull-request scans) reports the suspension in the result without writing it;
        ``persist=True`` (main branch / merge) appends the suspension to the ledger.
        """
        out: list[InvalidatedDecision] = []
        changed_short = {index.functions[q].short for q in changed_functions if q in index.functions}
        for d in list(self.current().values()):
            if d.kind != "decision" or d.status != "active":
                continue
            anchors = [ev for ev in d.evidence if ev.anchor]
            touched = []
            for ev in anchors:
                sym = ev.anchor["symbol"]  # type: ignore[index]
                fn = _find_fn(index, sym)
                now = anchor_hash(index, sym)
                new_callers = {index.functions[c].short for c in index.callers.get(fn.qualname, set())} & changed_short if fn else set()
                if now != ev.content_hash or new_callers or sym in changed_short:
                    touched.append((sym, now, new_callers))
            if not touched:
                continue
            sym = touched[0][0]
            failing = None
            for a in d.assumptions:
                ok, detail = check_assumption(a, index, None)
                if ok is False or (ok is None and touched[0][1] is None):
                    failing = f"{a.description}: {detail}"
                    break
            if failing:
                if persist:
                    self.set_status(d.decision_id, "suspended", f"decision drift: change touched {sym}; {failing}", actor)
                out.append(InvalidatedDecision(decision_id=d.decision_id, anchor=sym, effect="suspended", failing_assumption=failing,
                                               detail=f"{d.decision_id} ({d.disposition}) suspended: the change broke what it relied on; finding back in the review queue"))
            else:
                out.append(InvalidatedDecision(decision_id=d.decision_id, anchor=sym, effect="rechecked_ok",
                                               detail=f"evidence for {d.decision_id} changed; assumptions re-checked ✔ (stays active)"))
        return out

    def review_queue(self) -> list[Decision]:
        return [d for d in self.current().values() if d.kind == "decision" and d.status in {"suspended", "expired", "pending_approval"}]


# ---------------------------------------------------------------- assumption checks
def check_assumption(a: Assumption, index: RepoIndex, finding: Finding | None) -> tuple[bool | None, str]:
    """Re-run one assumption on the current code. ``finding`` = re-target the check at a different (similar) finding."""
    kind = a.check.get("type")
    p = a.check.get("params", {})
    if kind == "only_called_via":
        target = finding.location.symbol if finding and finding.location.symbol else p["function"]
        fn = _find_fn(index, target)
        if fn is None:
            return None, f"{target} not found"
        callers = {index.functions[c].short for c in index.callers.get(fn.qualname, set())}
        extra = callers - set(p["callers"])
        return (not extra), (f"new caller(s): {', '.join(sorted(extra))}" if extra else f"callers = {sorted(callers)}")
    if kind == "value_from_allowlist":
        if finding is not None:
            ok = any(x.startswith("value_from_allowlist") for x in finding.actionability.assumptions)
            return ok, ("interpolated value comes from a fixed allow-list" if ok else "interpolated value is NOT from a fixed allow-list (comes from the request)")
        from .scanners.python_rules import _allowlisted

        fn = _find_fn(index, p["function"])
        if fn is None:
            return None, f"{p['function']} not found"
        ok = p["variable"] in _allowlisted(fn, index.files[fn.file])
        return ok, f"{p['variable']} {'is' if ok else 'is no longer'} selected from a fixed mapping"
    if kind == "no_network_io":
        fn = _find_fn(index, finding.location.symbol if finding and finding.location.symbol else p["function"])
        if fn is None:
            return None, "function not found"
        io = [c.full for c in fn.calls if c.full.startswith(HTTP_PREFIXES)]
        return (not io), (f"now performs network I/O via {io[0]}" if io else "no network I/O")
    if kind == "route_has_auth":
        route = next((r for r in index.routes if r.key == p["route"]), None)
        if route is None:
            return None, f"route {p['route']} not found"
        return route.requires_auth, f"auth={route.auth_level}"
    return None, "manual assumption: needs human confirmation"


# ---------------------------------------------------------------- reusable schema + reviewable export
SCHEMA_ID = "https://ripple.local/schemas/decision-record.schema.json"


def decision_schema() -> dict[str, Any]:
    """JSON Schema (2020-12) of one decision record, generated from the model the module validates with."""
    s = Decision.model_json_schema(mode="serialization")
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": SCHEMA_ID,
            "title": "Ripple decision record",
            "description": ("One version of an engineering decision about a finding (or an imported precedent). Records are "
                            "append-only in decisions.jsonl; each stored line also carries prev_hash, chain_hash and recorded_at "
                            "from the ledger. A decision never changes a status or suppresses a finding."),
            **{k: v for k, v in s.items() if k != "title"}}


def _md(text: Any) -> str:
    return str(text if text is not None else "-").replace("|", "\\|").replace("\n", " ")


def export_markdown(store: MemoryStore, today: date | None = None) -> str:
    """A reviewable view of the decision memory: who decided what, who approved, when it expires, and why it still holds."""
    today = today or date.today()
    cur = store.current()
    decisions = [d for d in cur.values() if d.kind == "decision"]
    precedents = [d for d in cur.values() if d.kind == "precedent"]
    history: dict[str, list[Decision]] = {}
    for d in store.all_versions():
        history.setdefault(d.decision_id, []).append(d)
    ok1, msg1 = store.ledger.verify()
    ok2, msg2 = store.audit.verify()
    queue = store.review_queue()

    out = ["# Decision memory", "",
           f"Exported {today.isoformat()} from `{store.home.name}/decisions.jsonl`. Schema: `code/schemas/decision-record.schema.json`.", "",
           f"- Integrity: decisions {'✅' if ok1 else '❌'} {msg1}; audit {'✅' if ok2 else '❌'} {msg2}",
           f"- {len(decisions)} decision(s), {len(precedents)} precedent(s) from other systems (context only, never applied)",
           f"- {len(queue)} decision(s) need human review", ""]
    if queue:
        out += ["## Needs review", "", "| Decision | Status | Reason |", "|---|---|---|"]
        out += [f"| {d.decision_id} | {d.status} | {_md(d.status_reason)} |" for d in queue]
        out.append("")
    out += ["## Decisions", "", "| Decision | Disposition | Status | Finding | Author → approver | Valid until | Checks |",
            "|---|---|---|---|---|---|---|"]
    for d in decisions:
        where = d.pattern.get("rule_family") or d.finding_id or "-"
        days = f" ({(d.valid_until - today).days} d left)" if d.valid_until and d.valid_until >= today else ""
        auto = sum(1 for a in d.assumptions if a.check.get("type") != "manual")
        out.append(f"| {d.decision_id} | {d.disposition} | {d.status} | {_md(where)} | {_md(d.author)} → {_md(d.approver)} | "
                   f"{d.valid_until or '-'}{days} | {auto} automatic / {len(d.assumptions) - auto} manual |")
    for d in decisions:
        out += ["", f"### {d.decision_id}: {d.disposition.replace('_', ' ')} ({d.status})", "",
                f"- **Why:** {_md(d.rationale)}"]
        if d.status_reason:
            out.append(f"- **Status reason:** {_md(d.status_reason)}")
        if d.links_to:
            out.append(f"- **Reuses:** {d.links_to}")
        sc = d.scope
        out.append(f"- **Scope:** repos {', '.join(sc.repos) or 'any'}; paths {', '.join(sc.path_globs)}"
                   + (f"; severity at decision {d.severity_at_decision}" if d.severity_at_decision else ""))
        for a in d.assumptions:
            how = "a person confirms it" if a.check.get("type") == "manual" else "machine-checked on every scan"
            out.append(f"- **Assumption {a.id}** (`{a.check.get('type')}`, {how}): {_md(a.description)}")
        for e in d.evidence:
            out.append(f"- **Evidence** ({e.type}): `{_md(e.value)}`" + (f" hash {e.content_hash}" if e.content_hash else ""))
        if d.fix:
            out.append(f"- **Fix memory:** {_md(d.fix.summary)} · verified: {'yes' if d.fix.verified else 'no'}"
                       + (f" · {_md(d.fix.outcome)}" if d.fix.outcome else ""))
        versions = history.get(d.decision_id, [])
        if len(versions) > 1:
            out.append("- **History:** " + " → ".join(f"v{v.version} {v.status}" for v in versions))
    if precedents:
        out += ["", "## Precedents from other systems", "", "| Record | System | Pattern | Disposition | Verification |", "|---|---|---|---|---|"]
        out += [f"| {_md(p.source_record or p.decision_id)} | {_md(p.scope.system)} | {_md(p.pattern.get('rule_family') or p.pattern.get('cwe'))} | "
                f"{p.disposition} | {_md(p.verification_status)} |" for p in precedents]
    return "\n".join(out) + "\n"
