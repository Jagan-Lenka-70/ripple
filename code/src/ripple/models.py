"""Shared data contracts for Ripple.

Every module codes against these models. The CLI, the API, the web UI and the
reports all serialise the same objects, so a field added here is visible
everywhere.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class ChangeStatus(StrEnum):
    """The seven statuses of the problem statement (core requirement 5).

    ``likely_non_actionable`` is stored separately in ``Actionability`` so that a
    finding can be, for example, "introduced" *and* "test fixture" without a
    contradiction. ``Finding.status_label`` combines the two for display.
    """

    INTRODUCED = "newly_introduced"
    MODIFIED = "modified"
    EXPOSED = "exposed_by_change"
    PRE_EXISTING_RELEVANT = "pre_existing_relevant"
    PRE_EXISTING_UNRELATED = "pre_existing_unrelated"
    RESOLVED = "resolved"
    BASELINE = "baseline"  # full-repository mode: no change to compare against


CHANGE_RELATED = {ChangeStatus.INTRODUCED, ChangeStatus.MODIFIED, ChangeStatus.EXPOSED}


class Location(BaseModel):
    file: str
    start_line: int
    end_line: int
    symbol: str | None = None


class EvidenceItem(BaseModel):
    kind: Literal[
        "code", "dataflow", "auth", "config", "iac", "dependency", "sanitizer", "test", "doc", "pack", "scanner"
    ]
    file: str | None = None
    line: int | None = None
    detail: str
    code: str | None = None


class ConfidenceFactor(BaseModel):
    name: str
    delta: float
    evidence: str


class Confidence(BaseModel):
    score: float
    level: Literal["low", "medium", "high"]
    factors: list[ConfidenceFactor] = Field(default_factory=list)


class Severity(BaseModel):
    level: Literal["critical", "high", "medium", "low", "info"]
    cvss_vector: str | None = None
    cvss_score: float | None = None
    rationale: list[str] = Field(default_factory=list)


class Exploitability(BaseModel):
    reachable: bool | None = None
    entry_points: list[str] = Field(default_factory=list)
    authenticated: bool | None = None
    user_controlled_input: bool | None = None
    mitigated: bool = False
    attack_path: list[str] = Field(default_factory=list)

    def rank(self) -> int:
        """Ordinal used to compare base vs head ("exposed by the change")."""
        score = 0
        if self.reachable:
            score += 1
        if self.reachable and self.authenticated is False:
            score += 2
        if self.user_controlled_input:
            score += 1
        if not self.mitigated:
            score += 2
        return score


class Actionability(BaseModel):
    verdict: Literal["actionable", "likely_non_actionable", "needs_context"] = "actionable"
    reasons: list[str] = Field(default_factory=list)
    confirmation_question: str | None = None
    assumptions: list[str] = Field(default_factory=list)


class Cause(BaseModel):
    """The changed line that created the risk. PR comments anchor here."""

    file: str
    line: int
    hunk_id: str
    fact: str


class Precedent(BaseModel):
    source: Literal["decision", "csv"]
    id: str
    system: str
    disposition: str
    summary: str
    fix_summary: str | None = None
    verified: bool = False
    applicable: bool = False
    note: str


class MemoryMatch(BaseModel):
    decision_id: str
    applicability: str
    similarity: float
    reasons: list[str] = Field(default_factory=list)
    disposition: str
    rationale: str


class Verification(BaseModel):
    verdict: Literal["VERIFIED", "PARTIAL", "FAILED"]
    finding_gone: bool
    new_findings: int
    tests_passed: int | None = None
    tests_failed: int | None = None
    coverage_percent: float | None = None
    regression_test_failed_before: bool | None = None
    regression_test_passed_after: bool | None = None
    regression_test: str | None = None
    notes: list[str] = Field(default_factory=list)


class Remediation(BaseModel):
    summary: str
    standard_ref: str | None = None  # the clause of the repository's own secure coding standard, when one is found
    verify_step: str | None = None  # outcome a reviewer can observe once the fix is in
    patch: str | None = None
    verification: Verification | None = None


class Finding(BaseModel):
    id: str
    fingerprint: str
    loose_key: str
    rule_id: str
    rule_family: str
    tools: list[str]
    origin: Literal["builtin", "imported_sarif", "llm"] = "builtin"
    vuln_type: str
    cwe: str | None = None
    owasp_2025: str | None = None
    compliance: list[str] = Field(default_factory=list)
    location: Location
    snippet: str
    message: str
    impact: str | None = None  # what a caller gains; the subject comes from the finding's reachability
    severity: Severity
    confidence: Confidence
    exploitability: Exploitability = Field(default_factory=Exploitability)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    context_used: list[str] = Field(default_factory=list)
    change_status: ChangeStatus = ChangeStatus.BASELINE
    change_rationale: str | None = None
    caused_by: list[Cause] = Field(default_factory=list)
    actionability: Actionability = Field(default_factory=Actionability)
    disposition: Literal["true_positive", "false_positive", "needs_context", "non_actionable"] = "true_positive"
    remediation: Remediation
    precedents: list[Precedent] = Field(default_factory=list)
    memory_matches: list[MemoryMatch] = Field(default_factory=list)
    priority: Literal["P0", "P1", "P2", "P3"] = "P3"
    risk_score: float = 0.0
    sla_due: date | None = None
    provenance: dict[str, Any] = Field(default_factory=lambda: {"ai_assisted": None, "used_in_scoring": False})
    sink_api: str | None = None
    tainted_params: list[str] = Field(default_factory=list)

    @property
    def status_label(self) -> str:
        if self.actionability.verdict == "likely_non_actionable" and self.change_status != ChangeStatus.RESOLVED:
            return f"{self.change_status.value} · likely_non_actionable"
        return self.change_status.value


class ContextItem(BaseModel):
    id: str
    kind: Literal[
        "changed_hunk", "enclosing_fn", "caller", "callee", "auth", "sibling_route", "api_contract",
        "config", "dependency", "test", "requirement_doc", "iac", "guard_dependents", "decision_anchor",
    ]
    file: str
    start_line: int
    end_line: int
    symbol: str | None = None
    trigger: str
    rationale: str
    depth: int = 0
    loc: int = 0
    used_by_findings: list[str] = Field(default_factory=list)


class PrunedItem(BaseModel):
    file: str
    symbol: str | None = None
    reason: str


class AttackSurface(BaseModel):
    routes_added: list[str] = Field(default_factory=list)
    routes_removed: list[str] = Field(default_factory=list)
    auth_changes: list[str] = Field(default_factory=list)
    contract_changes: list[str] = Field(default_factory=list)
    newly_reachable_sinks: list[str] = Field(default_factory=list)
    exposure_changes: list[str] = Field(default_factory=list)
    dependency_changes: list[str] = Field(default_factory=list)
    verdict: str = "No attack-surface change."


class InvalidatedDecision(BaseModel):
    decision_id: str
    anchor: str
    effect: Literal["suspended", "rechecked_ok"]
    failing_assumption: str | None = None
    detail: str


class Coverage(BaseModel):
    by_language: dict[str, dict[str, int]] = Field(default_factory=dict)
    files_total: int = 0
    files_analysed: int = 0
    routes: int = 0
    routes_with_auth: int = 0
    edges_resolved: int = 0
    edges_unresolved: int = 0
    packs_matched: list[str] = Field(default_factory=list)
    rules_run: list[str] = Field(default_factory=list)
    scanners: dict[str, str] = Field(default_factory=dict)
    scanner_errors: list[str] = Field(default_factory=list)
    skipped_files: list[str] = Field(default_factory=list)
    # source files and dependency manifests in scope that no rule can read: never counted as analysed
    not_analysed: dict[str, int] = Field(default_factory=dict)
    not_analysed_files: list[str] = Field(default_factory=list)
    unknown_decorators: list[str] = Field(default_factory=list)
    model_review: str = "not run (LLM_PROVIDER=none)"


class GateResult(BaseModel):
    verdict: Literal["PASS", "WARN", "BLOCK"]
    mode: Literal["observe", "warn", "block"]
    would_block: bool = False
    blocking: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return {"PASS": 0, "WARN": 0, "BLOCK": 1}[self.verdict]


class ContextStats(BaseModel):
    files_total: int = 0
    files_in_scope: int = 0
    loc_total: int = 0
    loc_in_scope: int = 0
    items: int = 0
    pruned: int = 0
    planning_ms: float = 0.0
    scope_mode: Literal["changed", "adaptive", "full"] = "adaptive"
    escalations: list[str] = Field(default_factory=list)


class ScanResult(BaseModel):
    scan_id: str
    mode: Literal["full", "diff"]
    repo: str
    revision: str | None = None
    patch: str | None = None
    started_at: str
    duration_ms: float
    findings: list[Finding]
    coverage: Coverage
    gate: GateResult | None = None
    # diff mode only
    attack_surface: AttackSurface | None = None
    context_items: list[ContextItem] = Field(default_factory=list)
    pruned: list[PrunedItem] = Field(default_factory=list)
    context_stats: ContextStats | None = None
    invalidated_decisions: list[InvalidatedDecision] = Field(default_factory=list)
    changed_files: list[str] = Field(default_factory=list)

    def by_status(self, status: ChangeStatus) -> list[Finding]:
        return [f for f in self.findings if f.change_status == status]
