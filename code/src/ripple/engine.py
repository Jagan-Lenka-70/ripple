"""Scan orchestration for both modes.

Full mode: index the whole revision, run every scanner, validate, score,
attach memory, gate. The result is also the baseline for diff mode.

Diff mode: index base and head, plan context from the changed lines, run the
scanners ONLY on the selected scope of both revisions, classify into the seven
statuses, take unrelated findings from the cached baseline (not rescanned),
check decision drift, attach memory, gate.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .classify import attack_surface, classify
from .context import plan_context
from .correlate import correlate
from .diffmode import Diff, apply_diff, parse_diff, workdir
from .catalog import CATALOG
from .index import NO_RULES, RepoIndex
from .memory import MemoryStore
from .models import Coverage, Finding, ScanResult
from .packs import load_packs
from .policy import evaluate, load_policy
from .scanners.api_rules import scan_authorization, scan_routes
from .scanners.external import import_sarif, run_bandit
from .scanners.iac_rules import scan_iac
from .scanners.pattern_rules import route_counts, scan_patterns
from .scanners.python_rules import scan_python
from .scanners.sca import scan_dependencies
from .scoring import score
from .standards import clauses
from .validate import validate

RULE_GROUPS = ["python-ast (sqli, cmdi, eval, deserialization, path, outbound-destination, logging, secrets, crypto, tls, debug)",
               "javascript, typescript, java (statement rules; routes, guards, request input, callers one call deep by name), go, c# (statement rules only)",
               "routes (authentication vs siblings + requirements, probes)", "iac (terraform, dockerfile, compose)", "sca (lock-file inventory + offline advisories)"]


@dataclass
class ScanOptions:
    org_pack: str | None = None
    policy_path: str | None = None
    sarif: list[Path] = field(default_factory=list)
    memory_home: Path | None = None
    scope: str = "adaptive"
    use_bandit: bool = True
    persist_drift: bool = False
    # Release gate: the whole build is checked, and every critical/high finding blocks promotion (legacy ones too)
    # unless a valid approved exception covers it. The PR gate blocks only what the change caused.
    release: bool = False
    repo_name: str | None = None
    provenance: dict[str, Any] | None = None


def ripple_home() -> Path:
    return Path(os.environ.get("RIPPLE_HOME", ".ripple"))


def _scan(index: RepoIndex, files: set[str] | None, opts: ScanOptions, errors: list[str], coverage: Coverage, include_sarif: bool) -> list[Finding]:
    findings = scan_python(index, files) + scan_routes(index, files) + scan_authorization(index, files) + scan_iac(index, files) + scan_patterns(index, files)
    manifests = {"pyproject.toml", "uv.lock", "poetry.lock", "requirements.txt", "pom.xml", "build.gradle", "build.gradle.kts",
                 "package.json", "package-lock.json", "Dockerfile"}
    if files is None or any(f.split("/")[-1] in manifests for f in files):
        findings += scan_dependencies(index)
        coverage.skipped_files = list(dict.fromkeys([*coverage.skipped_files, *index.skipped]))   # manifests the dependency check could not read fully
    if opts.use_bandit:
        bandit, status = run_bandit(index, files, errors)
        coverage.scanners["bandit"] = status
        findings += bandit
    if include_sarif:
        for path in opts.sarif:
            imported = import_sarif(path, index, errors)
            outside = 0
            if files is not None:
                kept = [f for f in imported if f.location.file in files]
                outside, imported = len(imported) - len(kept), kept
            # Never drop another tool's results silently: say how many fell outside the files Ripple analysed.
            coverage.scanners[f"sarif:{path.name}"] = f"{len(imported)} result(s) imported" + (
                f"; {outside} outside Ripple's selected analysis scope, not shown" if outside else "")
            findings += imported
    findings = correlate(findings)
    validate(findings, index)
    standard = clauses(index)
    for f in findings:
        f.remediation.standard_ref = f.remediation.standard_ref or standard.get(CATALOG[f.rule_family].standard_topic)
    if opts.provenance:
        for f in findings:
            f.provenance = {**opts.provenance, "used_in_scoring": False}
    return findings


def _coverage(index: RepoIndex, analysed: set[str] | None) -> Coverage:
    cov = Coverage()
    for info in index.files.values():
        lang = cov.by_language.setdefault(info.language, {"files": 0, "loc": 0, "analysed": 0})
        lang["files"] += 1
        lang["loc"] += info.loc
        if analysed is not None and info.rel not in analysed:
            continue
        if info.language in NO_RULES:
            cov.not_analysed[info.language] = cov.not_analysed.get(info.language, 0) + 1
            cov.not_analysed_files.append(info.rel)
        else:
            lang["analysed"] += 1
    cov.files_total = len(index.files)
    cov.files_analysed = (len(index.files) if analysed is None else len(analysed)) - sum(cov.not_analysed.values())
    other, other_guarded = route_counts(index)          # Express-style and Spring routes, read by the statement rules
    cov.routes = len(index.routes) + other
    cov.routes_with_auth = sum(1 for r in index.routes if r.requires_auth) + other_guarded
    cov.edges_resolved, cov.edges_unresolved = index.edges_resolved, index.edges_unresolved
    cov.packs_matched = index.packs.matched + ([] if index.packs.explicit_auth else ["auth detection: name heuristics (no org pack auth_guards)"]) \
        + ([f"{len(index.packs.proposed)} proposed profile entr{'y' if len(index.packs.proposed) == 1 else 'ies'} not in effect ({', '.join(index.packs.proposed[:4])})"] if index.packs.proposed else [])
    cov.rules_run = RULE_GROUPS
    cov.skipped_files = list(index.skipped)
    cov.unknown_decorators = sorted(index.unknown_decorators)
    cov.scanners["ripple"] = "ran"
    return cov


def _finish(findings: list[Finding], policy: dict[str, Any], memory: MemoryStore | None, index: RepoIndex, repo: str,
            suspended: dict[str, str] | None = None) -> dict[str, str]:
    exceptions: dict[str, str] = {}
    for f in findings:
        score(f, policy)
    if memory is not None:
        exceptions = memory.annotate(findings, index, repo, suspended)
    findings.sort(key=lambda f: (-f.risk_score, f.location.file, f.location.start_line))
    return exceptions


def _supporting_context(findings: list[Finding]) -> None:
    """Where no context item is linked (a full scan, or a finding from the baseline), name what the verdict rests on:
    every place the evidence points to other than the finding's own line, and the path from the entry point."""
    for f in findings:
        if f.context_used:
            continue
        seen: list[str] = []
        for e in f.evidence:
            if e.file and (e.file, e.line) != (f.location.file, f.location.start_line):
                seen.append(f"{e.kind}: {e.file}{':' + str(e.line) if e.line else ''}")
        seen += [f"path: {step}" for step in f.exploitability.attack_path]
        f.context_used = list(dict.fromkeys(seen))


@functools.cache
def _rules_digest() -> str:
    """Hash of Ripple's own code and packs: a cached baseline is reused only when the rules that made it are unchanged."""
    h = hashlib.sha256()
    for path in sorted(Path(__file__).parent.rglob("*")):
        if path.suffix in {".py", ".yaml", ".json"}:
            h.update(path.read_bytes())
    return h.hexdigest()[:10]


def tree_hash(index: RepoIndex) -> str:
    h = hashlib.sha256()
    for rel in sorted(index.files):
        h.update(rel.encode())
        h.update(index.files[rel].text.encode())
    return h.hexdigest()[:20]


def full_scan(repo: Path, opts: ScanOptions | None = None) -> ScanResult:
    opts = opts or ScanOptions()
    t0 = time.perf_counter()
    started = datetime.now(UTC).isoformat(timespec="seconds")
    packs = load_packs(repo, opts.org_pack)
    policy = load_policy(opts.policy_path, repo)
    if opts.release:
        policy = {**policy, "block_on_baseline": True, "mode": "block", "_release": True}
    index = RepoIndex(repo, packs)
    errors: list[str] = []
    coverage = _coverage(index, None)
    findings = _scan(index, None, opts, errors, coverage, include_sarif=True)
    memory = MemoryStore(opts.memory_home) if opts.memory_home else None
    name = opts.repo_name or repo.resolve().name
    exceptions = _finish(findings, policy, memory, index, name)
    coverage.scanner_errors = errors
    _supporting_context(findings)
    gate = evaluate(findings, policy, full_mode=True, errors=errors, exceptions=exceptions, not_analysed=coverage.not_analysed)
    result = ScanResult(scan_id=f"S-{uuid.uuid4().hex[:8]}", mode="full", repo=name, revision=tree_hash(index), started_at=started,
                        duration_ms=round((time.perf_counter() - t0) * 1000, 1), findings=findings, coverage=coverage, gate=gate)
    if memory is not None:
        memory.audit.event("scan.full", scan_id=result.scan_id, repo=name, revision=result.revision, findings=len(findings), gate=gate.verdict, duration_ms=result.duration_ms)
    return result


def _baseline(base: RepoIndex, base_dir: Path, opts: ScanOptions) -> tuple[list[Finding], str]:
    """Full-repository baseline of the base revision, cached by tree hash (as CI would cache main)."""
    key = tree_hash(base)
    cache = ripple_home() / "cache" / f"baseline-{key}-{base.packs.digest}-{_rules_digest()}.json"
    if cache.is_file():
        data = json.loads(cache.read_text(encoding="utf-8"))
        return [Finding.model_validate(f) for f in data], f"cached baseline {key}"
    result = full_scan(base_dir, ScanOptions(org_pack=opts.org_pack, policy_path=opts.policy_path, use_bandit=opts.use_bandit))
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps([f.model_dump(mode="json") for f in result.findings]), encoding="utf-8")
    except OSError:
        pass
    return result.findings, f"baseline {key} computed now ({result.duration_ms} ms) and cached"


def diff_scan(base_dir: Path, *, patch_text: str | None = None, head_dir: Path | None = None, opts: ScanOptions | None = None, patch_name: str | None = None) -> ScanResult:
    """Diff mode. Give ``patch_text`` (applied to a temp copy) or an already materialised ``head_dir``."""
    opts = opts or ScanOptions()
    t0 = time.perf_counter()
    started = datetime.now(UTC).isoformat(timespec="seconds")
    if patch_text is None and head_dir is None:
        raise ValueError("diff mode needs a patch or a head revision")
    if patch_text is not None:
        diff: Diff = parse_diff(patch_text)
        if head_dir is None:
            head_dir = workdir() / "head"
            apply_diff(base_dir, diff, head_dir)
    else:
        import difflib

        diff = parse_diff(_tree_diff(base_dir, head_dir, difflib))  # type: ignore[arg-type]
    packs = load_packs(base_dir, opts.org_pack)
    policy = load_policy(opts.policy_path, base_dir)
    base = RepoIndex(base_dir, packs)
    head = RepoIndex(head_dir, packs)  # type: ignore[arg-type]
    memory = MemoryStore(opts.memory_home) if opts.memory_home else None
    anchors = []
    if memory is not None:
        for d in memory.current().values():
            for ev in d.evidence:
                if d.kind == "decision" and d.status == "active" and ev.anchor:
                    anchors.append((d.decision_id, ev.anchor["symbol"]))
    plan = plan_context(diff, base, head, opts.scope, anchors)
    scope_files = plan.scope_files | {p for p in diff.changed_files if p in head.files}
    errors: list[str] = []
    coverage = _coverage(head, scope_files)
    base_scope = {f for f in scope_files if f in base.files}
    base_findings = _scan(base, base_scope, opts, errors, Coverage(), include_sarif=False)
    head_findings = _scan(head, scope_files, opts, errors, coverage, include_sarif=True)
    baseline, baseline_note = _baseline(base, base_dir, opts)
    coverage.scanners["baseline"] = baseline_note
    findings = classify(base_findings, head_findings, baseline, diff, base, head, scope_files, plan.changed_functions)
    invalidated = memory.drift(head, plan.changed_functions, persist=opts.persist_drift) if memory else []
    suspended = {i.decision_id: i.detail for i in invalidated if i.effect == "suspended"}
    name = opts.repo_name or base_dir.resolve().name
    exceptions = _finish(findings, policy, memory, head, name, suspended)
    _link_context(findings, plan.items)
    coverage.scanner_errors = errors
    _supporting_context(findings)
    gate = evaluate(findings, policy, full_mode=False, errors=errors, exceptions=exceptions, not_analysed=coverage.not_analysed)
    surface = attack_surface(base, head, diff, findings)
    plan.stats.planning_ms = plan.stats.planning_ms
    result = ScanResult(
        scan_id=f"S-{uuid.uuid4().hex[:8]}", mode="diff", repo=name, revision=tree_hash(head), patch=patch_name, started_at=started,
        duration_ms=round((time.perf_counter() - t0) * 1000, 1), findings=findings, coverage=coverage, gate=gate, attack_surface=surface,
        context_items=plan.items, pruned=plan.pruned, context_stats=plan.stats, invalidated_decisions=invalidated, changed_files=diff.changed_files,
    )
    if memory is not None:
        memory.audit.event("scan.diff", scan_id=result.scan_id, repo=name, patch=patch_name, gate=gate.verdict,
                           change_related=sum(1 for f in findings if f.change_status.value in {"newly_introduced", "modified", "exposed_by_change"}),
                           context_files=plan.stats.files_in_scope, duration_ms=result.duration_ms)
    return result


def _link_context(findings: list[Finding], items: list[Any]) -> None:
    """Record which selected context items each finding's evidence relied on (proves context decided the verdict)."""
    for f in findings:
        refs = {(e.file, e.line) for e in f.evidence if e.file and e.line}
        refs.add((f.location.file, f.location.start_line))
        for item in items:
            if any(file == item.file and item.start_line <= (line or 0) <= item.end_line for file, line in refs):
                f.context_used.append(item.id)
                item.used_by_findings.append(f.id)


def _tree_diff(base: Path, head: Path, difflib: Any) -> str:
    out: list[str] = []
    b_files = {p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file() and ".git" not in p.parts}
    h_files = {p.relative_to(head).as_posix() for p in head.rglob("*") if p.is_file() and ".git" not in p.parts}
    for rel in sorted(b_files | h_files):
        try:
            a = (base / rel).read_text(encoding="utf-8").splitlines() if rel in b_files else []
            b = (head / rel).read_text(encoding="utf-8").splitlines() if rel in h_files else []
        except UnicodeDecodeError:
            continue
        if a != b:
            out.extend(difflib.unified_diff(a, b, f"a/{rel}" if a else "/dev/null", f"b/{rel}" if b else "/dev/null", lineterm=""))
    return "\n".join(out) + "\n"
