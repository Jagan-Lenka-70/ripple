"""Requirement walkthrough: each mandatory scenario of the problem statement, run on the bundled sample.

Every step calls the same engine the scans use and returns the checks it made, so one command
(``ripple walkthrough``) shows what was asked for, what ran and what
came back. Nothing here is recorded output: a check that fails is returned as failed.
"""

from __future__ import annotations

import difflib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import context
from .diffmode import apply_diff, copy_tree, parse_diff, workdir
from .engine import ScanOptions, _tree_diff, diff_scan, full_scan
from .models import CHANGE_RELATED, Finding, ScanResult
from .store import find_finding, save_scan

PKG = Path(__file__).resolve().parent
CODE = PKG.parents[1]

STEPS: list[dict[str, str]] = [
    {"id": "full", "title": "Scenario A: full-repository analysis",
     "asks": "Analyse the whole sample repository with its dependencies, configuration and infrastructure. Prioritise the findings and show the evidence and a remediation for each.",
     "refs": "Core requirements 1, 2, 4, 6, 8 · FAQ Q2, Q4, Q5, Q6 · Appendix"},
    {"id": "diff", "title": "Scenario B: diff-based analysis with context",
     "asks": "Start from the changed lines, read the unchanged code that decides the impact, say why each piece was read, and separate what the change caused from what was already there.",
     "refs": "Core requirements 3, 5 · FAQ Q3, Q4, Q5"},
    {"id": "fix", "title": "Remediation, proven",
     "asks": "Propose a fix and verify that it removes the vulnerability without breaking expected behaviour.",
     "refs": "Core requirement 6 · FAQ Q7"},
    {"id": "memory", "title": "Scenario C: an earlier engineering decision returns",
     "asks": "Keep reviewed decisions. When a similar pattern appears, raise the finding again, show the earlier decision, and require an engineer to confirm. Never suppress.",
     "refs": "Core requirement 10 · FAQ Q8, Q9"},
    {"id": "pipeline", "title": "End to end: submission to deployment",
     "asks": "Code submission, build-time scan, detection, developer feedback, remediation, successful deployment. Builds with critical or high findings are not promoted.",
     "refs": "Core requirements 9, 11, 12 · FAQ Q4, Q11"},
    {"id": "staged", "title": "Shift left: the staged change",
     "asks": "Give the developer the answer in their own workflow, before the change is committed.",
     "refs": "Core requirement 12 · theme: shift-left security"},
    {"id": "offline", "title": "Runs offline and treats all code alike",
     "asks": "Developer-written and AI-assisted code get the same analysis. The prototype works without internet access or a hosted model.",
     "refs": "Core requirement 7 · FAQ Q10, Q13, Q14"},
    {"id": "eval", "title": "Evaluation against the labelled sample",
     "asks": "Detected, expected and non-actionable findings for both scenarios, compared with two simpler approaches. Takes about 20 seconds.",
     "refs": "Submission requirement 17 · FAQ Q16"},
]


@dataclass
class Env:
    atlas: Path
    org: str | None
    home: Path
    patches: dict[str, Path]
    truth_path: Path

    @classmethod
    def default(cls, home: Path) -> Env:
        samples = Path(os.environ.get("RIPPLE_REPOS", CODE / "samples")).resolve()
        atlas = samples / "atlas"
        org = samples / "org-packs" / "atlas.yaml"
        patches = {p.name: p for d in (samples / "patches", atlas / "exercises") if d.is_dir() for p in d.glob("*.patch")}
        return cls(atlas=atlas, org=str(org) if org.is_file() else None, home=home, patches=patches, truth_path=CODE / "eval" / "ground_truth.yaml")

    @property
    def memory(self) -> Path:
        return self.home / "memory"

    def patch(self, name: str) -> str:
        return self.patches[name].read_text(encoding="utf-8")

    def truth(self) -> dict[str, Any]:
        return yaml.safe_load(self.truth_path.read_text(encoding="utf-8"))


def _check(label: str, ok: Any, detail: str = "", code: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"label": label, "ok": bool(ok), "detail": detail}
    if code:
        out["code"] = code
    return out


def _status(value: str) -> str:
    return value.replace("pre_existing", "pre-existing").replace("_", " ")


def _where(f: Finding) -> str:
    return f"{f.vuln_type} at {f.location.file}:{f.location.start_line}"


def _saved(env: Env, r: ScanResult, label: str) -> dict[str, str]:
    save_scan(env.home, r)
    return {"label": label, "scan_id": r.scan_id}


# ---------------------------------------------------------------- Scenario A
def step_full(env: Env) -> dict[str, Any]:
    from .evaluate import eval_full

    r = full_scan(env.atlas, ScanOptions(org_pack=env.org, memory_home=env.memory))
    cov = r.coverage
    layers = {"code": 0, "dependencies": 0, "configuration and infrastructure": 0}
    for f in r.findings:
        name = f.location.file
        if name.endswith((".toml", ".txt", ".lock", ".json", ".xml", ".gradle")) or f.rule_family.startswith("dependency"):
            layers["dependencies"] += 1
        elif name.endswith((".py", ".js", ".ts", ".java")):
            layers["code"] += 1
        else:
            layers["configuration and infrastructure"] += 1
    complete = [f for f in r.findings if f.vuln_type and f.severity.level and f.confidence.level and f.location.file and f.location.start_line
                and f.evidence and f.change_status and f.remediation.summary]
    top = sorted(r.findings, key=lambda f: -f.risk_score)[:3]
    explained = [f for f in r.findings if f.actionability.verdict == "likely_non_actionable"]
    asks = [f for f in r.findings if f.actionability.verdict == "needs_context"]
    labelled = eval_full(env.atlas, env.org, env.truth()["scenario_a"])
    first = top[0] if top else None
    checks = [
        _check("The complete repository was analysed", cov.files_total and cov.files_analysed == cov.files_total,
               f"{cov.files_analysed} of {cov.files_total} files: " + ", ".join(f"{v['files']} {k}" for k, v in sorted(cov.by_language.items(), key=lambda kv: -kv[1]["files"]))
               + f". {cov.routes} routes, {cov.routes_with_auth} with a guard."),
        _check("Dependencies, configuration and infrastructure are covered, not only code", all(layers.values()),
               "findings by layer: " + ", ".join(f"{k} {n}" for k, n in layers.items())),
        _check("Seeded weaknesses are found, with the correct verdict", labelled["detected"] == labelled["labels"] and labelled["verdict_correct"] == labelled["labels"],
               f"{labelled['detected']} of {labelled['labels']} labelled conditions detected, {labelled['verdict_correct']} with the correct verdict. Labels are ours (code/eval/ground_truth.yaml)."),
        _check("False alarms are explained, not hidden", labelled["traps_identified"] == labelled["traps"],
               f"{labelled['traps_identified']} of {labelled['traps']} false-alarm traps marked likely non-actionable with the reason; {len(explained)} findings in all carry that verdict. "
               f"{len(asks)} findings ask the engineer one question instead of guessing."),
        _check("Findings are prioritised by severity, confidence and exploitability",
               bool(top) and [f.id for f in r.findings] == [f.id for f in sorted(r.findings, key=lambda f: -f.risk_score)] and top[0].severity.cvss_score >= r.findings[-1].severity.cvss_score,
               "; ".join(f"{f.priority} {f.severity.level} (CVSS {f.severity.cvss_score}, confidence {f.confidence.level}): {_where(f)}" for f in top)),
        _check("Every finding has the required output", len(complete) == len(r.findings),
               f"{len(complete)} of {len(r.findings)} findings have type, severity, confidence, location, status, evidence and a recommended remediation."),
    ]
    if first:
        checks.append(_check("Evidence and remediation for the top finding", first.evidence and first.remediation.summary,
                             f"{_where(first)}. Remediation: {first.remediation.summary}",
                             "\n".join(f"- {e.kind}: {e.detail}" for e in first.evidence)))
    # Promotion policy: a build that still holds a critical/high finding is not released, even one no PR caused.
    rel = full_scan(env.atlas, ScanOptions(org_pack=env.org, memory_home=env.memory, release=True))
    checks.append(_check("The release gate stops a build that contains a critical or high finding",
                         rel.gate is not None and rel.gate.verdict == "BLOCK" and r.gate is not None and r.gate.verdict != "BLOCK",
                         f"`ripple scan --release`: {rel.gate.verdict if rel.gate else '?'} on " + "; ".join(rel.gate.blocking if rel.gate else [])
                         + f". The same build without --release reports and does not block ({r.gate.verdict if r.gate else '?'}): "
                         "pull requests are blocked only for what they cause, promotion for anything left in the build."))
    return {"checks": checks, "scans": [_saved(env, r, "full scan")],
            "summary": f"{len(r.findings)} findings in {r.duration_ms:.0f} ms"}


# ---------------------------------------------------------------- Scenario B
def step_diff(env: Env) -> dict[str, Any]:
    opts = ScanOptions(org_pack=env.org, memory_home=env.memory)
    a = diff_scan(env.atlas, patch_text=env.patch("candidate-a.patch"), opts=opts, patch_name="candidate-a.patch")
    b = diff_scan(env.atlas, patch_text=env.patch("candidate-b.patch"), opts=opts, patch_name="candidate-b.patch")
    caused = [f for f in b.findings if f.change_status in CHANGE_RELATED and f.actionability.verdict != "likely_non_actionable"]
    existing = [f for f in b.findings if f.change_status not in CHANGE_RELATED]
    cs = b.context_stats
    items = [c for c in b.context_items if c.kind != "changed_hunk"]
    kinds = Counter(c.kind.replace("_", " ") for c in items)
    changed_files = {c.file for c in b.context_items if c.kind == "changed_hunk"}
    example = next((c for c in items if c.kind in {"auth", "sibling_route", "requirement_doc"}), items[0] if items else None)
    statuses = Counter(_status(f.change_status.value) for f in b.findings)
    # The sample fits the budget, so run the same change once more with a third of it to show what the limit does.
    full_budget, context.MAX_ITEMS = context.MAX_ITEMS, 12
    try:
        tight = diff_scan(env.atlas, patch_text=env.patch("candidate-b.patch"), opts=opts, patch_name="candidate-b.patch")
    finally:
        context.MAX_ITEMS = full_budget
    ts = tight.context_stats
    checks = [
        _check("The correct change passes", a.gate and a.gate.verdict == "PASS", f"candidate-a.patch: gate {a.gate.verdict if a.gate else 'n/a'} in {a.duration_ms:.0f} ms"),
        _check("The flawed change is stopped", b.gate and b.gate.verdict == "BLOCK",
               f"candidate-b.patch: gate {b.gate.verdict if b.gate else 'n/a'} in {b.duration_ms:.0f} ms. Both patches add the same feature and pass their own tests."),
        _check("Each finding the change caused names the changed line", caused and all(f.caused_by for f in caused),
               "; ".join(f"{_where(f)} [{_status(f.change_status.value)}] ← changed line {f.caused_by[0].file}:{f.caused_by[0].line}" for f in caused if f.caused_by)),
        _check("What the change caused is separated from what was already there", caused and existing,
               ", ".join(f"{n} {k}" for k, n in statuses.items()) + ". Pre-existing findings are reported and do not block."),
        _check("Context goes beyond the diff and stops short of the whole repository", cs and len(changed_files) < cs.files_in_scope < cs.files_total,
               f"{len(changed_files)} files changed; {cs.files_in_scope} of {cs.files_total} files read ({cs.loc_in_scope} of {cs.loc_total} lines)." if cs else ""),
        _check("Every piece of context has a reason", items and all(c.rationale for c in items),
               ", ".join(f"{n} {k}" for k, n in kinds.most_common()) + (f". Example: {example.file} — {example.rationale}" if example else "")),
        _check("The context is bounded, and anything left out is listed",
               cs is not None and 0 < cs.items <= context.MAX_ITEMS and ts is not None and ts.items <= 12 and ts.pruned > 0
               and len(tight.pruned) == ts.pruned and all(p.reason for p in tight.pruned)
               and tight.gate is not None and b.gate is not None and sorted(tight.gate.blocking) == sorted(b.gate.blocking),
               (f"{cs.items} items read within the budget of {context.MAX_ITEMS} items and {context.MAX_LOC} lines; {cs.pruned} left out. "
                f"With the budget cut to 12 items: {ts.items} read, {ts.pruned} left out and each one listed with its reason; the same findings still block.") if cs and ts else ""),
        _check("The attack-surface change is stated", b.attack_surface and b.attack_surface.verdict, b.attack_surface.verdict if b.attack_surface else ""),
    ]
    return {"checks": checks, "scans": [_saved(env, a, "candidate A"), _saved(env, b, "candidate B")],
            "summary": f"candidate A {a.gate.verdict if a.gate else '?'}, candidate B {b.gate.verdict if b.gate else '?'}"}


# ---------------------------------------------------------------- remediation
def _verify(env: Env, f: Finding, base_patch: str | None):  # type: ignore[no-untyped-def]
    from .remediate import propose_fix, verify_fix

    target = env.atlas
    if base_patch:
        target = workdir() / "head"
        apply_diff(env.atlas, parse_diff(base_patch), target)
    fix = propose_fix(f, target, env.org)
    return fix, verify_fix(f, env.atlas, fix, org_pack=env.org, base_patch=base_patch)


def step_fix(env: Env) -> dict[str, Any]:
    patch = env.patch("candidate-b.patch")
    r = diff_scan(env.atlas, patch_text=patch, opts=ScanOptions(org_pack=env.org, use_bandit=False), patch_name="candidate-b.patch")
    f = next(x for x in r.findings if x.rule_family == "sqli" and x.change_status in CHANGE_RELATED)
    fix, v = _verify(env, f, patch)
    checks = [
        _check("A patch is proposed for the finding", bool(fix.patch), f"{_where(f)}. {fix.summary}", fix.patch),
        _check("The vulnerability is gone on re-scan", v.finding_gone, f"{v.new_findings} new findings introduced by the fix."),
        _check("Expected behaviour is kept: the repository's own tests pass", v.tests_passed and not v.tests_failed,
               f"{v.tests_passed} passed, {v.tests_failed} failed" + (f", coverage {v.coverage_percent}%" if v.coverage_percent is not None else "")),
        _check("A new regression test fails on the vulnerable code and passes on the fix", v.regression_test_failed_before and v.regression_test_passed_after,
               fix.regression_path or "", fix.regression_test),
        _check("Verdict", v.verdict == "VERIFIED", v.verdict),
    ]
    return {"checks": checks, "scans": [_saved(env, r, "candidate B")], "summary": f"fix {v.verdict}"}


# ---------------------------------------------------------------- Scenario C
def step_memory(env: Env) -> dict[str, Any]:
    from .demo import seed_atlas_memory
    from .evaluate import eval_memory
    from .memory import MemoryStore

    truth = env.truth().get("scenario_c") or {}
    csv = env.atlas / "participant_reference" / "historical_findings.csv"
    # the Decision memory screen gets the same decisions (a no-op when they are already there) ...
    seed_atlas_memory(env.memory, env.atlas, env.org, csv, with_fix_memory=True)
    # ... and the checks run on a fresh store, so the result does not depend on what was decided on that screen before
    work = Path(tempfile.mkdtemp(prefix="ripple-walk-mem-")) / "memory"
    seed_atlas_memory(work, env.atlas, env.org, csv, with_fix_memory=True)
    store = MemoryStore(work)
    current = store.current()
    decisions = [d for d in current.values() if d.kind == "decision" and d.decision_id in {"D1", "D2", "D3", "D4"}]
    opts = ScanOptions(org_pack=env.org, memory_home=work, use_bandit=False)
    names = sorted({p for group in truth.values() for p in group})
    results = {n: diff_scan(env.atlas, patch_text=env.patch(n), opts=opts, patch_name=n) for n in names if n in env.patches}
    rows = eval_memory(results, truth)
    by_kind = lambda prefix: [x for x in rows if x["case"].startswith(prefix)]  # noqa: E731
    line = lambda xs: "; ".join(f"{x['case'].split(' · ')[1]}: {x['check']} → {x['got']}" for x in xs)  # noqa: E731

    case1 = results.get("memory-case1-allowlisted-sort.patch")
    plain = diff_scan(env.atlas, patch_text=env.patch("memory-case1-allowlisted-sort.patch"), opts=ScanOptions(org_pack=env.org, use_bandit=False),
                      patch_name="memory-case1-allowlisted-sort.patch")
    matched = [f for f in (case1.findings if case1 else []) if f.memory_matches]

    copy = store
    kept, refused = "", ""
    try:
        f1 = next(f for f in matched if any(m.decision_id == "D1" for m in f.memory_matches))
        m1 = next(m for m in f1.memory_matches if m.decision_id == "D1")
        new = copy.confirm_reuse("D1", f1, "erin.developer", "Same allow-listed sort column. Reviewed.", m1.applicability)
        versions = copy.all_versions()
        kept = f"{new.decision_id} links to {new.links_to}; D1 is still in the record ({sum(1 for d in versions if d.decision_id == 'D1')} version) next to it."
        ok_kept = new.links_to == "D1" and any(d.decision_id == "D1" for d in versions)
    except (StopIteration, PermissionError, ValueError) as exc:
        ok_kept, kept = False, f"confirmation failed: {exc}"
    try:
        case3 = results["memory-case3-raw-sort.patch"]
        f3 = next(f for f in case3.findings if any(m.decision_id == "D1" for m in f.memory_matches))
        m3 = next(m for m in f3.memory_matches if m.decision_id == "D1")
        copy.confirm_reuse("D1", f3, "erin.developer", "Looks the same.", m3.applicability)
        ok_refused, refused = False, "a conflicting decision could be reused"
    except PermissionError as exc:
        ok_refused, refused = True, f"memory-case3: {exc}"
    except (KeyError, StopIteration) as exc:
        ok_refused, refused = False, f"case not found: {exc}"
    chain_ok, chain_msg = store.ledger.verify()
    shutil.rmtree(work.parent, ignore_errors=True)

    drift, appl, fixm = by_kind("drift"), by_kind("applicability"), by_kind("fix memory")
    checks = [
        _check("Decisions are kept with owner, comment, scope, validity and evidence", len(decisions) == 4 and all(d.author and d.rationale and d.valid_until for d in decisions),
               "; ".join(f"{d.decision_id} {d.disposition.replace('_', ' ')} by {d.author}" + (f", approved by {d.approver}" if d.approver else "") + f", valid until {d.valid_until}"
                         + (f", assumption checked by machine: {d.assumptions[0].description}" if d.assumptions else "") for d in sorted(decisions, key=lambda d: d.decision_id))),
        _check("A similar pattern in a later change brings the earlier decision back, with a verdict on whether it applies", appl and all(x["ok"] for x in appl), line(appl)),
        _check("The finding is raised again, never suppressed", case1 is not None and matched and len(case1.findings) == len(plain.findings),
               f"memory-case1: {len(case1.findings) if case1 else 0} findings with the memory, {len(plain.findings)} without it. {len(matched)} of them carry an earlier decision as context."),
        _check("An engineer must confirm, and the original and the new decision are both kept", ok_kept, kept),
        _check("Conflicting evidence is refused and goes to human review", ok_refused, refused),
        _check("A decision is suspended when the code it relied on changes, and kept when that code did not change", drift and all(x["ok"] for x in drift), line(drift)),
        _check("A verified fix is shown again for the same pattern", fixm and all(x["ok"] for x in fixm), line(fixm)),
        _check("The record is append-only and tamper-evident", chain_ok, chain_msg),
    ]
    scans = [_saved(env, results[n], n.replace(".patch", "")) for n in ("candidate-c-document-preview.patch", "memory-case1-allowlisted-sort.patch") if n in results]
    return {"checks": checks, "scans": scans, "summary": f"{sum(x['ok'] for x in rows)} of {len(rows)} memory cases as expected"}


# ---------------------------------------------------------------- end to end
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _get(url: str) -> int:
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310 loopback only
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (urllib.error.URLError, OSError):
        return 0


def _deploy(tree: Path) -> tuple[int, int]:
    """Start the service from ``tree`` and return (status of GET /health, status of an anonymous call to the new route)."""
    port = _free_port()
    env = {**os.environ, "PYTHONPATH": "src", "ATLAS_DATABASE_URL": f"sqlite+pysqlite:///{tree}/walkthrough.db", "ATLAS_DOCUMENT_ROOT": str(tree / "documents")}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "atlas_order_services.main:app", "--port", str(port), "--log-level", "warning"],  # noqa: S603
                            cwd=tree, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        health = 0
        for _ in range(40):
            health = _get(f"http://127.0.0.1:{port}/health")
            if health == 200 or proc.poll() is not None:
                break
            time.sleep(0.25)
        return health, _get(f"http://127.0.0.1:{port}/api/v1/customers/1/summary")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def step_pipeline(env: Env) -> dict[str, Any]:
    from .reports import render

    opts = ScanOptions(org_pack=env.org, memory_home=env.memory)
    patch = env.patch("candidate-b.patch")
    first = diff_scan(env.atlas, patch_text=patch, opts=opts, patch_name="candidate-b.patch")
    comment, sarif = render(first, "md"), render(first, "sarif")
    results = json.loads(sarif)["runs"][0]["results"]

    head = workdir() / "head"
    apply_diff(env.atlas, parse_diff(patch), head)
    applied: list[str] = []
    last = first
    for _ in range(5):
        last = diff_scan(env.atlas, head_dir=head, opts=opts, patch_name="candidate B with fixes")
        if not last.gate or last.gate.verdict != "BLOCK":
            break
        f = find_finding(last, last.gate.blocking[0].split()[0])
        fix, v = _verify(env, f, _tree_diff(env.atlas, head, difflib))
        applied.append(f"{f.vuln_type}: {v.verdict}")
        if v.verdict != "VERIFIED":
            break
        fixed = workdir() / "head"
        apply_diff(head, parse_diff(fix.patch), fixed)
        head = fixed
    health, anonymous = _deploy(head)
    blocked = first.gate is not None and first.gate.verdict == "BLOCK"
    checks = [
        _check("Code submission and build-time scan", first.mode == "diff" and bool(first.findings) and first.gate is not None, f"candidate-b.patch scanned in {first.duration_ms:.0f} ms"),
        _check("A build with critical or high findings is not promoted", blocked and first.gate.exit_code == 1,
               f"gate {first.gate.verdict}, exit status {first.gate.exit_code}: " + "; ".join(first.gate.blocking) if first.gate else ""),
        _check("Developer feedback is produced for the pull request and for the code-scanning view", bool(comment.strip()) and bool(results),
               f"review comment of {len(comment.splitlines())} lines and SARIF 2.1.0 with {len(results)} results", "\n".join(comment.splitlines()[:14])),
        _check("Remediation: every blocking finding gets a verified fix", applied and all(x.endswith("VERIFIED") for x in applied), "; ".join(applied)),
        _check("The corrected change passes the gate", last.gate and last.gate.verdict == "PASS", f"gate {last.gate.verdict if last.gate else 'n/a'} after {len(applied)} fixes"),
        _check("Successful deployment: the corrected build starts and answers", health == 200, f"GET /health answered {health}"),
        _check("The fix holds in the running service", anonymous in {401, 403}, f"an anonymous call to the new route answered {anonymous}"),
    ]
    return {"checks": checks, "scans": [_saved(env, first, "the blocked submission"), _saved(env, last, "the corrected change")],
            "summary": f"blocked, {len(applied)} fixes verified, gate {last.gate.verdict if last.gate else '?'}, service answered {health}"}


# ---------------------------------------------------------------- staged change
def step_staged(env: Env) -> dict[str, Any]:
    if not shutil.which("git"):
        return {"checks": [_check("git is available", False, "git is not installed on this machine, so the staged check cannot be shown here")], "scans": [], "summary": "git not found"}
    root = Path(tempfile.mkdtemp(prefix="ripple-walk-git-"))
    repo = root / "service"
    copy_tree(env.atlas, repo)
    run_env = {**os.environ, "PYTHONPATH": str(PKG.parent), "RIPPLE_HOME": str(root / "home"), "RIPPLE_PYTHON": sys.executable, "RIPPLE_ORG_PACK": env.org or ""}
    ident = ["-c", "user.name=walkthrough", "-c", "user.email=walkthrough@example.invalid", "-c", "commit.gpgsign=false"]

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", "-C", str(repo), *ident, *args], capture_output=True, text=True, env=run_env, timeout=120)  # noqa: S603, S607

    def stage(name: str) -> None:
        tree = workdir() / "head"
        apply_diff(env.atlas, parse_diff(env.patch(name)), tree)
        shutil.copytree(tree, repo, dirs_exist_ok=True)
        git("add", "-A")

    def commits() -> int:
        return int(git("rev-list", "--count", "HEAD").stdout.strip() or 0)

    try:
        git("init", "-q")
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        hook = repo / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(CODE / "hooks" / "pre-commit-hook.sh", hook)
        hook.chmod(0o755)

        stage("candidate-b.patch")
        out = root / "staged.json"
        t0 = time.perf_counter()
        scan = subprocess.run([sys.executable, "-m", "ripple", "scan", str(repo), "--staged", "--format", "json", "--output", str(out)] + (["--org-pack", env.org] if env.org else []),  # noqa: S603
                              capture_output=True, text=True, env=run_env, timeout=120)
        seconds = time.perf_counter() - t0
        verdict = json.loads(out.read_text(encoding="utf-8"))["gate"]["verdict"] if out.is_file() else "no result"
        before = commits()
        refused = git("commit", "-m", "add customer summary")
        after_b = commits()

        git("reset", "-q", "--hard")
        git("clean", "-fdq")
        stage("candidate-a.patch")
        accepted = git("commit", "-m", "add customer summary")
        after_a = commits()
    finally:
        shutil.rmtree(root, ignore_errors=True)
    checks = [
        _check("Right after git add, the staged change is checked", scan.returncode == 1 and verdict == "BLOCK",
               f"ripple scan --staged on candidate B: gate {verdict}, exit status {scan.returncode}, {seconds:.1f} s from command to verdict"),
        _check("git commit is refused and no commit is created", refused.returncode != 0 and after_b == before,
               f"hook exit status {refused.returncode}; commits before {before}, after {after_b}", (refused.stdout + refused.stderr).strip()),
        _check("The correct change is committed", accepted.returncode == 0 and after_a == before + 1,
               f"candidate A: hook exit status {accepted.returncode}; commits {after_a}", (accepted.stdout + accepted.stderr).strip()),
    ]
    return {"checks": checks, "scans": [], "summary": f"staged candidate B {verdict} in {seconds:.1f} s"}


# ---------------------------------------------------------------- offline, provenance
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}
OUTSIDE = ["..", "../..", "/etc", "atlas/../../..", ".git"]


def step_offline(env: Env) -> dict[str, Any]:
    from urllib.parse import urlparse

    from fastapi import HTTPException

    from . import api
    from . import model_review as mr
    from .evaluate import eval_provenance

    prov = eval_provenance(env.atlas, env.org)
    provider = os.environ.get("LLM_PROVIDER", "none") or "none"
    advisories = json.loads((PKG / "packs" / "advisories.json").read_text(encoding="utf-8"))
    r = full_scan(env.atlas, ScanOptions(org_pack=env.org, use_bandit=False))
    model_host = urlparse(os.environ.get("LLM_BASE_URL", "")).hostname or ""
    refused = []
    for name in OUTSIDE:
        try:
            api._repo(name)
        except HTTPException:
            refused.append(name)
    checks = [
        _check("Developer-written and AI-assisted code get the same result", prov["identical"],
               f"the same {prov['n']} findings, scanned once marked as written by a person and once as AI-assisted: identical severity, confidence and verdict"),
        _check("No hosted model is needed", not mr.enabled() or model_host in LOCAL_HOSTS,
               f"LLM_PROVIDER={provider}; model review: {r.coverage.model_review}. "
               + ("Every result comes from the deterministic engine." if not mr.enabled()
                  else f"The model runs on {model_host}. It is asked only about findings the detectors could not settle, and it cannot change a result.")),
        _check("Dependency advisories are read from a bundled snapshot, not from the network", bool(advisories.get("advisories")),
               f"{len(advisories.get('advisories', []))} advisories, snapshot of {advisories.get('snapshot_date', 'unknown date')}"),
        _check("The server reads only the bundled samples and repositories uploaded to it", len(refused) == len(OUTSIDE),
               f"{len(refused)} of {len(OUTSIDE)} requests for a path outside those two folders were refused: {', '.join(OUTSIDE)}"),
    ]
    return {"checks": checks, "scans": [], "summary": "identical results, no model, no network"}


# ---------------------------------------------------------------- labelled evaluation
def step_eval(env: Env) -> dict[str, Any]:
    from .evaluate import run_eval

    e = run_eval(env.atlas, env.org, env.atlas.parent / "patches", env.truth_path, verify_fixes=False)
    a, b, c = e["a"], [r for r in e["b"] if "error" not in r], e["c"]
    n = sum(r["n_expect"] for r in b)
    tot = {k: sum(r[k]["hits"] for r in b) for k in ("changed", "naive", "adaptive", "full")}
    gates = sum(r["adaptive"]["gate"] == r["expected_gate"] for r in b)
    slowest = max((r["adaptive"]["ms"] for r in b), default=0)
    checks = [
        _check("Scenario A: detected against expected", a["detected"] == a["labels"],
               f"{a['detected']} of {a['labels']} labelled conditions detected, {a['verdict_correct']} with the correct verdict; missed {a['fn']}; "
               f"{a['traps_identified']} of {a['traps']} non-actionable traps identified; precision {a['precision']:.2f}, recall {a['recall']:.2f}; full scan {a['duration_ms']} ms"),
        _check("Scenario B: status of each finding against expected", tot["adaptive"] == n,
               f"{tot['adaptive']} of {n} expected statuses over {len(b)} patches; slowest diff scan {slowest} ms"),
        _check("Scenario B: the gate verdict of each patch", gates == len(b), f"{gates} of {len(b)} correct"),
        _check("Planned context does better than two simpler approaches", tot["adaptive"] > max(tot["changed"], tot["naive"]),
               f"Ripple {tot['adaptive']}/{n}; changed files only {tot['changed']}/{n}; plain scanner before and after {tot['naive']}/{n}; whole repository as context {tot['full']}/{n}"),
        _check("Scenario C: decision memory cases", c and all(x["ok"] for x in c), f"{sum(x['ok'] for x in c)} of {len(c)} as expected"),
    ]
    return {"checks": checks, "scans": [], "summary": f"A {a['detected']}/{a['labels']}, B {tot['adaptive']}/{n}, gates {gates}/{len(b)}, C {sum(x['ok'] for x in c)}/{len(c)}",
            "note": "Labels are our own, and the rules were written while studying this sample. docs/EXTERNAL_EVAL.md reports the runs on public code the rules had not seen."}


RUNNERS = {"full": step_full, "diff": step_diff, "fix": step_fix, "memory": step_memory, "pipeline": step_pipeline,
           "staged": step_staged, "offline": step_offline, "eval": step_eval}


def run(step_id: str, env: Env) -> dict[str, Any]:
    """Run one step. Raises KeyError for an unknown step; a step that breaks is returned as a failed check."""
    meta = next(s for s in STEPS if s["id"] == step_id) if step_id in RUNNERS else None
    if meta is None:
        raise KeyError(step_id)
    t0 = time.perf_counter()
    try:
        out = RUNNERS[step_id](env)
    except Exception as exc:  # noqa: BLE001 the screen must show the failure, not an HTTP error
        out = {"checks": [_check("The step ran to the end", False, f"{type(exc).__name__}: {exc}")], "scans": [], "summary": "error"}
    out.update(id=step_id, title=meta["title"], ok=all(c["ok"] for c in out["checks"]), seconds=round(time.perf_counter() - t0, 1))
    return out


def main(args: Any) -> int:
    from .engine import ripple_home

    env = Env.default(ripple_home())
    ids = [args.step] if args.step else [s["id"] for s in STEPS if args.all or s["id"] != "eval"]
    results = [run(i, env) for i in ids]
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        for r in results:
            print(f"\n{'PASS' if r['ok'] else 'FAIL'}  {r['title']}  ({r['seconds']} s) — {r['summary']}")
            for c in r["checks"]:
                print(f"  [{'ok' if c['ok'] else 'FAILED'}] {c['label']}")
                if c["detail"]:
                    print(f"         {c['detail']}")
        done = sum(len(r["checks"]) for r in results)
        good = sum(c["ok"] for r in results for c in r["checks"])
        print(f"\n{good} of {done} checks passed in {len(results)} steps.")
    return 0 if all(r["ok"] for r in results) else 1
