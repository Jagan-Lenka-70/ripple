"""Ground-truth evaluation on the Atlas sample (``ripple eval``).

Measures, on our own labels (``code/eval/ground_truth.yaml``):
- Scenario A: detection, verdict accuracy, the false-positive traps, precision/recall, raw Bandit noise.
- Scenario B: status per patch and gate verdict, for four context strategies (changed-only,
  naive full-scan fingerprint diff, Ripple adaptive, full-repository control).
- Scenario C: decision drift, applicability and fix memory.
- Optional: the fix verifier on the main fixable findings.
Every number is measured on Atlas (n is stated); nothing is estimated here.
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .engine import ScanOptions, diff_scan, full_scan
from .models import CHANGE_RELATED, ChangeStatus, Finding, ScanResult


def _key(f: Finding) -> str:
    return f"{f.rule_family}@{f.location.symbol}"


def _status(f: Finding) -> str:
    s = f.change_status.value
    return f"{s}+non_actionable" if f.actionability.verdict == "likely_non_actionable" and f.change_status != ChangeStatus.RESOLVED else s


# ---------------------------------------------------------------- Scenario A
def eval_full(atlas: Path, org: str | None, labels: list[dict]) -> dict[str, Any]:
    t0 = time.perf_counter()
    r = full_scan(atlas, ScanOptions(org_pack=org))
    ms = (time.perf_counter() - t0) * 1000
    rows, matched = [], set()
    for lab in labels:
        cands = [f for f in r.findings if f.location.file == lab["file"] and f.rule_family == lab["family"]
                 and (not lab.get("symbol") or f.location.symbol == lab["symbol"])]
        f = cands[0] if cands else None
        if f:
            matched.add(f.fingerprint)
        rows.append({"id": lab["id"], "expected": lab["verdict"], "detected": bool(f), "got": f.actionability.verdict if f else "—",
                     "severity": f.severity.level if f else "—", "ok": bool(f) and f.actionability.verdict == lab["verdict"],
                     "trap": bool(lab.get("trap")), "why": lab["why"], "tools": ",".join(f.tools) if f else ""})
    scored = [f for f in r.findings if f.rule_family != "container_build_break"]
    extra = [f for f in scored if f.fingerprint not in matched]
    reportable_labels = [x for x in rows if x["expected"] != "likely_non_actionable"]
    reported = [f for f in scored if f.actionability.verdict != "likely_non_actionable"]
    tp = sum(1 for x in reportable_labels if x["detected"] and x["got"] != "likely_non_actionable")
    fp_traps = sum(1 for x in rows if x["trap"] and x["got"] not in {"likely_non_actionable", "—"})
    fp = fp_traps + sum(1 for f in extra if f.actionability.verdict != "likely_non_actionable")
    bandit = _bandit_raw(atlas / "src")
    return {
        "duration_ms": round(ms), "rows": rows, "labels": len(rows), "detected": sum(x["detected"] for x in rows),
        "verdict_correct": sum(x["ok"] for x in rows), "traps": sum(x["trap"] for x in rows),
        "traps_identified": sum(1 for x in rows if x["trap"] and x["got"] == "likely_non_actionable"),
        "precision": round(tp / max(1, len(reported)), 3), "recall": round(tp / max(1, len(reportable_labels)), 3),
        "tp": tp, "fp": fp, "fn": len(reportable_labels) - tp, "unlabelled": [f"{f.rule_family}@{f.location.file}" for f in extra],
        "bandit_raw": bandit, "corroborated": sum(1 for f in r.findings if len(f.tools) > 1),
        "files": r.coverage.files_total, "edges": (r.coverage.edges_resolved, r.coverage.edges_unresolved),
    }


def _bandit_raw(src: Path) -> dict[str, Any]:
    try:
        out = subprocess.run([sys.executable, "-m", "bandit", "-q", "-r", str(src), "-f", "json"], capture_output=True, text=True, timeout=120)
        data = json.loads(out.stdout or "{}")
        return {"count": len(data.get("results", [])), "ids": sorted({x["test_id"] for x in data.get("results", [])})}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"count": None, "error": str(exc)}


# ---------------------------------------------------------------- Scenario B
def _naive(atlas: Path, patch: str, org: str | None) -> dict[str, str]:
    """Strawman: full scan of base and head, compare fingerprints (what a plain scanner + diff does)."""
    from .diffmode import apply_diff, parse_diff, workdir

    head = workdir() / "head"
    apply_diff(atlas, parse_diff(patch), head)
    opts = ScanOptions(org_pack=org, use_bandit=False)
    b = {f.fingerprint: f for f in full_scan(atlas, opts).findings}
    h = {f.fingerprint: f for f in full_scan(head, opts).findings}
    out = {}
    for fp, f in h.items():
        out[_key(f)] = "pre_existing" if fp in b else "newly_introduced"
    for fp, f in b.items():
        if fp not in h and _key(f) not in out:
            out[_key(f)] = "resolved"
    shutil.rmtree(head.parent, ignore_errors=True)
    return out


def _score(expect: dict[str, str], got: dict[str, str]) -> tuple[int, list[str]]:
    hits, misses = 0, []
    for k, v in expect.items():
        g = got.get(k, "missing")
        if g == v or (v.endswith("+non_actionable") and g == v):
            hits += 1
        else:
            misses.append(f"{k}: expected {v}, got {g}")
    return hits, misses


def eval_diff(atlas: Path, org: str | None, patches: dict[str, Path], truth: dict[str, Any], memory: Path) -> list[dict[str, Any]]:
    rows = []
    for name, spec in truth.items():
        p = patches.get(name)
        if p is None:
            rows.append({"patch": name, "error": "patch file not found"})
            continue
        text = p.read_text(encoding="utf-8")
        expect = spec.get("expect") or {}
        res: dict[str, Any] = {"patch": name, "expected_gate": spec["gate"], "n_expect": len(expect)}
        for scope in ("changed", "adaptive", "full"):
            t0 = time.perf_counter()
            r = diff_scan(atlas, patch_text=text, opts=ScanOptions(org_pack=org, memory_home=memory, scope=scope), patch_name=name)
            ms = (time.perf_counter() - t0) * 1000
            got = {_key(f): _status(f) for f in r.findings}
            hits, misses = _score(expect, got)
            unexpected = [f"{_key(f)}: {f.change_status.value}" for f in r.findings
                          if f.change_status in CHANGE_RELATED and f.actionability.verdict != "likely_non_actionable" and _key(f) not in expect]
            res[scope] = {"hits": hits, "misses": misses, "unexpected": unexpected, "gate": r.gate.verdict if r.gate else None, "ms": round(ms),
                          "files": r.context_stats.files_in_scope if r.context_stats else None,
                          "loc": r.context_stats.loc_in_scope if r.context_stats else None,
                          "loc_total": r.context_stats.loc_total if r.context_stats else None,
                          "items": r.context_stats.items if r.context_stats else None,
                          "pruned": r.context_stats.pruned if r.context_stats else None}
            if scope == "adaptive":
                res["result"] = r
        naive = _naive(atlas, text, org)
        naive_mapped = {k: v for k, v in naive.items()}
        naive_expect = {k: ("pre_existing" if v.startswith("pre_existing") else v.split("+")[0]) for k, v in expect.items()}
        hits, misses = _score(naive_expect, naive_mapped)
        res["naive"] = {"hits": hits, "misses": misses}
        rows.append(res)
    return rows


# ---------------------------------------------------------------- Scenario C
def eval_memory(results: dict[str, ScanResult], truth: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for patch, want in (truth.get("drift") or {}).items():
        r = results.get(patch)
        got = {i.decision_id: i.effect for i in r.invalidated_decisions} if r else {}
        for d, eff in want.items():
            rows.append({"case": f"drift · {patch}", "check": f"{d} {eff}", "got": got.get(d, "not re-checked"), "ok": got.get(d) == eff})
    for patch, want in (truth.get("applicability") or {}).items():
        r = results.get(patch)
        for sym, decs in want.items():
            f = next((x for x in (r.findings if r else []) if x.location.symbol == sym), None)
            for d, verdict in decs.items():
                m = next((x for x in (f.memory_matches if f else []) if x.decision_id == d), None)
                rows.append({"case": f"applicability · {patch}", "check": f"{sym} ← {d} {verdict}", "got": m.applicability if m else "no match",
                             "ok": bool(m) and m.applicability == verdict})
    for patch, want in (truth.get("fix_memory") or {}).items():
        r = results.get(patch)
        for sym, d in want.items():
            f = next((x for x in (r.findings if r else []) if x.location.symbol == sym), None)
            p = next((x for x in (f.precedents if f else []) if x.id == d), None)
            rows.append({"case": f"fix memory · {patch}", "check": f"{sym} shows verified fix {d}", "got": "shown" if p else "absent",
                         "ok": bool(p and p.verified)})
    return rows


def eval_provenance(atlas: Path, org: str | None) -> dict[str, Any]:
    a = full_scan(atlas, ScanOptions(org_pack=org, use_bandit=False, provenance={"ai_assisted": False}))
    b = full_scan(atlas, ScanOptions(org_pack=org, use_bandit=False, provenance={"ai_assisted": True}))
    sig = lambda r: sorted((f.fingerprint, f.severity.level, f.confidence.level, f.actionability.verdict) for f in r.findings)  # noqa: E731
    return {"identical": sig(a) == sig(b), "n": len(a.findings)}


def eval_fixes(atlas: Path, org: str | None, patches: dict[str, Path]) -> list[dict[str, Any]]:
    from .diffmode import apply_diff, parse_diff, workdir
    from .remediate import NoTemplate, propose_fix, verify_fix

    out = []
    base = full_scan(atlas, ScanOptions(org_pack=org, use_bandit=False))
    jobs: list[tuple[str, Finding, str | None]] = [("Scenario A", f, None) for f in base.findings
                                                   if f.actionability.verdict == "actionable" and f.rule_family in {"sqli", "sensitive_logging"}]
    for name in ("candidate-b.patch", "candidate-c-document-preview.patch"):
        if name in patches:
            text = patches[name].read_text(encoding="utf-8")
            r = diff_scan(atlas, patch_text=text, opts=ScanOptions(org_pack=org, use_bandit=False), patch_name=name)
            jobs += [(name, f, text) for f in r.findings if f.change_status in CHANGE_RELATED and f.actionability.verdict == "actionable"
                     and f.rule_family in {"sqli", "missing_auth", "path_traversal"}]
    for label, f, patch in jobs:
        target = atlas
        if patch:
            target = workdir() / "head"
            apply_diff(atlas, parse_diff(patch), target)
        t0 = time.perf_counter()
        try:
            fix = propose_fix(f, target, org)
            v = verify_fix(f, atlas, fix, org_pack=org, base_patch=patch)
            out.append({"where": label, "finding": f"{f.vuln_type} @ {f.location.symbol}", "verdict": v.verdict, "gone": v.finding_gone,
                        "tests": f"{v.tests_passed} passed / {v.tests_failed} failed", "coverage": v.coverage_percent,
                        "regression": f"fails before: {v.regression_test_failed_before}, passes after: {v.regression_test_passed_after}",
                        "s": round(time.perf_counter() - t0, 1)})
        except NoTemplate as exc:
            out.append({"where": label, "finding": f"{f.vuln_type} @ {f.location.symbol}", "verdict": "NO TEMPLATE", "gone": None, "tests": str(exc)[:60],
                        "coverage": None, "regression": "", "s": 0})
    return out


# ---------------------------------------------------------------- driver
def run_eval(atlas: Path, org: str | None, patches_dir: Path, truth_path: Path, verify_fixes: bool = False) -> dict[str, Any]:
    from .demo import seed_atlas_memory

    truth = yaml.safe_load(truth_path.read_text(encoding="utf-8"))
    patches = {p.name: p for d in (patches_dir, atlas / "exercises") if d.is_dir() for p in d.glob("*.patch")}
    memory = Path(tempfile.mkdtemp(prefix="ripple-eval-mem-"))
    a = eval_full(atlas, org, truth["scenario_a"])
    seed_log = seed_atlas_memory(memory, atlas, org, atlas / "participant_reference" / "historical_findings.csv", with_fix_memory=True)
    b = eval_diff(atlas, org, patches, truth["scenario_b"], memory)
    results = {row["patch"]: row["result"] for row in b if "result" in row}
    c = eval_memory(results, truth.get("scenario_c") or {})
    prov = eval_provenance(atlas, org)
    fixes = eval_fixes(atlas, org, patches) if verify_fixes else []
    shutil.rmtree(memory, ignore_errors=True)
    return {"a": a, "b": b, "c": c, "seed": seed_log, "provenance": prov, "fixes": fixes}


def to_markdown(e: dict[str, Any]) -> str:
    a, b, c = e["a"], e["b"], e["c"]
    L = ["# Evaluation — Ripple on the Atlas sample", "",
         f"Measured on {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')} · Ripple {__version__} · Python {platform.python_version()} · {platform.system()} {platform.machine()}.",
         "Labels are **our own** (`code/eval/ground_truth.yaml`, each with its reason); the organisers' answer key is hidden. "
         "All numbers are **measured on Atlas** (n stated per table). Re-run: `ripple eval -o docs/EVALUATION.md --verify-fixes`.", "",
         "> **Read with care.** The team built the rules while studying Atlas, so these scores show the design works on the case it was "
         "designed for; they do not prove accuracy on unseen code. Atlas-specific names live only in `code/samples/org-packs/atlas.yaml`, "
         "and `code/test/test_generality.py` runs the same engine on a small repository the rules never saw. Results on unseen code "
         "(public repositories and a held-out labelled corpus) are in `docs/EXTERNAL_EVAL.md`. A pilot on a real team "
         "repository (observe mode) is the honest next measurement.", "",
         "## Scenario A — full repository", "",
         f"- {a['labels']} labelled conditions · detected **{a['detected']}/{a['labels']}** · correct verdict **{a['verdict_correct']}/{a['labels']}**",
         f"- False-positive traps identified as non-actionable with evidence: **{a['traps_identified']}/{a['traps']}** (G2 allow-listed ORDER BY, G5 mitigated path join, G12 package not installed)",
         f"- Precision **{a['precision']:.2f}** · recall **{a['recall']:.2f}** (reportable = not non-actionable; TP {a['tp']}, FP {a['fp']}, FN {a['fn']})",
         f"- Raw Bandit on `src/`: {a['bandit_raw'].get('count')} results ({', '.join(a['bandit_raw'].get('ids', []))}); "
         f"Ripple keeps the real one (G1, corroborated by Bandit) and explains the other (G2) as non-actionable. Findings confirmed by 2 tools: {a['corroborated']}.",
         f"- Full scan time: **{a['duration_ms']} ms** for {a['files']} files (call edges resolved/unresolved: {a['edges'][0]}/{a['edges'][1]}).", "",
         "| ID | Expected | Ripple verdict | Severity | Tools | Why (our label) |", "|---|---|---|---|---|---|"]
    for r in a["rows"]:
        L.append(f"| {r['id']}{' (trap)' if r['trap'] else ''} | {r['expected']} | {'✅' if r['ok'] else '❌'} {r['got']} | {r['severity']} | {r['tools']} | {r['why']} |")
    if a["unlabelled"]:
        L += ["", "Unlabelled extra findings: " + ", ".join(a["unlabelled"])]
    L += ["", "## Scenario B — diff mode, four context strategies", "",
          "Expected statuses per patch come from the ground truth. *Changed-only* reads only the changed files; *naive* runs a full "
          "scan on base and head and compares fingerprints (what a plain scanner plus a diff gives); *adaptive* is Ripple's planner; "
          "*full* gives Ripple's reasoning the whole repository (the control).", "",
          "| Patch | Expected gate | Changed-only | Naive full+diff | **Adaptive (Ripple)** | Full (control) | Adaptive context | Adaptive time |",
          "|---|---|---|---|---|---|---|---|"]
    tot = {"changed": 0, "naive": 0, "adaptive": 0, "full": 0, "n": 0, "gates": 0}
    for r in b:
        if "error" in r:
            L.append(f"| {r['patch']} | — | {r['error']} | | | | | |")
            continue
        n = r["n_expect"]
        tot["n"] += n
        for k in ("changed", "naive", "adaptive", "full"):
            tot[k] += r[k]["hits"]
        ad = r["adaptive"]
        tot["gates"] += ad["gate"] == r["expected_gate"]
        cell = lambda k: f"{r[k]['hits']}/{n}" + (f" · gate {r[k]['gate']}" if k != "naive" else "")  # noqa: E731
        L.append(f"| {r['patch']} | {r['expected_gate']} | {cell('changed')} | {cell('naive')} | **{ad['hits']}/{n} · gate {ad['gate']}"
                 f"{' ✅' if ad['gate'] == r['expected_gate'] else ' ❌'}** | {cell('full')} | {ad['files']} files, {ad['loc']}/{ad['loc_total']} LOC, "
                 f"{ad['items']} items, {ad['pruned']} pruned | {ad['ms']} ms |")
    L += ["", f"**Totals (n = {tot['n']} expected statuses over {len(b)} patches):** changed-only {tot['changed']}/{tot['n']} · naive {tot['naive']}/{tot['n']} · "
          f"**adaptive {tot['adaptive']}/{tot['n']}** · full {tot['full']}/{tot['n']} · adaptive gate verdicts correct {tot['gates']}/{len(b)}.", "",
          "Misses and unexpected change-related findings (honest list):", ""]
    for r in b:
        if "error" in r:
            continue
        for k in ("changed", "naive", "adaptive", "full"):
            for m in r[k]["misses"]:
                L.append(f"- {r['patch']} · {k}: {m}")
            for u in r[k].get("unexpected", []):
                L.append(f"- {r['patch']} · {k}: unexpected change-related {u}")
    L += ["", "## Scenario C — decision memory", "", "Seed: " + "; ".join(e["seed"]), "", "| Case | Check | Result |", "|---|---|---|"]
    for r in c:
        L.append(f"| {r['case']} | {r['check']} | {'✅' if r['ok'] else '❌'} {r['got']} |")
    L += ["", f"Memory checks passed: **{sum(r['ok'] for r in c)}/{len(c)}**. Self-approval, expiry, CSV-precedent scope and hash-chain tamper "
          "detection are covered by the unit tests (`code/test/test_memory.py`).", "",
          "## Provenance parity", "",
          f"The same {e['provenance']['n']} findings scanned as human-written and as AI-assisted give "
          f"{'**identical**' if e['provenance']['identical'] else '**different**'} severity, confidence and actionability (provenance is recorded, never scored).", ""]
    if e["fixes"]:
        L += ["## Remediation — fix verifier", "", "| Where | Finding | Verdict | Finding gone | Repo tests | Coverage | Regression test | Time |", "|---|---|---|---|---|---|---|---|"]
        for f in e["fixes"]:
            L.append(f"| {f['where']} | {f['finding']} | {f['verdict']} | {f['gone']} | {f['tests']} | {f['coverage']} | {f['regression']} | {f['s']} s |")
        L.append("")
    return "\n".join(L) + "\n"


def summary_ok(e: dict[str, Any]) -> bool:
    a = e["a"]
    gates = all(r.get("adaptive", {}).get("gate") == r.get("expected_gate") for r in e["b"])
    return a["recall"] >= 0.9 and a["precision"] >= 0.9 and a["traps_identified"] == a["traps"] and gates and all(r["ok"] for r in e["c"])


def main(args: Any) -> int:
    e = run_eval(Path(args.atlas), args.org_pack, Path(args.patches), Path(args.truth), verify_fixes=args.verify_fixes)
    md = to_markdown(e)
    if args.output:
        Path(args.output).write_text(md, encoding="utf-8")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        print(md)
    return 0 if summary_ok(e) else 1
