"""``ripple`` command line (the primary interface; the API and UI call the same functions).

Exit codes: 0 = PASS or WARN, 1 = BLOCK (policy), 2 = usage or runtime error.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from .engine import ScanOptions, diff_scan, full_scan, ripple_home
from .reports import render
from .store import find_finding, list_scans, load_scan, save_scan


def _opts(a: argparse.Namespace) -> ScanOptions:
    return ScanOptions(org_pack=a.org_pack, policy_path=a.policy, sarif=[Path(p) for p in (a.import_sarif or [])],
                       memory_home=Path(a.memory) if a.memory else ripple_home() / "memory", scope=a.scope,
                       use_bandit=not a.no_bandit, persist_drift=a.persist_drift, release=getattr(a, "release", False))


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def cmd_scan(a: argparse.Namespace) -> int:
    from .diffmode import git_diff, materialize_git, workdir

    repo = Path(a.repo)
    if not repo.is_dir():
        raise ValueError(f"{repo} is not a directory")
    opts = _opts(a)
    if a.release and (a.staged or a.base or a.head or a.patch or a.head_dir):
        raise ValueError("--release checks a whole build: give the build's directory, not a change")
    if a.staged:
        inside = subprocess.run(["git", "-C", str(repo), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            raise ValueError(f"--staged needs a git working copy and {repo.resolve()} is not one. Run it inside your repository, or check a diff file with --patch")
        patch = subprocess.run(["git", "-C", str(repo), "diff", "--cached", "--no-color"], capture_output=True, text=True, check=True).stdout
        if not patch.strip():
            print("ripple: nothing staged", file=sys.stderr)
            return 0
        base = workdir() / "base"
        materialize_git(repo, "HEAD", base)
        result = diff_scan(base, patch_text=patch, opts=opts, patch_name="staged changes")
    elif a.base or a.head:
        if not (a.base and a.head):
            raise ValueError("--base and --head go together")
        base, head = workdir() / "base", workdir() / "head"
        materialize_git(repo, a.base, base)
        materialize_git(repo, a.head, head)
        result = diff_scan(base, patch_text=git_diff(repo, a.base, a.head), head_dir=head, opts=opts, patch_name=f"{a.base}..{a.head}")
    elif a.patch:
        result = diff_scan(repo, patch_text=Path(a.patch).read_text(encoding="utf-8"), opts=opts, patch_name=Path(a.patch).name)
    elif a.head_dir:
        result = diff_scan(repo, head_dir=Path(a.head_dir), opts=opts, patch_name=f"working copy {Path(a.head_dir).name}")
    else:
        result = full_scan(repo, opts)
    save_scan(ripple_home(), result)
    _emit(render(result, a.format), a.output)
    if result.gate:
        print(f"ripple: gate {result.gate.verdict} ({result.gate.mode}) · scan {result.scan_id} · {result.duration_ms:.0f} ms", file=sys.stderr)
    return result.gate.exit_code if result.gate else 0


def cmd_report(a: argparse.Namespace) -> int:
    _emit(render(load_scan(ripple_home(), a.scan), a.format), a.output)
    return 0


def cmd_scans(a: argparse.Namespace) -> int:
    print(json.dumps(list_scans(ripple_home()), indent=2))
    return 0


def cmd_fix(a: argparse.Namespace) -> int:
    from .remediate import NoTemplate, candidate_fix, propose_fix, verify_fix

    scan = load_scan(ripple_home(), a.scan)
    f = find_finding(scan, a.finding)
    repo = Path(a.repo)
    base_patch = Path(a.patch).read_text(encoding="utf-8") if a.patch else None
    if a.head_dir:
        import difflib

        from .engine import _tree_diff

        base_patch = _tree_diff(repo, Path(a.head_dir), difflib)
    target = repo
    if base_patch:
        from .diffmode import apply_diff, parse_diff, workdir

        target = workdir() / "head"
        apply_diff(repo, parse_diff(base_patch), target)
    if a.candidate:
        # A fix written by a developer or an AI agent: Ripple does not write it, it proves it (or refuses to).
        fix = candidate_fix(f, target, Path(a.candidate).read_text(encoding="utf-8"), a.org_pack, source=a.candidate)
        a.verify = True
    else:
        try:
            fix = propose_fix(f, target, a.org_pack)
        except NoTemplate as exc:
            print(f"ripple: {exc}", file=sys.stderr)
            return 2
    print(f"# {fix.summary}\n")
    print(fix.patch)
    if a.output:
        Path(a.output).write_text(fix.patch if fix.patch.endswith("\n") else fix.patch + "\n", encoding="utf-8")
        print(f"wrote {a.output}", file=sys.stderr)
    if fix.regression_test:
        print(f"# regression test → {fix.regression_path}\n{fix.regression_test}")
    if a.verify:
        v = verify_fix(f, repo, fix, org_pack=a.org_pack, base_patch=base_patch)
        print(f"\nVERIFICATION: {v.verdict}")
        for n in v.notes:
            print(f"  - {n}")
        if a.memory or a.record:
            from .memory import FixRecord, MemoryStore

            store = MemoryStore(Path(a.memory) if a.memory else ripple_home() / "memory")
            d = store.record(f, disposition="fixed", rationale=fix.summary, author=a.actor, repo=scan.repo,
                             fix=FixRecord(summary=fix.summary, patch=fix.patch, regression_test=fix.regression_path,
                                           verified=v.verdict == "VERIFIED", outcome=v.verdict))
            print(f"fix memory recorded as {d.decision_id}")
        return 0 if v.verdict == "VERIFIED" else 1
    return 0


def cmd_memory(a: argparse.Namespace) -> int:
    from .memory import Assumption, EvidenceRef, MemoryStore

    store = MemoryStore(Path(a.memory) if a.memory else ripple_home() / "memory")
    if a.mem_cmd == "import-csv":
        n, rejected = store.import_csv(Path(a.csv))
        print(f"imported {n} precedent(s); rejected {len(rejected)}")
        for r in rejected:
            print(f"  - {r}")
        return 0 if not rejected else 1
    if a.mem_cmd == "decide":
        scan = load_scan(ripple_home(), a.scan)
        f = find_finding(scan, a.finding)
        assumptions = []
        for i, spec in enumerate(a.assume or [], 1):
            kind, _, params = spec.partition(":")
            check = {"type": kind, "params": json.loads(params) if params else {}}
            assumptions.append(Assumption(id=f"A{i}", description=spec, check=check))
        index = None
        if a.repo:
            from .index import RepoIndex
            from .packs import load_packs

            index = RepoIndex(Path(a.repo), load_packs(Path(a.repo), a.org_pack))
        evidence = []
        for spec in a.evidence or []:
            kind, _, value = spec.partition(":")
            if kind not in {"ticket", "link", "test", "control_id", "comment"} or not value.strip():
                raise ValueError(f"--evidence takes TYPE:VALUE with TYPE one of ticket, link, test, control_id, comment; got {spec!r}")
            evidence.append(EvidenceRef(type=kind, value=value.strip()))  # type: ignore[arg-type]
        d = store.record(f, disposition=a.disposition, rationale=a.rationale, author=a.actor, assumptions=assumptions,
                         valid_days=a.days, repo=scan.repo, index=index, evidence=evidence)
        print(f"{d.decision_id} recorded ({d.status}{': ' + d.status_reason if d.status_reason else ''})")
        return 0
    if a.mem_cmd == "approve":
        try:
            d = store.approve(a.decision, a.actor)
        except PermissionError as exc:
            print(f"ripple: {exc}", file=sys.stderr)
            return 1
        print(f"{d.decision_id} approved by {d.approver}")
        return 0
    if a.mem_cmd == "confirm":
        scan = load_scan(ripple_home(), a.scan)
        f = find_finding(scan, a.finding)
        match = next((m for m in f.memory_matches if m.decision_id == a.decision), None)
        if match is None:
            print(f"ripple: {a.decision} is not a memory match for {f.id}", file=sys.stderr)
            return 1
        try:
            d = store.confirm_reuse(a.decision, f, a.actor, a.comment, match.applicability)
        except (PermissionError, ValueError) as exc:
            print(f"ripple: {exc}", file=sys.stderr)
            return 1
        print(f"{d.decision_id} recorded (reuse of {a.decision} confirmed by {a.actor})")
        return 0
    if a.mem_cmd == "list":
        for d in store.current().values():
            print(f"{d.decision_id:10} {d.kind:9} {d.status:16} {d.disposition:22} {d.author} → {d.approver or '-'}  {d.rationale[:70]}")
        return 0
    if a.mem_cmd == "queue":
        q = store.review_queue()
        for d in q:
            print(f"{d.decision_id:10} {d.status:16} {d.status_reason or ''}")
        print(f"{len(q)} decision(s) need review")
        return 0
    if a.mem_cmd == "verify":
        ok1, msg1 = store.ledger.verify()
        ok2, msg2 = store.audit.verify()
        print(f"decisions.jsonl: {msg1}\naudit.jsonl: {msg2}")
        return 0 if ok1 and ok2 else 1
    if a.mem_cmd == "seed-demo":
        from .demo import seed_atlas_memory

        atlas = Path(a.repo)
        for line in seed_atlas_memory(store.home, atlas, a.org_pack, atlas / "participant_reference" / "historical_findings.csv"):
            print(line)
        return 0
    if a.mem_cmd in ("export", "schema"):
        from .memory import decision_schema, export_markdown

        text = (json.dumps(decision_schema(), indent=2) + "\n" if a.mem_cmd == "schema"
                else export_markdown(store) if a.format == "md"
                else json.dumps([d.model_dump(mode="json") for d in store.current().values()], indent=2) + "\n")
        if a.output:
            Path(a.output).write_text(text, encoding="utf-8")
            print(f"wrote {a.output}")
        else:
            sys.stdout.write(text)
        return 0
    raise SystemExit(f"unknown memory command {a.mem_cmd}")


def cmd_learn(a: argparse.Namespace) -> int:
    from .learn import learn, render_learn

    report = learn(Path(a.repo), org_pack=a.org_pack, output=Path(a.output) if a.output else None, sources=[Path(p) for p in a.sources or []],
                   approvals=a.approve or None, by=a.by or "", use_model=a.model, dry_run=a.dry_run)
    _emit(json.dumps(report.to_dict(), indent=2) if a.format == "json" else render_learn(report), a.report)
    return 0


def cmd_eval(a: argparse.Namespace) -> int:
    from .evaluate import main as eval_main

    return eval_main(a)


def cmd_walkthrough(a: argparse.Namespace) -> int:
    from .walkthrough import main as walkthrough_main

    return walkthrough_main(a)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ripple", description="Change-aware security review with decision memory.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--org-pack", help="organisation pack YAML (auth guards, sanitizers, destination policies)")
        sp.add_argument("--memory", help="decision-memory directory (default $RIPPLE_HOME/memory)")

    s = sub.add_parser("scan", help="full-repository or diff scan")
    s.add_argument("repo", nargs="?", default=".")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--patch", help="unified diff to apply to REPO (diff mode)")
    g.add_argument("--staged", action="store_true", help="scan the staged git diff (pre-commit)")
    g.add_argument("--head-dir", help="a changed copy of REPO on disk; the difference to REPO is the change (diff mode)")
    s.add_argument("--base", help="git base revision (with --head)")
    s.add_argument("--head", help="git head revision (with --base)")
    s.add_argument("--import-sarif", action="append", help="merge findings from another tool's SARIF 2.1.0 file")
    s.add_argument("--scope", choices=["changed", "adaptive", "full"], default="adaptive")
    s.add_argument("--format", choices=["md", "json", "sarif", "assessment", "editor"], default="md")
    s.add_argument("--output", "-o")
    s.add_argument("--release", action="store_true",
                   help="release gate: scan the whole build and block promotion on any critical/high finding without an approved exception")
    s.add_argument("--policy", help="policy YAML (default .ripple/policy.yaml or built-in)")
    s.add_argument("--no-bandit", action="store_true", help="skip the Bandit adapter")
    s.add_argument("--persist-drift", action="store_true", help="write drift suspensions to memory (use on main, not on PRs)")
    common(s)
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="render a stored scan")
    r.add_argument("--scan", default="latest")
    r.add_argument("--format", choices=["md", "json", "sarif", "assessment", "editor"], default="md")
    r.add_argument("--output", "-o")
    r.set_defaults(func=cmd_report)

    sub.add_parser("scans", help="list stored scans").set_defaults(func=cmd_scans)

    f = sub.add_parser("fix", help="propose a fix for a finding; --verify proves it")
    f.add_argument("finding")
    f.add_argument("--repo", default=".")
    f.add_argument("--patch", help="the change the finding came from (diff-mode scans)")
    f.add_argument("--head-dir", help="the changed copy the finding came from (scans made with --head-dir)")
    f.add_argument("--candidate", help="verify a fix written elsewhere (by a developer or an AI agent) instead of proposing one; implies --verify")
    f.add_argument("--output", "-o", help="write the fix as a patch file")
    f.add_argument("--scan", default="latest")
    f.add_argument("--verify", action="store_true")
    f.add_argument("--record", action="store_true", help="store the verified fix as fix memory")
    f.add_argument("--actor", default="developer")
    common(f)
    f.set_defaults(func=cmd_fix)

    m = sub.add_parser("memory", help="decision memory")
    common(m)
    ms = m.add_subparsers(dest="mem_cmd", required=True)
    x = ms.add_parser("import-csv")
    x.add_argument("csv")
    x = ms.add_parser("decide")
    x.add_argument("finding")
    x.add_argument("--disposition", required=True,
                   choices=["false_positive", "accepted_risk", "mitigated_by_control", "needs_context", "true_positive", "fixed"])
    x.add_argument("--rationale", required=True)
    x.add_argument("--assume", action="append", help='machine-checkable assumption, e.g. only_called_via:{"function":"A.b","callers":["C.d"]}')
    x.add_argument("--evidence", action="append", help="supporting evidence as TYPE:VALUE, e.g. ticket:SEC-1042 or link:https://wiki.example/waf (repeatable)")
    x.add_argument("--days", type=int, default=90)
    x.add_argument("--actor", required=True)
    x.add_argument("--scan", default="latest")
    x.add_argument("--repo", help="repository, to anchor evidence for drift detection")
    x = ms.add_parser("approve")
    x.add_argument("decision")
    x.add_argument("--actor", required=True)
    x = ms.add_parser("confirm", help="confirm an earlier decision applies to a new finding")
    x.add_argument("decision")
    x.add_argument("finding")
    x.add_argument("--actor", required=True)
    x.add_argument("--comment", required=True)
    x.add_argument("--scan", default="latest")
    ms.add_parser("list")
    ms.add_parser("queue")
    ms.add_parser("verify", help="verify the hash chains")
    x = ms.add_parser("export", help="reviewable export of the decision memory (Markdown or JSON)")
    x.add_argument("--format", choices=["md", "json"], default="md")
    x.add_argument("-o", "--output")
    x = ms.add_parser("schema", help="print the JSON Schema of a decision record")
    x.add_argument("-o", "--output")
    x = ms.add_parser("seed-demo", help="seed the Atlas demo decisions D1-D5")
    x.add_argument("repo")
    m.set_defaults(func=cmd_memory)

    l = sub.add_parser("learn", help="write this repository's routes, guards and sinks to a profile the scans use")  # noqa: E741
    l.add_argument("repo")
    l.add_argument("--org-pack", help="profile to read and extend (default: <repo>/.ripple/org.yaml)")
    l.add_argument("-o", "--output", help="where to write the profile (default: the profile that was read)")
    l.add_argument("--from", dest="sources", action="append", metavar="FILE",
                   help="findings from another tool or review (SARIF, or CSV file,line,cwe); a missed one becomes a sink entry if Ripple then reproduces it")
    l.add_argument("--approve", nargs="+", metavar="NAME", help="approve proposed entries by name (or: all); needs --by")
    l.add_argument("--by", help="who approves")
    l.add_argument("--model", action="store_true", help="also ask the local model (LLM_BASE_URL) to label calls Ripple cannot follow; labels stay proposed")
    l.add_argument("--dry-run", action="store_true", help="print the report, write nothing")
    l.add_argument("--format", choices=["md", "json"], default="md")
    l.add_argument("--report", help="write the report to this file instead of the terminal")
    l.set_defaults(func=cmd_learn)

    e = sub.add_parser("eval", help="run the ground-truth evaluation on the Atlas sample")
    e.add_argument("--atlas", default="code/samples/atlas")
    e.add_argument("--org-pack", default="code/samples/org-packs/atlas.yaml")
    e.add_argument("--patches", default="code/samples/patches")
    e.add_argument("--truth", default="code/eval/ground_truth.yaml")
    e.add_argument("--output", "-o", help="write the markdown report here")
    e.add_argument("--verify-fixes", action="store_true", help="also run the fix verifier (slower)")
    e.set_defaults(func=cmd_eval)

    w = sub.add_parser("walkthrough", help="run each mandatory scenario on the bundled sample and list what was checked")
    w.add_argument("--step", choices=["full", "diff", "fix", "memory", "pipeline", "staged", "offline", "eval"], help="run one step only")
    w.add_argument("--all", action="store_true", help="also run the labelled evaluation (about 20 s more)")
    w.add_argument("--json", action="store_true", help="print the result as JSON")
    w.set_defaults(func=cmd_walkthrough)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"ripple: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
