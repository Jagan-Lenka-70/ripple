"""Change-impact classifier: the seven statuses, root-cause lines, attack surface.

Rules (first match wins). B = base, H = head, Δ = changed lines, S = scope.

1. resolved              fp in B, gone from H (or validated as mitigated in H)
2. newly_introduced      fp only in H and its lines overlap added lines
3. modified              same loose key in B and H, code changed, still present
4. exposed_by_change     fp in B and H, sink lines untouched, exploitability(H) > exploitability(B)
                         because of a change in a caller, guard, config or dependency
5. pre_existing_relevant in B and H, unchanged exploitability, in a changed file or on a changed path
6. pre_existing_unrelated in the baseline, outside S: copied from the baseline, not rescanned
7. likely_non_actionable orthogonal validation verdict, kept visible with its reason
"""

from __future__ import annotations

from .diffmode import Diff
from .index import RepoIndex
from .models import AttackSurface, Cause, ChangeStatus, Finding

CODE_FAMILIES = {"sqli", "cmdi", "code_injection", "deserialization", "path_traversal", "ssrf", "xss"}


def classify(
    base_scoped: list[Finding], head_scoped: list[Finding], baseline: list[Finding], diff: Diff,
    base: RepoIndex, head: RepoIndex, scope_files: set[str], changed_functions: set[str],
) -> list[Finding]:
    added = diff.added()
    removed = diff.removed()
    changed_files = set(diff.changed_files)
    b_fp = {f.fingerprint: f for f in base_scoped}
    b_loose = {f.loose_key: f for f in base_scoped}
    h_fp = {f.fingerprint for f in head_scoped}
    h_loose = {f.loose_key for f in head_scoped}
    out: list[Finding] = []
    for h in head_scoped:
        lines = set(range(h.location.start_line, h.location.end_line + 1))
        overlap = sorted(lines & added.get(h.location.file, set()))
        b = b_fp.get(h.fingerprint)
        if b is not None:
            if b.actionability.verdict == "actionable" and h.actionability.verdict == "likely_non_actionable":
                _set(h, ChangeStatus.RESOLVED, "Still matched by the rule but now validated as mitigated: " + "; ".join(h.actionability.reasons))
            elif b.actionability.verdict != "actionable" and h.actionability.verdict == "actionable":
                causes = _added_in_function(h, head, diff) or _exposure_causes(h, b, head, diff, changed_functions)
                _set(h, ChangeStatus.EXPOSED, f"Exposed: the condition was {b.actionability.verdict} before ({'; '.join(b.actionability.reasons)[:120]}); "
                     f"the change removed what kept it from being exploitable" + (f" ({causes[0].fact})" if causes else "") + ".", causes)
            elif h.exploitability.rank() > b.exploitability.rank():
                causes = _exposure_causes(h, b, head, diff, changed_functions)
                _set(h, ChangeStatus.EXPOSED, _exposure_rationale(h, b, causes), causes)
            elif h.location.file in changed_files or _on_changed_path(h, head, changed_functions):
                why = "in a file this change edits" if h.location.file in changed_files else "on the call path of changed code"
                _set(h, ChangeStatus.PRE_EXISTING_RELEVANT, f"Present before the change and unchanged in exploitability; {why}, so the reviewer should know about it.")
            else:
                _set(h, ChangeStatus.PRE_EXISTING_UNRELATED, "Present before the change; seen in the selected context but not affected by it.")
        elif h.loose_key in b_loose and b_loose[h.loose_key].actionability.verdict != "actionable" and h.actionability.verdict == "actionable":
            b = b_loose[h.loose_key]
            causes = _added_in_function(h, head, diff) or _exposure_causes(h, b, head, diff, changed_functions)
            _set(h, ChangeStatus.EXPOSED, f"Exposed: the condition was {b.actionability.verdict} before ({'; '.join(b.actionability.reasons)[:120]}); "
                 f"the change edited the code so it is now exploitable" + (f" ({causes[0].fact})" if causes else "") + ".", causes)
        elif h.loose_key in b_loose:
            causes = [Cause(file=h.location.file, line=ln, hunk_id=_hunk(diff, h.location.file, ln), fact="edited line inside the vulnerable statement") for ln in overlap[:3]]
            _set(h, ChangeStatus.MODIFIED, f"The vulnerable code was edited by this change and the issue is still present ({h.message}).", causes)
        else:
            causes = [Cause(file=h.location.file, line=ln, hunk_id=_hunk(diff, h.location.file, ln), fact=_fact(h)) for ln in (_key_lines(h, head, overlap) or [h.location.start_line])]
            where = "added lines" if overlap else "code that only exists in the head revision"
            _set(h, ChangeStatus.INTRODUCED, f"New in this change: {h.message} on {where}.", causes)
        out.append(h)
    for b in base_scoped:
        if b.fingerprint in h_fp or b.loose_key in h_loose:
            continue
        rm = sorted(set(range(b.location.start_line, b.location.end_line + 1)) & removed.get(b.location.file, set()))
        b.change_status = ChangeStatus.RESOLVED
        b.change_rationale = "Present in the base revision and gone from the head revision: the change removed or fixed it."
        b.caused_by = [Cause(file=b.location.file, line=ln, hunk_id="removed", fact="line removed/replaced by the change") for ln in rm[:3]]
        out.append(b)
    seen_fp = {f.fingerprint for f in out} | {f.loose_key for f in out}
    for f in baseline:
        if f.location.file in scope_files or f.fingerprint in seen_fp or f.loose_key in seen_fp:
            continue
        copy = f.model_copy(deep=True)
        _set(copy, ChangeStatus.PRE_EXISTING_UNRELATED, "From the cached full-repository baseline; outside the selected context, not rescanned.")
        out.append(copy)
    return out


def _set(f: Finding, status: ChangeStatus, rationale: str, causes: list[Cause] | None = None) -> None:
    f.change_status = status
    f.change_rationale = rationale
    f.caused_by = causes or []


def _key_lines(f: Finding, head: RepoIndex, overlap: list[int]) -> list[int]:
    """The added lines that carry the risk: those naming a tainted value or an interpolation, else the first one."""
    if not overlap:
        return []
    marks = [p for p in f.tainted_params] + ["f\"", "f'", "def "]
    key = [ln for ln in overlap if any(m in head.line(f.location.file, ln) for m in marks)]
    return (key or overlap)[:3]


def _hunk(diff: Diff, path: str, line: int) -> str:
    h = diff.hunk_at(path, line)
    return h.id if h else "n/a"


def _fact(f: Finding) -> str:
    return {
        "sqli": "query text built from request-controlled values", "missing_auth": "route declared without the authentication dependency",
        "missing_authz": "handler uses a record identifier without the access check its neighbours call",
        "path_traversal": "unchecked path join added", "sensitive_logging": "logging of request headers added",
    }.get(f.rule_family, f.vuln_type.lower() + " introduced")


def _on_changed_path(f: Finding, head: RepoIndex, changed: set[str]) -> bool:
    fn = head.function_at(f.location.file, f.location.start_line) if f.location.file in head.files else None
    if fn is None:
        return False
    if fn.qualname in changed:
        return True
    return any(q in changed for chain in head.paths_to_entry(fn.qualname) for q in chain)


def _exposure_causes(h: Finding, b: Finding, head: RepoIndex, diff: Diff, changed: set[str]) -> list[Cause]:
    added = diff.added()
    fn = head.function_at(h.location.file, h.location.start_line)
    causes: list[Cause] = []
    if fn is None:
        return causes
    for chain in head.paths_to_entry(fn.qualname):
        if not any(q in changed for q in chain):
            continue
        for route in head.routes_for_handler(chain[0]):
            new_route = route.line in added.get(route.file, set())
            if new_route:
                causes.append(Cause(file=route.file, line=route.line, hunk_id=_hunk(diff, route.file, route.line),
                                    fact=f"new route {route.key} ({route.auth_level or 'no auth'}) reaches {fn.short}()"))
        for i in range(len(chain) - 1):
            caller = head.functions[chain[i]]
            for call in caller.calls:
                if chain[i + 1] in call.resolved and call.line in added.get(caller.file, set()):
                    skipped = ", ".join(sorted({head_short for head_short in _guards_skipped(b, head)})) or "the existing control"
                    causes.append(Cause(file=caller.file, line=call.line, hunk_id=_hunk(diff, caller.file, call.line),
                                        fact=f"new call {caller.short}() → {head.functions[chain[i + 1]].short}() bypasses {skipped}"))
    if not causes:
        for fp in diff.files:
            for hk in fp.hunks:
                if hk.added_lines():
                    causes.append(Cause(file=fp.path, line=hk.added_lines()[0], hunk_id=hk.id, fact="change on the path that raised exploitability"))
                    break
            if causes:
                break
    uniq: dict[tuple[str, int], Cause] = {(c.file, c.line): c for c in causes}
    return list(uniq.values())[:4]


def _added_in_function(f: Finding, head: RepoIndex, diff: Diff) -> list[Cause]:
    fn = head.function_at(f.location.file, f.location.start_line)
    if fn is None:
        return []
    lines = sorted(ln for ln in diff.added().get(fn.file, set()) if fn.start <= ln <= fn.end)
    return [Cause(file=fn.file, line=ln, hunk_id=_hunk(diff, fn.file, ln), fact=f"new behaviour in {fn.short}(): `{head.line(fn.file, ln)[:70]}`") for ln in lines[:2]]


def _guards_skipped(b: Finding, head: RepoIndex) -> set[str]:
    out = set()
    for e in b.evidence:
        if e.kind == "sanitizer" and "looks up" in e.detail:
            out.add(e.detail.split("()")[0] + "() lookup")
    return out


def _exposure_rationale(h: Finding, b: Finding, causes: list[Cause]) -> str:
    before = "mitigated" if b.exploitability.mitigated else ("authenticated" if b.exploitability.authenticated else "reachable")
    after = []
    if b.exploitability.mitigated and not h.exploitability.mitigated:
        after.append("the control that made it safe is bypassed on a new path")
    if b.exploitability.authenticated and h.exploitability.authenticated is False:
        after.append("it is now reachable without authentication")
    if not b.exploitability.reachable and h.exploitability.reachable:
        after.append("it is now reachable from an entry point")
    first = causes[0].fact if causes else "a change on its path"
    return (f"Exposed: the vulnerable line ({h.location.file}:{h.location.start_line}) did not change, but {first}; "
            f"before: {before}, after: {', '.join(after) or 'more exploitable'}.")


def attack_surface(base: RepoIndex, head: RepoIndex, diff: Diff, findings: list[Finding]) -> AttackSurface:
    b_routes = {r.key: r for r in base.routes}
    h_routes = {r.key: r for r in head.routes}
    s = AttackSurface()
    for key, r in h_routes.items():
        if key not in b_routes:
            s.routes_added.append(f"{key} ({'auth: ' + r.auth_level if r.auth_level else 'UNAUTHENTICATED'})")
            siblings = [x for x in head.routes if x.router_var == r.router_var and x.file == r.file and x is not r]
            for p in r.user_inputs:
                sib_types = {sp.annotation for x in siblings for sp in x.user_inputs if sp.name == p.name}
                if sib_types and p.annotation not in sib_types:
                    s.contract_changes.append(f"{key}: `{p.name}: {p.annotation}` while sibling routes use `{p.name}: {'/'.join(sorted(sib_types))}` (the framework no longer rejects non-matching input)")
        else:
            old = b_routes[key]
            if (old.auth_level or None) != (r.auth_level or None):
                s.auth_changes.append(f"{key}: auth {old.auth_level or 'none'} → {r.auth_level or 'NONE'}")
            for p in r.user_inputs:
                op = next((x for x in old.user_inputs if x.name == p.name), None)
                if op and op.annotation != p.annotation:
                    s.contract_changes.append(f"{key}: `{p.name}` type {op.annotation} → {p.annotation}")
    for key in b_routes:
        if key not in h_routes:
            s.routes_removed.append(key)
    s.contract_changes.extend(_schema_changes(base, head, diff))
    for f in findings:
        if f.change_status in {ChangeStatus.INTRODUCED, ChangeStatus.EXPOSED, ChangeStatus.MODIFIED} and f.rule_family in CODE_FAMILIES and f.exploitability.reachable:
            s.newly_reachable_sinks.append(f"{f.sink_api} in {f.location.symbol}() via {', '.join(f.exploitability.entry_points[:2])}")
    for path in diff.changed_files:
        name = path.split("/")[-1]
        if name.endswith(".tf") or name.startswith("Dockerfile") or "compose" in name:
            s.exposure_changes.append(f"{path} changed")
        if name in {"pyproject.toml", "uv.lock", "requirements.txt", "poetry.lock"}:
            s.dependency_changes.append(f"{path} changed")
    parts = []
    if s.routes_added:
        unauth = sum("UNAUTHENTICATED" in r for r in s.routes_added)
        parts.append(f"+{len(s.routes_added)} route(s)" + (f", {unauth} unauthenticated" if unauth else ""))
    if s.routes_removed:
        parts.append(f"-{len(s.routes_removed)} route(s)")
    if s.auth_changes:
        parts.append(f"{len(s.auth_changes)} auth change(s)")
    if s.newly_reachable_sinks:
        parts.append(f"{len(s.newly_reachable_sinks)} sink(s) newly reachable")
    if s.contract_changes:
        parts.append(f"{len(s.contract_changes)} API contract change(s)")
    if s.exposure_changes or s.dependency_changes:
        parts.append("deployment/dependency definitions changed")
    s.verdict = "; ".join(parts) if parts else "No attack-surface change."
    return s


def _schema_changes(base: RepoIndex, head: RepoIndex, diff: Diff) -> list[str]:
    import ast

    out = []
    for path in diff.changed_files:
        if path not in head.files or head.files[path].tree is None:
            continue
        b_tree = base.files[path].tree if path in base.files else None
        b_classes = {n.name: n for n in (b_tree.body if b_tree else []) if isinstance(n, ast.ClassDef)}
        for node in head.files[path].tree.body:  # type: ignore[union-attr]
            if not isinstance(node, ast.ClassDef) or not any("Model" in ast.unparse(bs) for bs in node.bases):
                continue
            fields = [n.target.id for n in node.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)]
            if node.name not in b_classes:
                out.append(f"new response/request model {node.name}({', '.join(fields)})")
            else:
                old = {n.target.id for n in b_classes[node.name].body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
                new = [x for x in fields if x not in old]
                if new:
                    out.append(f"{node.name} gains field(s) {', '.join(new)}")
    return out
