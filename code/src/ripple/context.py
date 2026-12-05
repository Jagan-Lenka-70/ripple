"""Context planner: from the changed lines to the smallest context that decides impact.

Starts from the diff hunks and expands along typed edges, each with a stated
reason: enclosing function, callers up to an entry point, callees down to
sinks, the auth guards and sibling routes of touched routes, the API contract,
the tests that exercise the change, requirement documents, configuration,
deployment/IaC, dependencies, and every other caller of a removed guard.

A budget caps items and lines; anything cut is listed with the reason.
Unresolved calls widen the scope (fail towards more context, never less).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from .diffmode import Diff
from .index import FunctionInfo, RepoIndex, Route
from .models import ContextItem, ContextStats, PrunedItem

MAX_ITEMS = 40
MAX_LOC = 3000
SINK_HINT = re.compile(r"\b(text|execute|read_text|write_text|open|subprocess|os\.system|eval|exec|pickle|yaml\.load|requests\.|httpx\.|urlopen)\b")
AUTH_HINT = re.compile(r"Depends\(|Principal|auth|token|login|require_role|permission", re.I)
GUARD_HINT = re.compile(r"resolve\(|relative_to\(|is_relative_to\(|Depends\(|require_role|escape\(|quote\(|bindparams|:\w+")
MANIFESTS = {"pyproject.toml", "uv.lock", "poetry.lock", "requirements.txt", "Pipfile", "Pipfile.lock", "package.json", "package-lock.json"}
GLOBAL_SURFACES = {"Dockerfile", "docker-compose.yml", "main.py", "auth.py", "config.py", "observability.py", "settings.py"}


@dataclass
class Plan:
    items: list[ContextItem]
    pruned: list[PrunedItem]
    stats: ContextStats
    scope_files: set[str]
    changed_functions: set[str]
    touched_routes: list[Route]
    signals: dict[str, set[str]]


class _Builder:
    def __init__(self, head: RepoIndex) -> None:
        self.head = head
        self.items: list[ContextItem] = []
        self.pruned: list[PrunedItem] = []
        self.keys: set[tuple[str, int, int]] = set()
        self.loc = 0

    def add(self, kind: str, file: str, start: int, end: int, trigger: str, rationale: str, depth: int, symbol: str | None = None, weight: float = 1.0) -> None:
        key = (file, start, end)
        if key in self.keys or file not in self.head.files:
            return
        loc = end - start + 1
        if len(self.items) >= MAX_ITEMS or self.loc + loc > MAX_LOC:
            self.pruned.append(PrunedItem(file=file, symbol=symbol, reason=f"budget reached ({MAX_ITEMS} items / {MAX_LOC} LOC); would have added: {rationale}"))
            return
        self.keys.add(key)
        self.loc += loc
        self.items.append(ContextItem(
            id=f"ctx-{len(self.items) + 1}", kind=kind, file=file, start_line=start, end_line=end, symbol=symbol,  # type: ignore[arg-type]
            trigger=trigger, rationale=rationale, depth=depth, loc=loc,
        ))


def plan_context(diff: Diff, base: RepoIndex, head: RepoIndex, scope: str = "adaptive", anchors: list[tuple[str, str]] | None = None) -> Plan:
    """Select context for ``diff``. ``scope``: changed | adaptive | full (used by the three-way evaluation)."""
    t0 = time.perf_counter()
    b = _Builder(head)
    signals: dict[str, set[str]] = {}
    changed_fns: set[str] = set()
    added = diff.added()
    removed = diff.removed()
    for fp in diff.files:
        for h in fp.hunks:
            text = "\n".join(h.text("+") + h.text("-"))
            sig = _signals(fp.path, text)
            signals[h.id] = sig
            start, end = (h.new_start, h.new_start + max(h.new_len, 1) - 1) if fp.new_path else (1, 1)
            b.add("changed_hunk", fp.path, start, end, h.id, f"changed lines (+{len(h.text('+'))}/−{len(h.text('-'))}); signals: {', '.join(sorted(sig)) or 'none'}", 0)
        for line in sorted(added.get(fp.new_path or "", set())):
            fn = head.function_at(fp.path, line)
            if fn:
                changed_fns.add(fn.qualname)
        for line in sorted(removed.get(fp.old_path or "", set())):
            fn = base.function_at(fp.old_path or "", line)
            if fn and fn.qualname in head.functions:
                changed_fns.add(fn.qualname)
    touched_routes = [r for r in head.routes if r.handler in changed_fns]
    if scope == "changed":
        return _finish(b, t0, head, scope, changed_fns, touched_routes, signals, [])
    if scope == "full":
        for rel, info in head.files.items():
            b.add("enclosing_fn", rel, 1, info.loc, "full", "full scope (control run): every file", 1)
        return _finish(b, t0, head, scope, changed_fns, touched_routes, signals, ["full scope requested"])

    for q in sorted(changed_fns):
        fn = head.functions[q]
        b.add("enclosing_fn", fn.file, fn.start, fn.end, q, f"enclosing function of changed lines: the whole of {fn.short}() is needed to follow data flow", 1, fn.short, 3)
    for q in sorted(changed_fns):
        fn = head.functions[q]
        _callees(b, head, fn, depth=1, seen=set())
        _callers(b, head, fn)
        for call in fn.calls:
            if call.resolution == "ambiguous":
                for cand in call.resolved:
                    c = head.functions[cand]
                    b.add("callee", c.file, c.start, c.end, q, f"unresolved call {call.full}() in {fn.short}(): candidate included to widen scope (fail towards more context)", 2, c.short)
    routes: dict[str, Route] = {r.key: r for r in touched_routes}
    for q in changed_fns:
        for chain in head.paths_to_entry(q):
            routes.update({r.key: r for r in head.routes_for_handler(chain[0])})
    for route in sorted(routes.values(), key=lambda r: r.line):
        _route_context(b, head, base, route)
    for q in sorted(changed_fns):
        fn = head.functions[q]
        if fn.settings_keys:
            _config(b, head, fn)
        for t in head.tests_for(function=fn.name)[:3]:
            b.add("test", t.file, t.start, t.end, q, f"test exercising {fn.short}(): used to verify any fix keeps expected behaviour", 2, t.short)
    _guard_dependents(b, diff, base, head)
    _decision_anchors(b, head, changed_fns, anchors or [])
    escalations = _deps_and_deploy(b, diff, head, bool(routes))
    return _finish(b, t0, head, scope, changed_fns, sorted(routes.values(), key=lambda r: r.line), signals, escalations)


def _signals(path: str, text: str) -> set[str]:
    out = set()
    name = path.split("/")[-1]
    if path.endswith(".md"):
        out.add("docs_only")
    if SINK_HINT.search(text):
        out.add("touches_sink")
    if AUTH_HINT.search(text):
        out.add("touches_auth")
    if "@router." in text or "@app." in text or re.search(r"@\w+\.(get|post|put|delete|patch)\(", text):
        out.add("touches_route")
    if "BaseModel" in text or "response_model" in text or re.search(r"class \w+\((Api)?Model\)", text):
        out.add("touches_api_contract")
    if re.search(r"settings\.|environ|getenv", text):
        out.add("touches_config")
    if name in MANIFESTS or re.search(r"^\s*(import|from) ", text, re.M):
        out.add("touches_deps")
    if name.endswith(".tf") or name.startswith("Dockerfile") or "compose" in name:
        out.add("touches_iac")
    if "/test" in path or name.startswith("test_"):
        out.add("touches_tests")
    return out


def _callees(b: _Builder, head: RepoIndex, fn: FunctionInfo, depth: int, seen: set[str]) -> None:
    if depth > 3:
        return
    for call in fn.calls:
        if call.resolution == "ambiguous":
            continue
        for target in call.resolved:
            if target in seen:
                continue
            seen.add(target)
            callee = head.functions[target]
            src = head.source(callee.file, callee.start, callee.end)
            has_sink = bool(SINK_HINT.search(src))
            why = "contains a sink" if has_sink else "follow data towards sinks"
            b.add("callee", callee.file, callee.start, callee.end, fn.qualname, f"called by {fn.short}() (depth {depth}): {why}", depth + 1, callee.short)
            _callees(b, head, callee, depth + 1, seen)


def _callers(b: _Builder, head: RepoIndex, fn: FunctionInfo) -> None:
    for chain in head.paths_to_entry(fn.qualname, max_depth=4):
        for depth, q in enumerate(reversed(chain[:-1]), start=1):
            caller = head.functions[q]
            route = head.routes_for_handler(q)
            why = f"route handler {route[0].key}: is the input user-controlled and is the route authenticated?" if route else f"calls {fn.short}() on the path to an entry point"
            b.add("caller", caller.file, caller.start, caller.end, fn.qualname, why, depth + 1, caller.short)


def _route_context(b: _Builder, head: RepoIndex, base: RepoIndex, route: Route) -> None:
    for p in route.params:
        if not p.dependency:
            continue
        dep_name = p.dependency.split(".")[-1]
        for q in head.by_name.get(dep_name, []):
            g = head.functions[q]
            guard = head.packs.auth_guard_for(dep_name)
            label = f"auth guard (via {guard[1]})" if guard else "dependency"
            b.add("auth", g.file, g.start, g.end, route.key, f"{label} that {route.key} relies on: verify what it enforces", 2, g.short)
    siblings = [r for r in head.routes if r.file == route.file and r.router_var == route.router_var and r is not route]
    if route.auth_level is None:
        used = {p.dependency.split(".")[-1] for s in siblings for p in s.params if p.dependency and s.requires_auth}
        for dep_name in sorted(used):
            if head.packs.auth_guard_for(dep_name) is None:
                continue
            for q in head.by_name.get(dep_name, []):
                g = head.functions[q]
                b.add("auth", g.file, g.start, g.end, route.key, f"{route.key} has NO auth dependency; this is the guard its sibling routes use ({g.short}): what the new route skips", 2, g.short)
    prefix = "/".join(route.path.split("/")[:4])
    near = [r for r in siblings if r.path.startswith(prefix)] or siblings
    for s in near[:3]:
        sfn = head.functions[s.handler]
        types = ", ".join(f"{p.name}: {p.annotation}" for p in s.user_inputs) or "no inputs"
        b.add("sibling_route", s.file, s.line, sfn.end, route.key, f"sibling route {s.key}: auth={s.auth_level or 'none'}, inputs=({types}); consistency check for {route.key}", 2, sfn.short)
    if route.response_model:
        model = route.response_model.split("[")[-1].rstrip("]").split(".")[-1]
        cls_file = head.classes.get(model)
        if cls_file:
            start, end = _class_span(head, cls_file, model)
            b.add("api_contract", cls_file, start, end, route.key, f"API contract: response model {model} of {route.key} (fields exposed to the caller)", 2, model)
    hfn = head.functions[route.handler]
    sig = ", ".join(f"{p.name}: {p.annotation or '?'}" for p in route.params)
    b.add("api_contract", route.file, route.line, hfn.start + (1 if hfn.start == route.line else 0), route.key, f"API contract: route signature ({sig}); path/param types decide what FastAPI rejects", 1, hfn.short)
    for t in head.tests_for(route=route)[:3]:
        b.add("test", t.file, t.start, t.end, route.key, f"test exercising {route.key}: run it to verify a fix keeps behaviour", 2, t.short)
    for info in head.files.values():
        if info.language == "docs" and (route.path in info.text or route.path.split("/api/")[-1] in info.text):
            line = next(i for i, ln in enumerate(info.text.splitlines(), 1) if route.path in ln or route.path.split("/api/")[-1] in ln)
            b.add("requirement_doc", info.rel, max(line - 1, 1), min(line + 4, info.loc), route.key, f"requirement document naming {route.key}: states the intended behaviour (e.g. authentication)", 2)


def _class_span(index: RepoIndex, rel: str, name: str) -> tuple[int, int]:
    import ast

    tree = index.files[rel].tree
    assert tree is not None
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node.lineno, node.end_lineno or node.lineno
    return 1, 1


def _config(b: _Builder, head: RepoIndex, fn: FunctionInfo) -> None:
    for rel, info in head.files.items():
        if info.language == "python" and "class Settings" in info.text:
            start, end = _class_span(head, rel, "Settings")
            b.add("config", rel, start, end, fn.qualname, f"{fn.short}() reads settings ({', '.join(fn.settings_keys)}): their definitions and defaults", 2, "Settings")


def _guard_dependents(b: _Builder, diff: Diff, base: RepoIndex, head: RepoIndex) -> None:
    for fp in diff.files:
        for h in fp.hunks:
            if not any(GUARD_HINT.search(t) for t in h.text("-")):
                continue
            for line in h.removed_lines():
                fn = base.function_at(fp.old_path or "", line)
                if fn is None:
                    continue
                for caller in sorted(head.callers.get(fn.qualname, ())):
                    c = head.functions[caller]
                    b.add("guard_dependents", c.file, c.start, c.end, h.id, f"removed lines in {fn.short}() looked like a guard/sanitiser: every caller relying on it is re-checked", 2, c.short)
                break


def _decision_anchors(b: _Builder, head: RepoIndex, changed: set[str], anchors: list[tuple[str, str]]) -> None:
    for decision_id, symbol in anchors:
        for q, fn in head.functions.items():
            if fn.short == symbol or q.endswith("." + symbol):
                new_callers = head.callers.get(q, set()) & changed
                if q in changed or new_callers:
                    why = "changed" if q in changed else f"called by changed code ({', '.join(head.functions[c].short for c in new_callers)})"
                    b.add("decision_anchor", fn.file, fn.start, fn.end, decision_id, f"evidence anchor of decision {decision_id} is {why}: its assumptions must be re-checked", 1, fn.short)


def _deps_and_deploy(b: _Builder, diff: Diff, head: RepoIndex, routes: bool) -> list[str]:
    escalations: list[str] = []
    names = {p.split("/")[-1] for p in diff.changed_files}
    import_changed = any("touches_deps" in _signals(fp.path, "\n".join(h.text("+") + h.text("-"))) for fp in diff.files for h in fp.hunks)
    if names & MANIFESTS or import_changed:
        for rel, info in head.files.items():
            if rel.split("/")[-1] in {"pyproject.toml", "requirements.txt"}:
                b.add("dependency", rel, 1, min(info.loc, 40), "deps", "imports or manifest changed: declared dependencies and their pins", 2)
        if names & MANIFESTS:
            escalations.append("dependency manifest changed: dependency scan widened to the whole inventory")
    if routes or names & {"Dockerfile", "docker-compose.yml"} or any(n.endswith(".tf") for n in names):
        for rel, info in head.files.items():
            if info.language in {"dockerfile", "compose", "terraform"}:
                b.add("iac", rel, 1, info.loc, "deploy", f"deployment definition ({info.language}): a route was added or changed, so the exposure rules (published ports, open ingress, root) are re-run on it", 3)
    if names & GLOBAL_SURFACES:
        escalations.append("change touches a global surface (" + ", ".join(sorted(names & GLOBAL_SURFACES)) + "): every route is in scope for auth/config checks")
    return escalations


def _finish(b: _Builder, t0: float, head: RepoIndex, scope: str, changed: set[str], routes: list[Route], signals: dict[str, set[str]], escalations: list[str]) -> Plan:
    files = {i.file for i in b.items}
    stats = ContextStats(
        files_total=len(head.files), files_in_scope=len(files), loc_total=sum(f.loc for f in head.files.values()),
        loc_in_scope=b.loc, items=len(b.items), pruned=len(b.pruned), planning_ms=round((time.perf_counter() - t0) * 1000, 1),
        scope_mode=scope, escalations=escalations,  # type: ignore[arg-type]
    )
    return Plan(items=b.items, pruned=b.pruned, stats=stats, scope_files=files, changed_functions=changed, touched_routes=routes, signals=signals)
