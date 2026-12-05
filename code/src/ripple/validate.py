"""Validators: decide reachability, authentication, input control and mitigation.

Every validator writes evidence; nothing is decided silently. The results feed
contextual CVSS, confidence, and the base-vs-head exploitability comparison
that produces "exposed by the change".
"""

from __future__ import annotations

import ast

from .index import FunctionInfo, RepoIndex, Route
from .models import EvidenceItem, Finding
from .scanners.python_rules import _param_deps

ROUTE_FAMILIES = {"missing_auth", "missing_authz", "probe_exposure"}
CODE_FAMILIES = {"sqli", "cmdi", "code_injection", "deserialization", "path_traversal", "ssrf", "xss"}
# Evidence text when no path is found. Reachability is then UNKNOWN, not "unreachable": the call graph is name-based.
NO_PATH_FOUND = "Reachability not determined: no call path from an HTTP entry point to"


def validate(findings: list[Finding], index: RepoIndex) -> None:
    for f in findings:
        if index.files.get(f.location.file) and index.files[f.location.file].is_test and f.actionability.verdict != "likely_non_actionable":
            f.actionability.verdict = "likely_non_actionable"
            f.actionability.reasons.append("Test or fixture code: not part of the deployed service.")
            f.disposition = "non_actionable"
        deploy_dirs = set(index.packs.web.get("deploy_time_directories", []))
        if f.rule_family in CODE_FAMILIES and deploy_dirs & set(f.location.file.split("/")[:-1]) and f.actionability.verdict == "actionable":
            where = next(d for d in f.location.file.split("/")[:-1] if d in deploy_dirs)
            f.actionability.verdict = "likely_non_actionable"
            f.actionability.reasons.append(f"Deploy-time script (under {where}/): it runs when the schema is migrated, with values written in the script, not with request data.")
            f.disposition = "non_actionable"
            f.exploitability.reachable = False
            continue
        if f.rule_family in ROUTE_FAMILIES:
            _route_finding(f, index)
            continue
        if f.rule_family == "external" and f.actionability.verdict == "actionable":
            # Imported result for a pattern Ripple has no rule for: kept and shown, but Ripple cannot confirm it.
            f.actionability.verdict = "needs_context"
            f.actionability.reasons.append(f"Reported only by {', '.join(f.tools)}; Ripple has no rule for this pattern, so it cannot confirm "
                                           "whether it is exploitable here.")
            f.actionability.confirmation_question = "Does the imported scanner's guidance apply to this code as deployed?"
        fn = _function_for(f, index)
        if fn is None:
            continue
        chains = [[fn.qualname]] if index.routes_for_handler(fn.qualname) else index.paths_to_entry(fn.qualname)
        if not chains and (hook := _framework_hook(fn, index)):
            _apply_hook(f, fn, hook)
            continue
        if not chains:
            f.exploitability.reachable = None
            f.evidence.append(EvidenceItem(kind="dataflow", file=fn.file, line=fn.start,
                                           detail=f"{NO_PATH_FOUND} {fn.short}() was found. The call graph follows names, so dynamic dispatch, "
                                                  "registries and framework callbacks it does not know are not seen: this is not proof that the code is unreachable"))
            if f.rule_family in CODE_FAMILIES and f.actionability.verdict == "actionable" and not index.callers.get(fn.qualname):
                f.actionability.verdict = "needs_context"
                f.disposition = "needs_context"
                f.actionability.reasons.append(f"Nothing in the repository calls {fn.short}().")
                f.actionability.confirmation_question = (f"Is {fn.short}() still used, for example by a job, a script or dynamic dispatch? "
                                                         "If it is, fix it; if not, remove it.")
            continue
        _apply_chains(f, fn, chains, index)


def _function_for(f: Finding, index: RepoIndex) -> FunctionInfo | None:
    if f.location.file not in index.files or index.files[f.location.file].language != "python":
        return None
    return index.function_at(f.location.file, f.location.start_line)


def _framework_hook(fn: FunctionInfo, index: RepoIndex) -> str | None:
    """``@app.errorhandler(404)``, ``@app.before_request``, ``@app.middleware("http")``...: the framework calls it, no route needed."""
    hooks = set(index.packs.web.get("framework_hooks", []))
    for dec in fn.node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in hooks:
            return ast.unparse(dec)
    return None


def _apply_hook(f: Finding, fn: FunctionInfo, hook: str) -> None:
    exp = f.exploitability
    exp.reachable = True
    exp.entry_points = [f"@{hook}"]
    exp.authenticated = False          # error handlers and request hooks run for any caller, signed in or not
    if f.tainted_params:
        exp.user_controlled_input = "request" in f.tainted_params or None
    exp.attack_path = [f"@{hook} (framework hook, any caller)", f"{fn.short}()", f"{f.sink_api or 'sink'} [sink]"]
    f.evidence.append(EvidenceItem(kind="dataflow", file=fn.file, line=fn.start,
                                   detail=f"{fn.short}() runs as a framework hook (@{hook}): the framework calls it for any request that triggers it, "
                                          "so it is reachable without a route"))


def _route_finding(f: Finding, index: RepoIndex) -> None:
    key = (f.sink_api or "").removeprefix("route:")
    route = next((r for r in index.routes if r.key == key), None)
    if route is None:
        return
    f.exploitability.reachable = True
    f.exploitability.entry_points = [route.key]
    f.exploitability.authenticated = False
    f.exploitability.user_controlled_input = bool(route.user_inputs)
    f.exploitability.attack_path = [f"{route.key} (no auth guard)", f"{index.functions[route.handler].short}()"]
    if f.rule_family == "missing_authz":   # the caller is signed in; what is missing is the check on the record
        f.exploitability.authenticated = route.requires_auth
        f.exploitability.user_controlled_input = True
        f.exploitability.attack_path = [f"{route.key} ({'auth: ' + str(route.auth_level) if route.requires_auth else 'NO AUTH'})",
                                        f"{index.functions[route.handler].short}() [no access check on the record]"]


def _apply_chains(f: Finding, fn: FunctionInfo, chains: list[list[str]], index: RepoIndex) -> None:
    exp = f.exploitability
    exp.reachable = True
    routes: list[Route] = [r for c in chains for r in index.routes_for_handler(c[0])]
    exp.entry_points = sorted({r.key for r in routes})
    exp.authenticated = all(r.requires_auth for r in routes) if routes else None
    controlled_any = False
    unguarded_chains = 0
    best_path: list[str] = []
    for chain in chains:
        route_list = index.routes_for_handler(chain[0])
        controlled, flow = _stitch(chain, f.tainted_params, index)
        guard = _lookup_guard(chain, f, index) if f.rule_family == "path_traversal" else None
        if guard is None:
            unguarded_chains += 1
        else:
            f.evidence.append(guard)
        controlled_any = controlled_any or controlled
        for route in route_list:
            steps = [f"{route.key} ({'auth: ' + route.auth_level if route.requires_auth else 'NO AUTH'})"]
            steps += [f"{index.functions[q].short}()" for q in chain]
            steps.append(f"{f.sink_api or 'sink'} [sink]")
            if not best_path or (not route.requires_auth and "NO AUTH" not in best_path[0]):
                best_path = steps
            f.evidence.append(EvidenceItem(
                kind="dataflow", file=route.file, line=route.line,
                detail=f"Reachable from {route.key} ({route.auth_level if route.requires_auth else 'no authentication'}): " + " → ".join(steps[1:]) + (f"; caller input flows: {flow}" if flow else ""),
            ))
    exp.attack_path = best_path
    exp.user_controlled_input = controlled_any if f.tainted_params else None
    if f.rule_family == "path_traversal" and unguarded_chains == 0:
        exp.mitigated = True
        f.actionability.verdict = "likely_non_actionable"
        f.actionability.reasons.append(
            "Mitigated by a control on every path: each caller first requires a stored record for the same name and stops when none exists; "
            "records are only created by the containment-checked write path."
        )
        callers = sorted({index.functions[c[-2]].short for c in chains if len(c) > 1})
        f.actionability.assumptions.append(f"only_called_via({fn.short}, {', '.join(callers)})")
        f.disposition = "non_actionable"
    if f.actionability.verdict == "likely_non_actionable" and f.disposition == "false_positive":
        exp.mitigated = True


def _stitch(chain: list[str], tainted: list[str], index: RepoIndex) -> tuple[bool, str]:
    """Follow tainted parameters from the sink function up to the route handler."""
    if not tainted:
        return False, ""
    current = set(tainted)
    sink_fn = index.functions[chain[-1]]
    trail = [f"{sink_fn.short}({', '.join(sorted(current))})"]
    if "request" in current and not any(p.name == "request" for p in sink_fn.params):
        return True, trail[0] + " ← request data read in this function"
    for i in range(len(chain) - 1, 0, -1):
        callee = index.functions[chain[i]]
        caller = index.functions[chain[i - 1]]
        callee_params = [p.name for p in callee.params if p.name not in {"self", "cls"}]
        deps = _param_deps(caller)
        mapped: set[str] = set()
        for call in caller.calls:
            if callee.qualname not in call.resolved:
                continue
            for pos, names in enumerate(call.positional):
                if pos < len(callee_params) and callee_params[pos] in current:
                    mapped.update(*(deps.get(n, {n}) for n in names))
            for kw, names in call.keywords.items():
                if kw in current:
                    mapped.update(*(deps.get(n, {n}) for n in names))
        current = mapped & ({p.name for p in caller.params} | set(deps))
        if not current:
            return False, " ← ".join(trail)
        trail.append(f"{caller.short}({', '.join(sorted(current))})")
        if "request" in current and not any(p.name == "request" for p in caller.params):
            return True, " ← ".join(trail) + " ← request data read in this function"
    routes = index.routes_for_handler(chain[0])
    inputs = {p.name for r in routes for p in r.user_inputs} | {"request"}
    hit = current & inputs
    if hit:
        trail[-1] += " ← request data" if hit == {"request"} else " ← request " + ", ".join(sorted(hit - {"request"}))
    return bool(hit), " ← ".join(trail)


def _lookup_guard(chain: list[str], f: Finding, index: RepoIndex) -> EvidenceItem | None:
    """Does a caller require a stored record for the same value before calling the sink?"""
    if len(chain) < 2:
        return None
    sink = index.functions[chain[-1]]
    caller = index.functions[chain[-2]]
    call_lines = [c.line for c in caller.calls if sink.qualname in c.resolved]
    if not call_lines:
        return None
    first_call = min(call_lines)
    passed = {n for c in caller.calls if sink.qualname in c.resolved for n in c.arg_names}
    looked_up: dict[str, int] = {}
    for node in ast.walk(caller.node):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and node.lineno < first_call:
            args = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
            if args & passed:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        looked_up[t.id] = node.lineno
    for node in ast.walk(caller.node):
        if isinstance(node, ast.If) and node.lineno < first_call:
            test = ast.unparse(node.test)
            raises = any(isinstance(n, ast.Raise) for n in ast.walk(node))
            for var, line in looked_up.items():
                if raises and (test == f"{var} is None" or test == f"not {var}"):
                    return EvidenceItem(
                        kind="sanitizer", file=caller.file, line=line,
                        detail=f"{caller.short}() looks up a stored record for the same name (line {line}) and raises when it is missing (line {node.lineno}) before calling {sink.short}()",
                        code=index.line(caller.file, line),
                    )
    return None
