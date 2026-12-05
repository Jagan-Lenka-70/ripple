"""Route-level rules: authentication on entry points, judged against siblings.

A route without an auth guard is only a finding when the surrounding API says
it should have one: its sibling routes are authenticated, or a requirement
document names the route together with authentication. Login and probe paths
are handled separately (probes become ``needs_context``).
"""

from __future__ import annotations

import re

from ..findings import make_finding
from ..index import RepoIndex, Route
from ..models import EvidenceItem, Finding
from ..structure import refusal


def scan_routes(index: RepoIndex, files: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    probes = set(index.packs.fastapi["probe_paths"])
    logins = set(index.packs.fastapi["login_paths"])
    public = set(index.packs.fastapi.get("public_path_markers", []))
    probe_segments = set(index.packs.fastapi.get("probe_segments", []))
    for route in index.routes:
        if route.auth_level is not None or (files is not None and route.file not in files):
            continue
        segments = [seg for seg in route.path.lower().split("/") if seg and not seg.startswith("{")]
        if any(route.path.endswith(p) for p in logins) or any(m in segments for m in public):
            continue
        fn = index.functions[route.handler]
        if route.path in probes or (segments and segments[-1] in probe_segments and route.method in {"GET", "HEAD"}):
            out.append(_probe(index, route))
            continue
        siblings = [r for r in index.routes if r is not route and r.file == route.file and r.router_var == route.router_var]
        guarded = [r for r in siblings if r.requires_auth]
        docs = _requirement_docs(index, route)
        # Guarded siblings are a convention only when they are the majority; a few guarded pages among many
        # public ones say nothing about this route.
        if len(guarded) * 2 < len(siblings):
            guarded = []
        if not guarded and not docs:
            continue
        ev = [EvidenceItem(kind="auth", file=route.file, line=route.line, detail=f"{route.key} declares no authentication dependency", code=index.line(route.file, fn.start))]
        if guarded:
            names = ", ".join(r.key for r in guarded[:4])
            ev.append(EvidenceItem(kind="auth", file=route.file, line=guarded[0].line, detail=f"{len(guarded)}/{len(siblings)} sibling routes on the same router require authentication ({names}…)"))
            if guarded[0].auth_evidence:
                ev.append(EvidenceItem(kind="pack", detail=f"Auth guard recognised via {guarded[0].auth_evidence}"))
        for doc_file, line, text in docs:
            ev.append(EvidenceItem(kind="doc", file=doc_file, line=line, detail=f"Requirement: {text.strip()[:160]}"))
        if route.router_var.startswith("openapi@"):
            ev.append(EvidenceItem(kind="auth", file=route.router_var.removeprefix("openapi@"), detail=(
                f"The API contract gives {route.key} no security requirement. If it is meant to be public, write `security: []` on the "
                "operation so the contract says so and Ripple stops reporting it; otherwise add the scheme its siblings use")))
        if route.user_inputs:
            ev.append(EvidenceItem(kind="dataflow", file=route.file, line=fn.start, detail="Caller-controlled input: " + ", ".join(f"{p.name}: {p.annotation or 'Any'}" for p in route.user_inputs)))
        out.append(make_finding(
            family="missing_auth", rule_id="RIPPLE-API-NOAUTH", file=route.file, start=route.line, end=fn.start, symbol=fn.short,
            snippet=index.source(route.file, route.line, fn.start), message=f"{route.key} is reachable without authentication while its siblings require it",
            evidence=ev, sink_api=f"route:{route.key}", discriminator=route.key,
        ))
    return out


# ---------------------------------------------------------------- missing authorisation (CWE-862)
def _access_checks(index: RepoIndex) -> dict[str, tuple[str, int, str]]:
    """Functions that decide whether the caller may touch a record: qualname -> (file, line, how it refuses).

    Found by structure (the function takes arguments and refuses with 403 or a permission error), or named in
    the profile under ``authorization_checks``. Route handlers and authentication guards are not access checks.
    """
    handlers = {r.handler for r in index.routes}
    named = {str(e["function"] if isinstance(e, dict) else e) for e in index.packs.org.get("authorization_checks", [])
             if not isinstance(e, dict) or e.get("status", "approved") in {"approved", "reproduced"}}
    out: dict[str, tuple[str, int, str]] = {}
    for qual, fn in index.functions.items():
        if fn.is_test or qual in handlers or index.packs.auth_guard_for(fn.name):
            continue
        if any(qual.endswith(n) or fn.short == n for n in named):
            out[qual] = (fn.file, fn.start, f"named in {index.packs.org_path}: authorization_checks")
            continue
        if not [p for p in fn.params if p.name not in {"self", "cls"}]:
            continue
        hit = refusal(fn.node, codes=(403,))
        if hit:
            out[qual] = (fn.file, hit[0], hit[1])
    return out


def _checks_called(index: RepoIndex, handler: str, checks: dict[str, tuple[str, int, str]]) -> dict[str, int]:
    """Access checks a handler reaches directly or through one call: qualname -> line in the handler."""
    found: dict[str, int] = {}
    for call in index.functions[handler].calls:
        for callee in call.resolved:
            if callee in checks:
                found.setdefault(callee, call.line)
            elif callee in index.functions:
                for inner in index.functions[callee].calls:
                    for deeper in inner.resolved:
                        if deeper in checks:
                            found.setdefault(deeper, call.line)
    return found


def _resource(path: str) -> str | None:
    """The collection a route addresses: the segment before its first identifier (/api/v1/orders/{order_id} -> orders)."""
    segments = [s for s in path.split("/") if s]
    first = next((i for i, s in enumerate(segments) if s.startswith("{")), None)
    return segments[first - 1] if first else None


def scan_authorization(index: RepoIndex, files: set[str] | None = None) -> list[Finding]:
    """A handler that takes a record identifier and skips the access check most of its neighbours make.

    Nothing here names a helper. The convention is read from the repository: among the authenticated handlers
    on one collection, the ones that take an identifier, which access check do at least half of them call?
    A handler in that group that calls no access check at all is reported, with the neighbours as evidence.
    """
    checks = _access_checks(index)
    if not checks:
        return []
    groups: dict[tuple[str, str, str], dict[str, Route]] = {}
    for route in index.routes:
        resource = _resource(route.path)
        if resource and route.requires_auth and route.handler in index.functions:
            groups.setdefault((route.file, route.router_var, resource), {}).setdefault(route.handler, route)
    out: list[Finding] = []
    for (_file, _router, resource), members in groups.items():
        if len(members) < 3:
            continue
        called = {handler: _checks_called(index, handler, checks) for handler in members}
        for check in sorted(set().union(*called.values())):
            callers = [h for h in members if check in called[h]]
            if len(callers) < 2 or len(callers) * 2 < len(members):
                continue
            helper = index.functions[check]
            where, line, how = checks[check]
            for handler, route in members.items():
                if called[handler] or (files is not None and route.file not in files):
                    continue   # it makes some access check, or it is outside the scope of this scan
                fn = index.functions[handler]
                ids = ", ".join(re.findall(r"\{(\w+)", route.path))
                first = index.functions[callers[0]]
                names = ", ".join(f"{index.functions[h].short}()" for h in callers[:4])
                out.append(make_finding(
                    family="missing_authz", rule_id="RIPPLE-API-NOAUTHZ", file=route.file, start=route.line, end=fn.start, symbol=fn.short,
                    snippet=index.source(route.file, route.line, fn.start),
                    message=f"{route.key} uses {ids} without the access check its neighbours make ({helper.short}())",
                    evidence=[
                        EvidenceItem(kind="auth", file=route.file, line=fn.start, detail=f"{fn.short}() takes {ids} and reaches no access check", code=index.line(route.file, fn.start)),
                        EvidenceItem(kind="auth", file=first.file, line=called[callers[0]][check],
                                     detail=f"{len(callers)} of {len(members)} handlers on /{resource}/{{…}} call {helper.short}() before using the identifier ({names})",
                                     code=index.line(first.file, called[callers[0]][check])),
                        EvidenceItem(kind="code", file=where, line=line, detail=f"{helper.short}() is an access check: {how}", code=index.line(where, line)),
                    ],
                    sink_api=f"route:{route.key}", discriminator=route.key,
                ))
    return out


def _probe(index: RepoIndex, route: Route) -> Finding:
    fn = index.functions[route.handler]
    ev = [EvidenceItem(kind="auth", file=route.file, line=route.line, detail=f"{route.key} is unauthenticated (operational probe)", code=index.line(route.file, route.line))]
    if any(p.dependency and "session" in p.dependency.lower() for p in fn.params):
        ev.append(EvidenceItem(kind="code", file=route.file, line=fn.start, detail="The probe opens a database connection on every call"))
    for doc_file, line, text in _mentions(index, r"(?i)(gateway|probe)"):
        ev.append(EvidenceItem(kind="doc", file=doc_file, line=line, detail=f"Deployment note: {text.strip()[:160]}"))
        break
    f = make_finding(
        family="probe_exposure", rule_id="RIPPLE-API-PROBE", file=route.file, start=route.line, symbol=fn.short,
        snippet=index.line(route.file, route.line), message=f"Probe {route.key} is unauthenticated; exposure depends on the gateway",
        evidence=ev, sink_api=f"route:{route.key}", discriminator=route.key,
    )
    fact = index.packs.deployment_fact("gateway_owns_probes")
    if fact is True:
        f.actionability.verdict = "likely_non_actionable"
        f.actionability.reasons.append(f"org pack states the gateway owns probe exposure ({index.packs.org_path})")
        f.disposition = "non_actionable"
    else:
        f.actionability.verdict = "needs_context"
        f.disposition = "needs_context"
        f.actionability.confirmation_question = "Does the gateway keep this probe off the public route table? (record deployment.gateway_owns_probes in org.yaml)"
        f.actionability.assumptions.append("gateway_owns_probe_exposure")
    return f


def _requirement_docs(index: RepoIndex, route: Route) -> list[tuple[str, int, str]]:
    # The document must name this route: its path as a whole token, and specific enough to mean this route
    # ("/" or "/about" appear in any document).
    tail = route.path.split("/api/")[-1]
    names = [p for p in {route.path, tail} if len([s for s in p.split("/") if s and not s.startswith("{")]) >= 2 and len(p) >= 8]
    if not names:
        return []
    pat = re.compile("|".join(r"(?<![\w/{}-])" + re.escape(p) + r"(?![\w/{}-])" for p in sorted(names, key=len, reverse=True)))
    out = []
    for info in index.files.values():
        if info.language != "docs":
            continue
        lines = info.text.splitlines()
        for i, line in enumerate(lines, 1):
            if pat.search(line):
                window = " ".join(lines[i - 1:i + 3])
                if re.search(r"(?i)authenticat|bearer|authoriz", window):
                    sentence = next((ln for ln in lines[i - 1:i + 3] if re.search(r"(?i)authenticat|bearer", ln)), line)
                    out.append((info.rel, i, sentence))
                    break
    return out


def _mentions(index: RepoIndex, pattern: str) -> list[tuple[str, int, str]]:
    rx = re.compile(pattern)
    return [
        (info.rel, i, line)
        for info in index.files.values() if info.language == "docs"
        for i, line in enumerate(info.text.splitlines(), 1) if rx.search(line) and len(line) > 30
    ]
