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
        if route.user_inputs:
            ev.append(EvidenceItem(kind="dataflow", file=route.file, line=fn.start, detail="Caller-controlled input: " + ", ".join(f"{p.name}: {p.annotation or 'Any'}" for p in route.user_inputs)))
        out.append(make_finding(
            family="missing_auth", rule_id="RIPPLE-API-NOAUTH", file=route.file, start=route.line, end=fn.start, symbol=fn.short,
            snippet=index.source(route.file, route.line, fn.start), message=f"{route.key} is reachable without authentication while its siblings require it",
            evidence=ev, sink_api=f"route:{route.key}", discriminator=route.key,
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
    tail = route.path.split("/api/")[-1]
    pat = re.compile(re.escape(route.path) + "|" + re.escape(tail))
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
