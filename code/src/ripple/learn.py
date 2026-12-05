"""`ripple learn`: write down what this repository calls things, so the commit check can use it.

A scanner misses most often because it does not know a repository's own names: the in-house guard, the
wrapper around the database driver, the shared library whose source is elsewhere. `learn` reads the
repository and writes those names to a profile (``.ripple/org.yaml``), which every later scan loads.

Three sources, in order of trust:

1. **The code itself** (no approval needed, nothing written that changes a verdict): route styles, in-house
   wrappers that pass a parameter straight to a known sink, calls Ripple cannot follow.
2. **A finding somebody else already made** (``--from findings.sarif|csv``): for each finding Ripple did not
   report, try the calls on that line as a sink of that weakness. An entry is kept as ``reproduced`` only when
   Ripple then reports the finding itself. This is the ratchet: a miss becomes a check for every later change.
3. **A proposal** (authentication guards found by structure, sinks labelled by a local model): written as
   ``proposed``. A proposed entry has **no effect** on any scan until a person approves it by name.

The rule behind the statuses: an entry that can only add findings may be admitted by evidence; an entry that
can remove findings (a guard) needs a person.
"""

from __future__ import annotations

import ast
import csv
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .catalog import CWE_FAMILY
from .engine import ScanOptions, full_scan, ripple_home
from .index import GUARD_WRAPPERS, PLAIN_DECORATORS, RepoIndex, _call_name, _walk_own
from .models import Finding
from .packs import Packs, load_packs
from .scanners.external import import_sarif
from .scanners.python_rules import _param_deps, derived_sinks

SINK_FAMILIES = ("sqli", "cmdi", "code_injection", "deserialization", "path_traversal", "ssrf")
FRAMEWORKS_READ = {"fastapi": "FastAPI", "starlette": "Starlette", "flask": "Flask", "django": "Django"}
FRAMEWORKS_NOT_READ = {"aiohttp": "aiohttp", "tornado": "Tornado", "sanic": "Sanic", "falcon": "Falcon", "bottle": "Bottle", "pyramid": "Pyramid"}
REJECT_NAMES = ("PermissionDenied", "Unauthorized", "Forbidden", "NotAuthenticated", "AuthenticationFailed", "HttpResponseForbidden")
PLAIN_BASES = {"View", "APIView", "MethodView", "object", "Resource", "TemplateView", "ListView", "DetailView", "GenericAPIView", "ViewSet", "ModelViewSet"}
# Calls that are never a sink of the families above; kept out of the "cannot follow" list and of model prompts.
NOT_A_SINK = {"str", "int", "float", "bool", "len", "list", "dict", "set", "tuple", "print", "repr", "format", "join", "get", "append",
              "extend", "items", "keys", "values", "lower", "upper", "strip", "split", "replace", "encode", "decode", "isinstance",
              "jsonify", "JsonResponse", "JSONResponse", "HttpResponse", "render", "render_template", "HTTPException", "Response",
              "debug", "info", "warning", "error", "exception", "critical", "log", "sorted", "min", "max", "sum", "range", "enumerate",
              "dumps", "loads", "getattr", "hasattr", "abort", "redirect", "url_for", "model_dump", "model_validate", "isoformat", "add",
              "commit", "refresh", "flush", "close", "startswith", "endswith", "update", "pop", "any", "all", "zip", "map", "filter"}
BROAD = 10  # a learned sink that adds more findings than this elsewhere waits for a person
HEADER = """# Repository profile for Ripple. Written by `ripple learn`; review it like any other change.
#   status: proposed    written down only. It has NO effect on a scan until a person approves it.
#   status: reproduced  admitted because Ripple re-found a known finding with it (see evidence).
#   status: approved    approved by the person in approved_by.
# An entry without a status was written by hand and is in effect.
"""


@dataclass
class LearnReport:
    repo: str
    profile_path: str
    written: bool = False
    files: int = 0
    routes: int = 0
    routes_with_auth: int = 0
    frameworks: list[str] = field(default_factory=list)
    frameworks_not_read: list[str] = field(default_factory=list)
    wrappers: list[dict[str, Any]] = field(default_factory=list)
    guards: list[dict[str, Any]] = field(default_factory=list)          # every guard candidate, with status
    not_guards: list[dict[str, Any]] = field(default_factory=list)      # seen on routes, no rejection found
    guard_effect: dict[str, list[str]] = field(default_factory=dict)    # what approving the proposals changes
    ratchet: list[dict[str, Any]] = field(default_factory=list)         # one row per imported finding
    unknown_calls: list[dict[str, Any]] = field(default_factory=list)   # calls that receive caller data and are in no list
    model: dict[str, Any] = field(default_factory=dict)
    approved: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


# ---------------------------------------------------------------- profile file
def read_profile(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Profile {path} must be a YAML mapping")
    return data


def write_profile(profile: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(HEADER + yaml.safe_dump(profile, sort_keys=False, allow_unicode=True, width=160), encoding="utf-8")


def _guard_name(guard: dict[str, Any]) -> str:
    return str(guard.get("decorator") or guard.get("dependency") or guard.get("dependency_factory") or guard.get("class") or "")


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def _scan(repo: Path, profile: dict[str, Any]) -> list[Finding]:
    """Ripple's own findings on the repository with ``profile`` in force (no external scanner, nothing stored)."""
    with tempfile.TemporaryDirectory() as tmp:
        trial = Path(tmp) / "org.yaml"
        trial.write_text(yaml.safe_dump(profile or {"name": "none"}, sort_keys=False), encoding="utf-8")
        result = full_scan(repo, ScanOptions(org_pack=str(trial), use_bandit=False, memory_home=Path(tmp) / "memory"))
    return [f for f in result.findings if f.origin != "imported_sarif"]


def _key(f: Finding) -> tuple[str, str, str]:
    return f.rule_family, f.location.file, f.location.symbol or str(f.location.start_line)


def _where(f: Finding) -> str:
    return f"{f.rule_family} at {f.location.file}:{f.location.start_line}" + (f" in {f.location.symbol}()" if f.location.symbol else "")


# ---------------------------------------------------------------- 1. what the code shows
def _frameworks(index: RepoIndex) -> tuple[list[str], list[str]]:
    roots: set[str] = set()
    for info in index.files.values():
        if info.tree is None or info.is_test:
            continue
        for node in ast.walk(info.tree):
            if isinstance(node, ast.Import):
                roots.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                roots.add(node.module.split(".")[0])
    return sorted(v for k, v in FRAMEWORKS_READ.items() if k in roots), sorted(v for k, v in FRAMEWORKS_NOT_READ.items() if k in roots)


def _wrappers(index: RepoIndex) -> list[dict[str, Any]]:
    return [{"function": d.name, "family": "sqli", "evidence": d.evidence} for d in derived_sinks(index, "sqli").values()]


def _unknown_calls(index: RepoIndex, limit: int = 15) -> list[dict[str, Any]]:
    """Calls into code outside the repository that receive caller data and that no sink list names."""
    known = set().union(*(index.packs.sinks(f) for f in SINK_FAMILIES)) | set(derived_sinks(index, "sqli"))
    known_short = {n.split(".")[-1] for n in known}
    seen: dict[str, dict[str, Any]] = {}
    libraries: dict[str, dict[str, str]] = {}   # per file: imported name -> top-level package it comes from
    for rel, info in index.files.items():
        names: dict[str, str] = {}
        for node in ast.walk(info.tree) if info.tree is not None else []:
            if isinstance(node, ast.Import):
                names.update({(a.asname or a.name).split(".")[0]: a.name.split(".")[0] for a in node.names})
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.update({(a.asname or a.name): node.module.split(".")[0] for a in node.names})
        libraries[rel] = {k: v for k, v in names.items() if v not in sys.stdlib_module_names}
    for fn in index.functions.values():
        if fn.is_test:
            continue
        deps = _param_deps(fn)
        for call in fn.calls:
            if call.resolved or call.name in NOT_A_SINK or call.name in known_short or call.name.startswith("_") or call.name[:1].isupper():
                continue
            # a call into an imported third-party or shared package whose first argument carries caller data
            if "(" in call.full or call.full.split(".")[0] not in libraries.get(fn.file, {}):
                continue
            if not call.positional or not any(deps.get(n) for n in call.positional[0]):
                continue
            row = seen.setdefault(call.full, {"call": call.full, "sites": 0, "example": f"{fn.file}:{call.line}", "code": index.line(fn.file, call.line).strip()[:160]})
            row["sites"] += 1
    return sorted(seen.values(), key=lambda r: (-r["sites"], r["call"]))[:limit]


# ---------------------------------------------------------------- 3a. guard proposals (structure, then a person)
def _const(node: ast.AST | None) -> Any:
    return node.value if isinstance(node, ast.Constant) else None


def _rejects(node: ast.AST) -> tuple[int, str] | None:
    """Does this definition refuse a request? Returns (line, how) for the first refusal found."""
    for n in ast.walk(node):
        if isinstance(n, ast.Raise) and n.exc is not None:
            text = ast.unparse(n.exc)
            if any(k in text for k in REJECT_NAMES) or re.search(r"\b40[13]\b|HTTP_40[13]", text):
                return n.lineno, f"raises {text[:60]}"
        elif isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple) and n.value.elts and _const(n.value.elts[-1]) in (401, 403):
            return n.lineno, f"answers {_const(n.value.elts[-1])}"
        elif isinstance(n, ast.Call):
            name = (_call_name(n.func) or "").split(".")[-1]
            if name == "abort" and n.args and _const(n.args[0]) in (401, 403):
                return n.lineno, f"abort({_const(n.args[0])})"
            if name == "HttpResponseForbidden":
                return n.lineno, "answers 403"
            if name == "redirect" and "login" in ast.unparse(n).lower():
                return n.lineno, "redirects to the login page"
            status = next((_const(k.value) for k in n.keywords if k.arg in {"status", "status_code"}), None)
            if status in (401, 403):
                return n.lineno, f"answers {status}"
    return None


def _definition(index: RepoIndex, name: str, classes: dict[str, tuple[str, ast.ClassDef]]) -> tuple[str | None, tuple[int, str, str] | None]:
    """Where ``name`` is defined in this repository and, when it refuses requests, (line, how, file)."""
    for qual in index.by_name.get(name, []):
        fn = index.functions[qual]
        if fn.is_test:
            continue
        hit = _rejects(fn.node)
        if hit:
            return f"{fn.file}:{fn.start}", (*hit, fn.file)
        for call in fn.calls:  # one level down: a guard that delegates the refusal to a helper
            for callee in call.resolved:
                inner = index.functions[callee]
                hit = _rejects(inner.node)
                if hit:
                    return f"{fn.file}:{fn.start}", (*hit, inner.file)
        return f"{fn.file}:{fn.start}", None
    if name in classes:
        file, node = classes[name]
        hit = _rejects(node)
        return f"{file}:{node.lineno}", (*hit, file) if hit else None
    return None, None


def _imported_from(index: RepoIndex, file: str, name: str) -> str | None:
    tree = index.files[file].tree if file in index.files else None
    for node in ast.walk(tree) if tree is not None else []:
        if isinstance(node, ast.ImportFrom) and any((a.asname or a.name) == name for a in node.names):
            return ("." * node.level) + (node.module or "")
    return None


def _markers(index: RepoIndex, classes: dict[str, tuple[str, ast.ClassDef]]) -> dict[str, dict[str, Any]]:
    """Every decorator, dependency, base class and permission class seen on a route handler."""
    seen: dict[str, dict[str, Any]] = {}

    def note(name: str, kind: str, handler: str, file: str) -> None:
        row = seen.setdefault(name, {"name": name, "kind": kind, "handlers": set(), "file": file})
        row["handlers"].add(handler)

    for route in index.routes:
        fn = index.functions.get(route.handler)
        if fn is None:
            continue
        for dec in fn.node.decorator_list:
            short = (_call_name(dec.func if isinstance(dec, ast.Call) else dec) or "").split(".")[-1]
            if not short or short in index.packs.route_decorators or short in PLAIN_DECORATORS:
                continue
            if short in GUARD_WRAPPERS and isinstance(dec, ast.Call):
                for arg in dec.args:
                    for n in ast.walk(arg):
                        if isinstance(n, ast.Name):
                            note(n.id, "decorator", route.handler, fn.file)
            else:
                note(short, "decorator", route.handler, fn.file)
        for dep in route.dependencies:
            note(dep.split(".")[-1], "dependency", route.handler, fn.file)
        if fn.cls and fn.cls in classes:
            cls = classes[fn.cls][1]
            for base in cls.bases:
                short = (_call_name(base) or "").split(".")[-1]
                if short and short not in PLAIN_BASES:
                    note(short, "class", route.handler, fn.file)
            for stmt in cls.body:
                if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id in {"permission_classes", "authentication_classes"} for t in stmt.targets):
                    for n in ast.walk(stmt.value):
                        if isinstance(n, ast.Name):
                            note(n.id, "class", route.handler, fn.file)
    return seen


def guard_candidates(index: RepoIndex, profile: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(candidates with evidence, markers seen on routes that are not proposed)."""
    classes = {n.name: (info.rel, n) for info in index.files.values() if info.tree is not None and not info.is_test
               for n in ast.walk(info.tree) if isinstance(n, ast.ClassDef)}
    handlers = {r.handler for r in index.routes}
    in_profile = {_guard_name(g).split(".")[-1]: g for g in profile.get("auth_guards", [])}
    plain = Packs(fastapi=index.packs.fastapi, python=index.packs.python, web=index.packs.web)  # built-in lists alone
    candidates, others = [], []
    for row in sorted(_markers(index, classes).values(), key=lambda r: (-len(r["handlers"]), r["name"])):
        name, used = row["name"], len(row["handlers"])
        defined, refusal = _definition(index, name, classes)
        by_name = plain.auth_guard_for(name)
        source = defined or (f"imported from {_imported_from(index, row['file'], name)}" if _imported_from(index, row["file"], name) else "not defined in this repository")
        parts = [f"{row['kind']} on {used} of {len(handlers)} route handlers", f"defined at {defined}" if defined else source]
        if refusal:
            parts.append(f"refuses the request ({refusal[1]}) at {refusal[2]}:{refusal[0]}")
        elif by_name:
            parts.append("its code is not in this repository, so no refusal was checked; recognised by name only")
        entry = {"name": name, "kind": row["kind"], "routes": used, "of": len(handlers), "evidence": "; ".join(parts),
                 "status": (in_profile[name].get("status", "in effect") if name in in_profile else "proposed"),
                 "in_profile": name in in_profile, "recognised_today": bool(index.packs.auth_guard_for(name))}
        if refusal or by_name or name in in_profile:
            candidates.append(entry)
        else:
            entry["evidence"] += "; no refusal found in its code, so it is not proposed as a guard"
            others.append(entry)
    return candidates, others


def _guard_entry(c: dict[str, Any]) -> dict[str, Any]:
    key = {"decorator": "decorator", "dependency": "dependency", "class": "class"}[c["kind"]]
    return {key: c["name"], "level": "authenticated", "status": "proposed", "evidence": c["evidence"], "learned_at": _today()}


# ---------------------------------------------------------------- 2. the ratchet
def _read_findings(path: Path, index: RepoIndex, errors: list[str]) -> list[dict[str, Any]]:
    """Findings from another tool or review: SARIF 2.1, or CSV with columns file,line,cwe[,tool,message]."""
    if path.suffix.lower() == ".csv":
        rows = []
        with path.open(encoding="utf-8", newline="") as handle:
            for raw in csv.DictReader(handle):
                row = {k.strip().lower(): (v or "").strip() for k, v in raw.items() if k}
                cwe = row.get("cwe", "").upper().replace("CWE", "CWE-").replace("--", "-") if row.get("cwe") else ""
                try:
                    rows.append({"file": row["file"], "line": int(row["line"]), "cwe": cwe, "family": CWE_FAMILY.get(cwe, "external"),
                                 "tool": row.get("tool") or path.stem, "rule": f"{row.get('tool') or path.stem}.{row.get('rule') or cwe or 'finding'}",
                                 "message": row.get("message", "")})
                except (KeyError, ValueError) as exc:
                    errors.append(f"{path.name}: row skipped ({exc})")
        return rows
    return [{"file": f.location.file, "line": f.location.start_line, "cwe": f.cwe, "family": f.rule_family, "tool": (f.tools or ["import"])[0],
             "rule": f.rule_id, "message": f.message} for f in import_sarif(path, index, errors)]


def _sink_name(index: RepoIndex, file: str, call: ast.Call) -> str | None:
    """The name to store for a call: ``module.function`` when the receiver is an imported module, else the function."""
    full = _call_name(call.func)
    if not full:
        return None
    head, short = full.split(".")[0], full.split(".")[-1]
    if short in NOT_A_SINK or short[:1].isupper():
        return None
    tree = index.files[file].tree
    imported = {(a.asname or a.name).split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names} if tree else set()
    return full if "." in full and head in imported else short


def _index(repo: Path, profile: dict[str, Any]) -> RepoIndex:
    with tempfile.TemporaryDirectory() as tmp:
        current = Path(tmp) / "org.yaml"
        current.write_text(yaml.safe_dump(profile or {"name": "none"}, sort_keys=False), encoding="utf-8")
        return RepoIndex(repo, load_packs(repo, str(current)))


def ratchet(repo: Path, sources: list[Path], profile: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Turn findings Ripple missed into sink entries. Returns (rows for the report, entries to add, errors)."""
    errors: list[str] = []
    index = _index(repo, profile)
    imported = [row | {"source": src.name} for src in sources for row in _read_findings(src, index, errors)]
    rows: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    working = json.loads(json.dumps(profile))
    baseline = _scan(repo, working)
    for imp in imported:
        row = {"finding": f"{imp['rule']} ({imp['cwe'] or 'no CWE'}) at {imp['file']}:{imp['line']}", "result": "", "entry": None, "also": []}
        rows.append(row)
        family, file, line = imp["family"], imp["file"], imp["line"]
        fn = index.function_at(file, line) if file in index.files else None
        span = (fn.start, fn.end) if fn else (line, line)

        def found(findings: list[Finding]) -> Finding | None:
            return next((f for f in findings if f.rule_family == family and f.location.file == file
                         and span[0] <= f.location.start_line <= span[1]), None)

        if file not in index.files or index.files[file].tree is None:
            row["result"] = "not learned: Ripple does not read this file (no Python syntax tree), so it cannot check a rule against it"
            continue
        if found(baseline):
            row["result"] = "already found by Ripple; nothing to learn"
            continue
        if family not in SINK_FAMILIES:
            row["result"] = f"not learned: {imp['cwe'] or 'this weakness'} is not a data-reaches-a-call weakness, so a sink entry cannot express it; it stays an imported finding"
            continue
        scope = fn.node if fn else index.files[file].tree
        calls = sorted((n for n in ast.walk(scope) if isinstance(n, ast.Call)), key=lambda n: (abs(n.lineno - line), n.col_offset))
        tried: list[str] = []
        existing = {(e["function"] if isinstance(e, dict) else str(e)) for e in (working.get("sinks") or {}).get(family, [])}
        for call in calls:
            name = _sink_name(index, file, call)
            if not name or name in tried or name in existing or name.split(".")[-1] in {n.split(".")[-1] for n in index.packs.sinks(family)}:
                continue
            tried.append(name)
            trial = json.loads(json.dumps(working))
            trial.setdefault("sinks", {}).setdefault(family, []).append({"function": name, "status": "reproduced"})
            after = _scan(repo, trial)
            hit = found(after)
            if hit is None:
                continue
            before_keys = {_key(f) for f in baseline}
            also = [_where(f) for f in after if _key(f) not in before_keys and f is not hit]
            status = "reproduced" if len(also) <= BROAD else "proposed"
            evidence = f"with this entry Ripple reports the finding itself: {imp['rule']} at {file}:{line}"
            if also:
                evidence += f"; it also reports {len(also)} more: {', '.join(also[:3])}{'…' if len(also) > 3 else ''}"
            if status == "proposed":
                evidence += f"; more than {BROAD} new findings, so a person must approve it"
            entry = {"family": family, "function": name, "status": status, "evidence": evidence, "learned_from": imp["source"], "learned_at": _today()}
            entries.append(entry)
            row.update(result=f"learned ({status})", entry=f"{family} sink `{name}`", also=also)
            if status == "reproduced":
                working.setdefault("sinks", {}).setdefault(family, []).append({k: v for k, v in entry.items() if k != "family"})
                baseline = after
            break
        else:
            row["result"] = ("not learned: no call in " + (f"{fn.short}()" if fn else "that line") + " makes Ripple report it when treated as a "
                             + family + " sink" + (f" (tried {', '.join(tried)})" if tried else " (no candidate call)"))
    return rows, entries, errors


# ---------------------------------------------------------------- 3b. model labels (always proposed)
def model_enabled() -> bool:
    return os.environ.get("LLM_PROVIDER", "none").lower() not in ("", "none") and bool(os.environ.get("LLM_BASE_URL"))


def _chat(prompt: str) -> str | None:
    """One call to a local OpenAI-compatible server (LM Studio, Ollama). Cached by prompt; None when unreachable."""
    cache = ripple_home() / "cache" / f"model-{hashlib.sha256((os.environ.get('LLM_MODEL', '') + prompt).encode()).hexdigest()[:16]}.txt"
    if cache.is_file():
        return cache.read_text(encoding="utf-8")
    body = json.dumps({"model": os.environ.get("LLM_MODEL", "local-model"), "temperature": 0, "stream": False, "max_tokens": 700,
                       "messages": [{"role": "system", "content": "You label function names for a static analyser. Answer with JSON only. /no_think"},
                                    {"role": "user", "content": prompt}]}).encode()
    headers = {"Content-Type": "application/json"}
    if os.environ.get("LLM_API_KEY"):
        headers["Authorization"] = "Bearer " + os.environ["LLM_API_KEY"]
    try:
        req = urllib.request.Request(os.environ["LLM_BASE_URL"].rstrip("/") + "/chat/completions", data=body, headers=headers)
        with urllib.request.urlopen(req, timeout=float(os.environ.get("LLM_TIMEOUT_S", "120"))) as resp:
            text = json.loads(resp.read())["choices"][0]["message"]["content"]
    except Exception:  # unreachable model: learn carries on without labels
        return None
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(text, encoding="utf-8")
    return text


def _labels(text: str | None, allowed: set[str]) -> dict[str, tuple[str, str]]:
    """Parse the model's answer. A label is kept only for a call that exists in the code and a family Ripple has."""
    if not text:
        return {}
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)   # some servers leak the reasoning block
    match = re.search(r"\{.*\}", text, re.S)
    try:
        data = json.loads(match.group(0)) if match else {}
    except json.JSONDecodeError:
        return {}
    out: dict[str, tuple[str, str]] = {}
    for item in data.get("labels", []) if isinstance(data, dict) else []:
        if isinstance(item, dict) and item.get("call") in allowed and item.get("family") in SINK_FAMILIES:
            out[item["call"]] = (item["family"], str(item.get("why", ""))[:200])
    return out


def model_labels(repo: Path, profile: dict[str, Any], unknown: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Ask a local model which unfollowed calls are sinks. Each label is tried in a scan; all stay ``proposed``."""
    info: dict[str, Any] = {"asked": 0, "model": os.environ.get("LLM_MODEL", "local-model"), "labels": []}
    if not unknown:
        return info | {"note": "no unfollowed call receives caller data, so there was nothing to ask"}, []
    listing = "\n".join(f'- call: "{u["call"]}"  code: {u["code"]}' for u in unknown)
    prompt = ("These calls go to code whose source is not available. For each, say whether its FIRST argument is executed or opened by it.\n"
              f"Families: {', '.join(SINK_FAMILIES)}, or none. Use none unless the name and the code line make the family clear.\n"
              'Answer as JSON: {"labels": [{"call": "<exactly as given>", "family": "<family or none>", "why": "<ten words>"}]}\n\n' + listing)
    info["asked"] = len(unknown)
    answer = _chat(prompt)
    if answer is None:
        return info | {"note": "the model did not answer; nothing was proposed"}, []
    baseline = {_key(f) for f in _scan(repo, profile)}
    entries: list[dict[str, Any]] = []
    for call, (family, why) in _labels(answer, {u["call"] for u in unknown}).items():
        trial = json.loads(json.dumps(profile))
        trial.setdefault("sinks", {}).setdefault(family, []).append({"function": call, "status": "approved"})
        added = [_where(f) for f in _scan(repo, trial) if _key(f) not in baseline]
        row = {"call": call, "family": family, "why": why, "would_add": added}
        info["labels"].append(row)
        if added:  # a label that changes no result is not worth a person's time
            entries.append({"family": family, "function": call, "status": "proposed", "learned_at": _today(),
                            "evidence": f"labelled {family} by local model {info['model']} ({why}); if approved Ripple reports {len(added)} finding(s): {', '.join(added[:3])}"})
    return info, entries


# ---------------------------------------------------------------- merge, approve, run
def _merge(profile: dict[str, Any], guards: list[dict[str, Any]], sinks: list[dict[str, Any]]) -> None:
    """Add new entries. An entry that is already in the profile is never changed or duplicated."""
    have = {_guard_name(g).split(".")[-1] for g in profile.get("auth_guards", [])}
    for g in guards:
        if g["name"] not in have and not g["in_profile"]:
            profile.setdefault("auth_guards", []).append(_guard_entry(g))
    for s in sinks:
        bucket = profile.setdefault("sinks", {}).setdefault(s["family"], [])
        if not any((e.get("function") if isinstance(e, dict) else str(e)) == s["function"] for e in bucket):
            bucket.append({k: v for k, v in s.items() if k != "family"})


def approve(profile: dict[str, Any], names: list[str], by: str) -> list[str]:
    """Mark proposed entries approved. ``names`` are guard or sink names, or ``all``."""
    if not by.strip():
        raise ValueError("--approve needs --by NAME: an approval is recorded with the person who gave it")
    wanted = {n.split(":", 1)[-1] for n in names}
    done: list[str] = []
    matched: set[str] = set()
    entries = [("guard", _guard_name(g), g) for g in profile.get("auth_guards", [])]
    entries += [(f"{family} sink", e["function"], e) for family, bucket in (profile.get("sinks") or {}).items() for e in bucket if isinstance(e, dict)]
    for label, name, entry in entries:
        if entry.get("status") == "proposed" and ("all" in wanted or name in wanted or name.split(".")[-1] in wanted):
            entry.update(status="approved", approved_by=by.strip(), approved_at=_today())
            done.append(f"{label} {name}")
            matched |= {name, name.split(".")[-1]}
    missing = wanted - {"all"} - matched
    if missing:
        raise ValueError(f"no proposed entry named {', '.join(sorted(missing))} in the profile")
    return done


def learn(repo: Path, *, org_pack: str | None = None, output: Path | None = None, sources: list[Path] | None = None,
          approvals: list[str] | None = None, by: str = "", use_model: bool = False, dry_run: bool = False) -> LearnReport:
    repo = repo.resolve()
    base_path = Path(org_pack) if org_pack else repo / ".ripple" / "org.yaml"
    out_path = output or base_path
    profile = read_profile(base_path if base_path.is_file() else (out_path if out_path.is_file() else None))
    profile.setdefault("name", f"{repo.name}-profile")
    shown = out_path.resolve()
    report = LearnReport(repo=repo.name, profile_path=str(shown.relative_to(Path.cwd())) if shown.is_relative_to(Path.cwd()) else str(shown))

    if approvals:
        report.approved = approve(profile, approvals, by)

    index = _index(repo, profile)  # with the profile as it now stands
    report.files = len([i for i in index.files.values() if i.tree is not None])
    report.routes = len(index.routes)
    report.routes_with_auth = sum(1 for r in index.routes if r.requires_auth)
    report.frameworks, report.frameworks_not_read = _frameworks(index)
    if report.frameworks_not_read:
        report.notes.append(f"Routes declared with {', '.join(report.frameworks_not_read)} are not read: findings there are reported without an entry point.")
    report.wrappers = _wrappers(index)
    unknown = _unknown_calls(index)

    candidates, report.not_guards = guard_candidates(index, profile)
    new_sinks: list[dict[str, Any]] = []
    if sources:
        report.ratchet, learned, errors = ratchet(repo, sources, profile)
        report.notes += errors
        new_sinks += learned
    if use_model:
        if model_enabled():
            report.model, labelled = model_labels(repo, profile, unknown)
            new_sinks += labelled
        else:
            report.model = {"note": "no local model is configured (set LLM_PROVIDER=local, LLM_BASE_URL, LLM_MODEL); nothing was asked"}
    _merge(profile, candidates, new_sinks)
    report.unknown_calls = _unknown_calls(_index(repo, profile)) if new_sinks else unknown   # what is still unknown after this run
    for c in candidates:  # report the status as written
        entry = next((g for g in profile.get("auth_guards", []) if _guard_name(g).split(".")[-1] == c["name"]), None)
        c["status"] = entry.get("status", "in effect") if entry else c["status"]
    report.guards = candidates

    proposed = [g for g in profile.get("auth_guards", []) if g.get("status") == "proposed"]
    if proposed:  # show what approval would change before anyone approves
        trial = json.loads(json.dumps(profile))
        for g in trial.get("auth_guards", []):
            if g.get("status") == "proposed":
                g["status"] = "approved"
        before, after = _scan(repo, profile), _scan(repo, trial)
        bk, ak = {_key(f) for f in before}, {_key(f) for f in after}
        report.guard_effect = {"would_add": [_where(f) for f in after if _key(f) not in bk], "would_remove": [_where(f) for f in before if _key(f) not in ak]}
        in_effect = [g for g in profile.get("auth_guards", []) if g.get("status", "approved") != "proposed"]
        if in_effect:
            report.notes.append("The profile has approved guards, so Ripple no longer recognises guards by name. Decide the proposed ones too, "
                                "or routes that use them count as unauthenticated.")

    profile["observed"] = {"at": _today(), "frameworks": report.frameworks, "routes": report.routes,
                           "wrapper_sinks": [f"{w['function']} ({w['family']}): {w['evidence']}" for w in report.wrappers]}
    if not dry_run:
        write_profile(profile, out_path)
        report.written = True
    return report


# ---------------------------------------------------------------- report
def render_learn(r: LearnReport) -> str:
    lines = [f"# Ripple learn: {r.repo}", "",
             f"Profile: `{r.profile_path}` ({'written' if r.written else 'dry run, not written'})", ""]
    if r.approved:
        lines += ["## Approved now", *[f"- {a}" for a in r.approved], ""]
    lines += ["## Read from the code (no approval needed)",
              f"- {r.files} Python files, {r.routes} routes ({r.routes_with_auth} with an authentication guard in effect)"
              + (f"; frameworks read: {', '.join(r.frameworks)}" if r.frameworks else "; no web framework Ripple reads was imported")]
    for w in r.wrappers:
        lines.append(f"- in-house wrapper treated as a {w['family']} sink: {w['evidence']}")
    for note in r.notes:
        lines.append(f"- note: {note}")
    lines.append("")
    if r.guards or r.not_guards:
        lines += ["## Authentication guards", "| Name | Status | Evidence |", "|---|---|---|"]
        lines += [f"| `{g['name']}` | {g['status']}{'' if g['status'] != 'proposed' else ' (no effect yet)'} | {g['evidence']} |" for g in r.guards]
        lines += [f"| `{g['name']}` | not proposed | {g['evidence']} |" for g in r.not_guards]
        lines.append("")
        if r.guard_effect:
            add, remove = r.guard_effect.get("would_add", []), r.guard_effect.get("would_remove", [])
            lines.append("If the proposed guards are approved:")
            lines += [f"- Ripple would also report: {a}" for a in add] or ["- no finding would be added"]
            lines += [f"- Ripple would stop reporting: {x}" for x in remove] or ["- no finding would be removed"]
            names = " ".join(g["name"] for g in r.guards if g["status"] == "proposed")
            lines += ["", f"Approve by name: `ripple learn <repo> --approve {names} --by <your name>`", ""]
    if r.ratchet:
        lines += ["## Learned from findings (the ratchet)", "| Finding somebody else made | Result | Entry | It also reports |", "|---|---|---|---|"]
        lines += [f"| {row['finding']} | {row['result']} | {row['entry'] or ''} | {'; '.join(row['also'][:3]) or ''} |" for row in r.ratchet]
        lines.append("")
    if r.model:
        lines.append("## Local model labels (always proposed)")
        if r.model.get("note"):
            lines.append(f"- {r.model['note']}")
        for row in r.model.get("labels", []):
            effect = f"would add {len(row['would_add'])} finding(s); written as proposed" if row["would_add"] else "changes no result; not written"
            lines.append(f"- `{row['call']}` labelled {row['family']} ({row['why']}): {effect}")
        lines.append("")
    if r.unknown_calls:
        lines += ["## Library calls that receive caller data and that no list names",
                  "Their source is not in this repository. If one is a sink, a finding from any tool teaches it (`--from`).",
                  *[f"- `{u['call']}` ({u['sites']} call site(s), e.g. {u['example']})" for u in r.unknown_calls], ""]
    return "\n".join(lines).rstrip() + "\n"
