"""Built-in Python rules (stdlib ``ast``; generic: no project names).

Each rule records local evidence while it matches (interpolated values,
allow-lists, containment checks, network I/O), so the validators and the
reports can explain the verdict without re-parsing.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from ..findings import make_finding
from ..index import FileInfo, FunctionInfo, RepoIndex, _call_name, _walk_own
from ..models import EvidenceItem, Finding

SQL_WORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY|FROM|JOIN|VALUES)\b", re.I)
PATH_READS = {"read_text", "read_bytes", "open", "write_text", "write_bytes", "unlink", "send_file", "FileResponse"}
URL_PARAM = re.compile(r"(?i)(url|uri|target|callback|webhook|endpoint|destination)")
HTTP_PREFIXES = ("requests.", "httpx.", "urllib.request", "urlopen", "aiohttp.", "http.client", "session.post", "client.post", "client.get")


def scan_python(index: RepoIndex, files: set[str] | None = None) -> list[Finding]:
    """Run every Python rule on the given files (all Python files when None)."""
    findings: list[Finding] = []
    for info in index.files.values():
        if info.tree is None or (files is not None and info.rel not in files):
            continue
        findings.extend(_module_secrets(index, info))
        findings.extend(_module_debug(index, info))
        for fn in [f for f in index.functions.values() if f.file == info.rel]:
            findings.extend(_rule_sql(index, info, fn))
            findings.extend(_rule_logging(index, info, fn))
            findings.extend(_rule_path(index, info, fn))
            findings.extend(_rule_url_destination(index, info, fn))
            findings.extend(_rule_calls(index, info, fn))
    return findings


# ---------------------------------------------------------------- data flow
def _param_deps(fn: FunctionInfo) -> dict[str, set[str]]:
    """Intra-procedural slice: local name -> function parameters it is derived from."""
    params = {p.name for p in fn.params} - {"self", "cls"}
    deps: dict[str, set[str]] = {p: {p} for p in params}
    assigns = [n for n in _walk_own(fn.node) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))]
    for _ in range(4):
        changed = False
        for node in assigns:
            value = node.value
            if value is None:
                continue
            sources = set().union(*[deps.get(n.id, set()) for n in ast.walk(value) if isinstance(n, ast.Name)] or [set()])
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                for name in [n.id for n in ast.walk(t) if isinstance(n, ast.Name)]:
                    if not sources <= deps.get(name, set()):
                        deps[name] = deps.get(name, set()) | sources
                        changed = True
        if not changed:
            break
    return deps


def _allowlisted(fn: FunctionInfo, info: FileInfo) -> dict[str, tuple[str, int]]:
    """Locals selected from a fixed mapping of constants: name -> (mapping name, line)."""
    literal_maps: dict[str, int] = {}
    scopes: list[ast.AST] = [*_walk_own(fn.node)]
    if info.tree is not None:
        scopes.extend(info.tree.body)
    for node in scopes:
        if isinstance(node, ast.Assign) and isinstance(node.value, (ast.Dict, ast.Set, ast.Tuple, ast.List)):
            values = node.value.values if isinstance(node.value, ast.Dict) else node.value.elts
            if values and all(isinstance(v, ast.Constant) for v in values):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        literal_maps[t.id] = node.lineno
    out: dict[str, tuple[str, int]] = {}
    for node in _walk_own(fn.node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = node.value
            src = None
            if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "get" and isinstance(v.func.value, ast.Name):
                src = v.func.value.id
            elif isinstance(v, ast.Subscript) and isinstance(v.value, ast.Name):
                src = v.value.id
            if src in literal_maps:
                out[node.targets[0].id] = (src, literal_maps[src])
    return out


def _string_build(expr: ast.expr) -> tuple[bool, list[ast.expr], str]:
    """Is ``expr`` a dynamically built string? Returns (built, interpolated exprs, constant text)."""
    if isinstance(expr, ast.JoinedStr):
        values = [v.value for v in expr.values if isinstance(v, ast.FormattedValue)]
        const = "".join(v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        return bool(values), values, const
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        parts = [expr.left, expr.right]
        const = "".join(p.value for p in parts if isinstance(p, ast.Constant) and isinstance(p.value, str))
        dyn = [p for p in parts if not (isinstance(p, ast.Constant))]
        nested = [d for d in dyn if isinstance(d, (ast.JoinedStr, ast.BinOp))]
        for n in nested:
            built, vals, c = _string_build(n)
            if built:
                dyn = [d for d in dyn if d is not n] + vals
                const += c
        return bool(dyn) and bool(const), dyn, const
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format" and isinstance(expr.func.value, ast.Constant):
        return True, list(expr.args) + [k.value for k in expr.keywords], str(expr.func.value.value)
    return False, [], ""


def _names(exprs: list[ast.expr]) -> list[str]:
    return sorted({n.id for e in exprs for n in ast.walk(e) if isinstance(n, ast.Name)})


# ---------------------------------------------------------------- SQL injection
def _rule_sql(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    sinks = set(index.packs.python["sql_sinks"])
    deps = _param_deps(fn)
    allow = _allowlisted(fn, info)
    local_strings: dict[str, ast.expr] = {}
    for node in _walk_own(fn.node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            local_strings[node.targets[0].id] = node.value
    seen_lines: set[int] = set()
    ordinal = 0
    calls = sorted((n for n in _walk_own(fn.node) if isinstance(n, ast.Call)), key=lambda n: (n.lineno, n.col_offset))
    for call in calls:
        name = (_call_name(call.func) or "").split(".")[-1]
        if name not in sinks or not call.args:
            continue
        arg = call.args[0]
        built, values, const = _string_build(arg)
        if not built and isinstance(arg, ast.Name) and name != "text" and arg.id in local_strings:
            built, values, const = _string_build(local_strings[arg.id])
        if not built or not SQL_WORDS.search(const) or call.lineno in seen_lines:
            continue
        seen_lines.add(call.lineno)
        interpolated = _names(values)
        sanitized = {n: allow[n] for n in interpolated if n in allow}
        tainted = sorted(set().union(*[deps.get(n, set()) for n in interpolated if n not in sanitized] or [set()]))
        evidence = [EvidenceItem(kind="code", file=info.rel, line=call.lineno, detail=f"Query text built with {', '.join(interpolated) or 'dynamic values'} interpolated into SQL passed to {name}()", code=index.line(info.rel, call.lineno))]
        if ":" in const and re.search(r":[a-zA-Z_]\w*", const):
            evidence.append(EvidenceItem(kind="sanitizer", file=info.rel, line=call.lineno, detail="Other values in this statement are bound parameters (:name)"))
        for var, (mapping, line) in sanitized.items():
            evidence.append(EvidenceItem(kind="sanitizer", file=info.rel, line=line, detail=f"`{var}` is selected from the fixed mapping `{mapping}` (constant values only)", code=index.line(info.rel, line)))
        if tainted:
            evidence.append(EvidenceItem(kind="dataflow", file=info.rel, line=fn.start, detail=f"Interpolated value derives from parameter(s) {', '.join(tainted)} of {fn.short}()"))
        f = make_finding(
            family="sqli", rule_id="RIPPLE-PY-SQLI", file=info.rel, start=call.lineno, end=call.end_lineno, symbol=fn.short,
            snippet=index.source(info.rel, call.lineno, call.end_lineno or call.lineno),
            message=f"SQL statement built by string interpolation ({', '.join(interpolated)}) in {fn.short}()",
            evidence=evidence, sink_api=_call_name(call.func), tainted_params=tainted, discriminator=str(ordinal),
            tools=["ripple"],
        )
        ordinal += 1
        if interpolated and len(sanitized) == len(interpolated):
            f.actionability.verdict = "likely_non_actionable"
            f.actionability.reasons.append(
                f"Every interpolated value ({', '.join(interpolated)}) comes from a fixed allow-list; user text is bound, not interpolated."
            )
            f.actionability.assumptions.append(f"value_from_allowlist({fn.short}, {', '.join(interpolated)})")
            f.disposition = "false_positive"
        yield f


# ---------------------------------------------------------------- logging
def _allowlist_comprehension(expr: ast.AST, headers_node: ast.AST) -> bool:
    """True when ``headers_node`` is iterated by a comprehension that keeps only names in a fixed literal set
    (``{k: v for k, v in request.headers.items() if k.lower() in {"user-agent", ...}}``)."""
    for comp in ast.walk(expr):
        if not isinstance(comp, (ast.DictComp, ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            continue
        for gen in comp.generators:
            if not any(n is headers_node for n in ast.walk(gen.iter)):
                continue
            for cond in gen.ifs:
                if (isinstance(cond, ast.Compare) and len(cond.ops) == 1 and isinstance(cond.ops[0], ast.In)
                        and isinstance(cond.comparators[0], (ast.Set, ast.List, ast.Tuple))
                        and all(isinstance(e, ast.Constant) for e in cond.comparators[0].elts)):  # type: ignore[union-attr]
                    return True
    return False


def _rule_logging(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    methods = set(index.packs.python["logger_methods"])
    for call in [n for n in _walk_own(fn.node) if isinstance(n, ast.Call)]:
        if not (isinstance(call.func, ast.Attribute) and call.func.attr in methods):
            continue
        receiver = ast.unparse(call.func.value).lower()
        if "log" not in receiver:
            continue
        payload = [*call.args, *(k.value for k in call.keywords)]
        parents = {child: parent for p in payload for parent in ast.walk(p) for child in ast.iter_child_nodes(parent)}
        for expr in payload:
            for node in ast.walk(expr):
                if isinstance(node, ast.Attribute) and node.attr == "headers":
                    parent = parents.get(node)
                    if isinstance(parent, ast.Attribute) and parent.attr in {"get", "getlist"}:
                        continue
                    if isinstance(parent, ast.Subscript):
                        continue
                    if _allowlist_comprehension(expr, node):
                        continue
                    denylist = isinstance(parent, ast.Attribute) and parent.attr in {"items", "keys", "values"}
                    detail = (
                        "Logs the request header set with a deny-list filter: every header not explicitly removed (Cookie, "
                        "X-Api-Key, forwarded identity headers…) is still stored" if denylist else
                        "Logs the complete incoming header set, including Authorization bearer tokens and cookies"
                    )
                    ev = [EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail=detail, code=index.line(info.rel, node.lineno))]
                    bearer = _find_bearer(index)
                    if bearer:
                        ev.append(EvidenceItem(kind="auth", file=bearer[0], line=bearer[1], detail="The API authenticates with bearer tokens, so the Authorization header carries a live credential", code=index.line(*bearer)))
                    yield make_finding(
                        family="sensitive_logging", rule_id="RIPPLE-PY-LOG-HEADERS", file=info.rel, start=node.lineno, symbol=fn.short,
                        snippet=index.line(info.rel, node.lineno), message=f"{fn.short}() writes request headers to the log stream",
                        evidence=ev, sink_api=f"{receiver}.{call.func.attr}",
                    )
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "errors":
                    ev = [EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail="Validation errors are logged; each error carries the rejected `input` value", code=index.line(info.rel, node.lineno))]
                    if "errors()" in index.source(info.rel, fn.start, fn.end).split("return", 1)[-1]:
                        ev.append(EvidenceItem(kind="code", file=info.rel, line=fn.end, detail="The same errors (with input values) are returned to the client"))
                    for model_file, line, field in _sensitive_model_fields(index):
                        ev.append(EvidenceItem(kind="code", file=model_file, line=line, detail=f"Request model field `{field}` has validation constraints: a rejected value (e.g. a mistyped password) is echoed and logged", code=index.line(model_file, line)))
                    yield make_finding(
                        family="error_echo", rule_id="RIPPLE-PY-LOG-VALIDATION-INPUT", file=info.rel, start=node.lineno, symbol=fn.short,
                        snippet=index.line(info.rel, node.lineno), message=f"{fn.short}() logs and returns validation errors including rejected input values",
                        evidence=ev, sink_api=f"{receiver}.{call.func.attr}",
                    )


def _find_bearer(index: RepoIndex) -> tuple[str, int] | None:
    for info in index.files.values():
        if info.language == "python" and not info.is_test:
            for i, line in enumerate(info.text.splitlines(), 1):
                if "HTTPBearer(" in line or "OAuth2PasswordBearer(" in line:
                    return info.rel, i
    return None


def _sensitive_model_fields(index: RepoIndex) -> list[tuple[str, int, str]]:
    out = []
    for info in index.files.values():
        if info.tree is None or info.is_test:
            continue
        for node in ast.walk(info.tree):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and re.search(r"(?i)passw|secret|token", node.target.id):
                if isinstance(node.value, ast.Call) and (_call_name(node.value.func) or "").endswith("Field") and node.value.keywords:
                    out.append((info.rel, node.lineno, node.target.id))
    return out


# ---------------------------------------------------------------- path traversal
def _rule_path(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    if index.packs.sanitizer_for(fn.qualname) == "CWE-22":
        return
    deps = _param_deps(fn)
    nodes = _walk_own(fn.node)
    src = index.source(info.rel, fn.start, fn.end)
    contained = ".resolve(" in src and any(k in src for k in ("relative_to(", "is_relative_to(", "commonpath(", "realpath("))
    if contained:
        return
    built: dict[str, tuple[int, list[str]]] = {}
    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = node.value
            if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Div):
                tainted = sorted(set().union(*[deps.get(n.id, set()) for n in ast.walk(v.right) if isinstance(n, ast.Name)] or [set()]))
                if tainted:
                    built[node.targets[0].id] = (node.lineno, tainted)
            if isinstance(v, ast.Call) and (_call_name(v.func) or "").endswith("path.join"):
                tainted = sorted(set().union(*[deps.get(n.id, set()) for a in v.args[1:] for n in ast.walk(a) if isinstance(n, ast.Name)] or [set()]))
                if tainted:
                    built[node.targets[0].id] = (node.lineno, tainted)
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        target = None
        if isinstance(node.func, ast.Attribute) and node.func.attr in PATH_READS and isinstance(node.func.value, ast.Name):
            target = node.func.value.id
        elif (_call_name(node.func) or "") in {"open", "send_file", "FileResponse"} and node.args and isinstance(node.args[0], ast.Name):
            target = node.args[0].id
        if target in built:
            line, tainted = built[target]
            ev = [
                EvidenceItem(kind="code", file=info.rel, line=line, detail=f"Path built from parameter(s) {', '.join(tainted)} with no resolve()/containment check", code=index.line(info.rel, line)),
                EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail="File accessed at the unchecked location", code=index.line(info.rel, node.lineno)),
            ]
            sibling = _contained_sibling(index, fn)
            if sibling:
                ev.append(EvidenceItem(kind="sanitizer", file=sibling.file, line=sibling.start, detail=f"Sibling {sibling.short}() resolves the path and enforces containment: the house pattern to reuse"))
            yield make_finding(
                family="path_traversal", rule_id="RIPPLE-PY-PATH", file=info.rel, start=line, end=node.lineno, symbol=fn.short,
                snippet=index.source(info.rel, line, node.lineno), message=f"{fn.short}() joins caller-supplied {', '.join(tainted)} to a root without a containment check",
                evidence=ev, sink_api=f"Path.{getattr(node.func, 'attr', 'open')}", tainted_params=tainted,
            )


def _contained_sibling(index: RepoIndex, fn: FunctionInfo) -> FunctionInfo | None:
    if not fn.cls:
        return None
    for other in index.functions.values():
        if other.cls == fn.cls and other.file == fn.file and other.qualname != fn.qualname:
            s = index.source(other.file, other.start, other.end)
            if ".resolve(" in s and ("relative_to(" in s or "is_relative_to(" in s):
                return other
    return None


# ---------------------------------------------------------------- outbound destination
def _rule_url_destination(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    url_params = [p.name for p in fn.params if URL_PARAM.search(p.name)]
    if not url_params or index.packs.is_destination_policy(fn.qualname):
        return
    nodes = _walk_own(fn.node)
    parsed_vars = set()
    for node in nodes:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and (_call_name(node.value.func) or "").endswith(("urlparse", "urlsplit")):
            if any(isinstance(n, ast.Name) and n.id in url_params for n in ast.walk(node.value)):
                parsed_vars.update(t.id for t in node.targets if isinstance(t, ast.Name))
    io_calls = [c for c in fn.calls if c.full.startswith(HTTP_PREFIXES) or c.full in {"urlopen"}]
    if not parsed_vars and not io_calls:
        return
    host_checked = False
    for node in nodes:
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn, ast.Eq)) for op in node.ops):
            text = ast.unparse(node)
            if any(f"{v}.hostname" in text or f"{v}.netloc" in text for v in parsed_vars):
                host_checked = True
    if host_checked:
        return
    policy = next((q for q in index.functions if index.packs.is_destination_policy(q)), None)
    ev = [EvidenceItem(kind="code", file=info.rel, line=fn.start, detail=f"{fn.short}() accepts {', '.join(url_params)} and checks only the scheme/presence of a host: no approved-destination policy", code=index.line(info.rel, fn.start))]
    if policy:
        pf = index.functions[policy]
        ev.append(EvidenceItem(kind="pack", file=pf.file, line=pf.start, detail=f"Approved-destination helper {pf.short}() exists (declared in {index.packs.org_path}) and is not used here"))
    f = make_finding(
        family="ssrf", rule_id="RIPPLE-PY-URL-DESTINATION", file=info.rel, start=fn.start, end=fn.end, symbol=fn.short,
        snippet=index.source(info.rel, fn.start, min(fn.end, fn.start + 5)),
        message=f"{fn.short}() accepts an arbitrary outbound destination ({', '.join(url_params)})", evidence=ev,
        sink_api="outbound-destination", tainted_params=url_params,
    )
    if io_calls:
        ev.append(EvidenceItem(kind="code", file=info.rel, line=io_calls[0].line, detail=f"Network I/O: {io_calls[0].full}() sends to the caller-supplied destination", code=index.line(info.rel, io_calls[0].line)))
    else:
        f.actionability.verdict = "needs_context"
        f.disposition = "needs_context"
        f.actionability.reasons.append("No network I/O happens in this function today: the destination is recorded, not called.")
        f.actionability.assumptions.append(f"no_network_io({fn.short})")
        f.actionability.confirmation_question = (
            f"Will {fn.short}() deliver to the stored target later (queue/worker)? If yes, apply the approved-destination policy now."
        )
    yield f


# ---------------------------------------------------------------- generic call rules
def _rule_calls(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    for node in [n for n in _walk_own(fn.node) if isinstance(n, ast.Call)]:
        name = _call_name(node.func) or ""
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        first_dynamic = bool(node.args) and not isinstance(node.args[0], ast.Constant)
        family = None
        detail = ""
        if name.startswith("subprocess.") and isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True and first_dynamic:
            family, detail = "cmdi", "subprocess with shell=True and a dynamic command"
        elif name in {"os.system", "os.popen"} and first_dynamic:
            family, detail = "cmdi", f"{name}() with a dynamic command"
        elif name in {"eval", "exec"} and first_dynamic:
            family, detail = "code_injection", f"{name}() on runtime data"
        elif name in {"pickle.loads", "pickle.load", "marshal.loads"}:
            family, detail = "deserialization", f"{name}() deserialises untrusted bytes"
        elif name == "yaml.load" and "Safe" not in ast.unparse(kw.get("Loader", ast.Constant(""))):
            family, detail = "deserialization", "yaml.load() without SafeLoader"
        elif name.split(".")[-1] in {"md5", "sha1"} and name.startswith("hashlib") and not (isinstance(kw.get("usedforsecurity"), ast.Constant) and kw["usedforsecurity"].value is False):
            family, detail = "weak_hash", f"{name}() used without usedforsecurity=False"
        elif isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            family, detail = "tls_verify_off", f"{name}(verify=False) disables certificate checks"
        elif name.endswith(".run") and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
            family, detail = "debug_enabled", f"{name}(debug=True)"
        if family:
            yield make_finding(
                family=family, rule_id=f"RIPPLE-PY-{family.upper()}", file=info.rel, start=node.lineno, end=node.end_lineno, symbol=fn.short,
                snippet=index.line(info.rel, node.lineno), message=f"{detail} in {fn.short}()",
                evidence=[EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail=detail, code=index.line(info.rel, node.lineno))],
                sink_api=name,
            )


# ---------------------------------------------------------------- module level
def _module_secrets(index: RepoIndex, info: FileInfo) -> Iterator[Finding]:
    pattern = re.compile(index.packs.python["secret_name_pattern"])
    exclude = re.compile(index.packs.python.get("secret_name_exclude") or r"(?!)")
    markers = [m.lower() for m in index.packs.python["placeholder_markers"]]
    assert info.tree is not None
    scopes: list[tuple[ast.stmt, str | None]] = [(n, None) for n in info.tree.body]
    scopes += [(n, c.name) for c in info.tree.body if isinstance(c, ast.ClassDef) for n in c.body]
    for node, cls in scopes:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for t in targets:
            if not isinstance(t, ast.Name) or not pattern.search(t.id) or exclude.search(t.id):
                continue
            literals = [n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) >= 8 and " " not in n.value]
            if not literals:
                continue
            table = isinstance(node.value, ast.Dict)
            symbol = f"{cls}.{t.id}" if cls else t.id
            uses = _references(index, t.id) - 1
            ev = [EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail=("Credential table with literal values in source" if table else "Credential literal assigned in source"), code=index.line(info.rel, node.lineno))]
            ev.append(EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail=(f"Referenced {uses} time(s) elsewhere" if uses > 0 else "Not referenced elsewhere (currently unused) but still shipped with the code")))
            f = make_finding(
                family="hardcoded_secret", rule_id="RIPPLE-PY-SECRET", file=info.rel, start=node.lineno, end=node.end_lineno, symbol=symbol,
                snippet=index.line(info.rel, node.lineno), message=f"{'Credential table' if table else 'Credential'} `{t.id}` is defined in source code",
                evidence=ev, sink_api="source-literal",
            )
            if info.is_test:
                f.actionability.verdict = "likely_non_actionable"
                f.actionability.reasons.append("Test or fixture code: the value is not deployed.")
                f.disposition = "non_actionable"
            elif all(any(m in lit.lower() for m in markers) for lit in literals):
                f.actionability.verdict = "likely_non_actionable"
                f.actionability.reasons.append("Documented placeholder value (matches a placeholder marker).")
                f.disposition = "non_actionable"
            elif table:
                guard = _environment_guard(index)
                f.evidence.append(EvidenceItem(kind="config", detail=guard))
                if "never checked" in guard:
                    f.actionability.verdict = "needs_context"
                    f.disposition = "needs_context"
                    f.actionability.confirmation_question = "These static credentials are described as local-development values. Which control stops them from working in a deployed environment?"
                    f.actionability.assumptions.append("static_credentials_local_only")
            yield f


def _references(index: RepoIndex, name: str) -> int:
    count = 0
    for info in index.files.values():
        if info.tree is not None and not info.is_test:
            count += sum(1 for n in ast.walk(info.tree) if isinstance(n, ast.Name) and n.id == name)
    return count


def _environment_guard(index: RepoIndex) -> str:
    defined = None
    for info in index.files.values():
        if info.tree is None:
            continue
        for node in ast.walk(info.tree):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id in {"environment", "env", "app_env"}:
                defined = (info.rel, node.lineno, node.target.id)
    if defined is None:
        return "No environment setting found; cannot tell whether these credentials are limited to local use."
    uses = sum(
        1 for info in index.files.values() if info.tree is not None and not info.is_test
        for n in ast.walk(info.tree) if isinstance(n, ast.Attribute) and n.attr == defined[2]
    )
    if uses == 0:
        return f"Setting `{defined[2]}` exists ({defined[0]}:{defined[1]}) but is never checked, so these values are accepted in any deployment."
    return f"Setting `{defined[2]}` is referenced {uses} time(s); confirm it gates these credentials."


def _module_debug(index: RepoIndex, info: FileInfo) -> Iterator[Finding]:
    assert info.tree is not None
    for node in info.tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value is True:
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id.upper() == "DEBUG":
                    yield make_finding(
                        family="debug_enabled", rule_id="RIPPLE-PY-DEBUG_ENABLED", file=info.rel, start=node.lineno, symbol=t.id,
                        snippet=index.line(info.rel, node.lineno), message="DEBUG is hard-coded to True",
                        evidence=[EvidenceItem(kind="config", file=info.rel, line=node.lineno, detail="Module-level DEBUG = True")],
                    )
