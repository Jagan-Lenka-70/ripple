"""Built-in Python rules (stdlib ``ast``; generic: no project names).

Each rule records local evidence while it matches (interpolated values,
allow-lists, containment checks, network I/O), so the validators and the
reports can explain the verdict without re-parsing.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..findings import make_finding
from ..index import FileInfo, FunctionInfo, RepoIndex, _call_name, _walk_own
from ..models import EvidenceItem, Finding

SQL_WORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY|FROM|JOIN|VALUES)\b", re.I)
PATH_READS = {"read_text", "read_bytes", "open", "write_text", "write_bytes", "unlink", "send_file", "FileResponse"}
DOTTED_NAME = re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)+")
IDENT_WORD = re.compile(r"_?[a-z]+(_[a-z]+)+")  # snake_case words with no digits
PATH_CALLS = {"open", "send_file", "FileResponse", "send_from_directory"}
# File operations whose every path argument matters (source or destination).
FILE_OPS = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "shutil.rmtree", "os.remove", "os.unlink", "os.rename", "os.replace"}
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
        findings.extend(_module_calls(index, info))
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
    # The framework's request object (Flask's global, Django's and Starlette's parameter) carries caller data.
    if "request" not in deps and any(isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "request"
                                     for n in _walk_own(fn.node)):
        deps["request"] = {"request"}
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


# ---------------------------------------------------------------- sinks as data
@dataclass
class DerivedSink:
    """A function of this repository that hands one of its parameters, unchanged, to a known sink."""

    name: str
    qualname: str
    position: int
    param: str
    file: str
    line: int
    via: str

    @property
    def evidence(self) -> str:
        return f"{self.name}({self.param}) passes it unchanged to {self.via}() at {self.file}:{self.line}"


def derived_sinks(index: RepoIndex, family: str) -> dict[str, DerivedSink]:
    """In-house wrappers around a sink, found from the code: ``def run_query(sql): return conn.execute(sql)`` makes
    ``run_query`` a SQL sink. Repeated to a fixed point so wrappers of wrappers are found too."""
    cache: dict[str, dict[str, DerivedSink]] = index.__dict__.setdefault("_derived_sinks", {})
    if family in cache:
        return cache[family]
    known: dict[str, int] = {n.split(".")[-1]: 0 for n in index.packs.sinks(family)}
    out: dict[str, DerivedSink] = {}
    for _ in range(3):
        added = False
        for fn in index.functions.values():
            if fn.is_test or fn.name in known or fn.name.startswith("__"):
                continue
            params = [p.name for p in fn.params if p.name not in {"self", "cls"}]
            if not params:
                continue
            # "Unchanged" is strict: the parameter itself, or a local that is only ever a copy of it. A function that
            # builds the statement from its parameter is a finding in that function, not a sink for its callers.
            alias = {p: p for p in params}
            changed: set[str] = set()
            for node in _walk_own(fn.node):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else []
                for name in [n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)]:
                    value = _unwrap(node.value) if isinstance(node, ast.Assign) else None
                    if isinstance(value, ast.Name) and value.id in params and name not in params:
                        alias[name] = value.id
                    else:
                        changed.add(name)
            for call in (n for n in _walk_own(fn.node) if isinstance(n, ast.Call)):
                short = (_call_name(call.func) or "").split(".")[-1]
                if short not in known or len(call.args) <= known[short]:
                    continue
                arg = _unwrap(call.args[known[short]])
                if isinstance(arg, ast.Name) and arg.id in alias and arg.id not in changed:
                    origin = alias[arg.id]
                    out[fn.name] = DerivedSink(fn.name, fn.qualname, params.index(origin), origin, fn.file, call.lineno, short)
                    known[fn.name] = params.index(origin)
                    added = True
                    break
        if not added:
            break
    cache[family] = out
    return out


def _unwrap(expr: ast.expr | None) -> ast.expr | None:
    """text(sql) and str(sql) hand their one argument on as it is."""
    while isinstance(expr, ast.Call) and len(expr.args) == 1 and not expr.keywords and (_call_name(expr.func) or "").split(".")[-1] in {"text", "str"}:
        expr = expr.args[0]
    return expr


def _sink(index: RepoIndex, family: str, call: ast.Call) -> tuple[int, str, EvidenceItem | None] | None:
    """Is this call a sink of ``family``? Returns (position of the dangerous argument, name, where the name comes from)."""
    full = _call_name(call.func) or ""
    short = full.split(".")[-1]
    names = index.packs.sinks(family)
    hit = short if short in names else next((n for n in names if "." in n and (full == n or full.endswith("." + n))), None)
    if hit:
        note = index.packs.sink_evidence(family, hit)
        return 0, short, EvidenceItem(kind="pack", detail=note) if note else None
    derived = derived_sinks(index, family).get(short)
    if derived:
        return derived.position, short, EvidenceItem(kind="dataflow", file=derived.file, line=derived.line,
                                                     detail=f"In-house wrapper found from the code: {derived.evidence}")
    return None


# ---------------------------------------------------------------- SQL injection
def _rule_sql(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    deps = _param_deps(fn)
    allow = _allowlisted(fn, info)
    local_strings: dict[str, ast.expr] = {}
    for node in _walk_own(fn.node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            local_strings[node.targets[0].id] = node.value
    seen_lines: set[int] = set()
    seen_sources: set[int] = set()
    ordinal = 0
    calls = sorted((n for n in _walk_own(fn.node) if isinstance(n, ast.Call)), key=lambda n: (n.lineno, n.col_offset))
    for call in calls:
        sink = _sink(index, "sqli", call)
        if sink is None or len(call.args) <= sink[0]:
            continue
        position, name, origin = sink
        arg = call.args[position]
        if isinstance(arg, ast.Call) and _sink(index, "sqli", arg) is not None:
            continue   # execute(text(...)): the inner call is the sink, and it reports the statement
        built, values, const = _string_build(arg)
        source: ast.AST = arg
        if not built:
            # the statement was built on an earlier line: q = "SELECT …" + x; execute(text(q))
            inner = _unwrap(arg)
            for _ in range(2):
                if not isinstance(inner, ast.Name) or inner.id not in local_strings:
                    break
                inner = _unwrap(local_strings[inner.id])
            if isinstance(inner, ast.expr):
                built, values, const = _string_build(inner)
                source = inner
        if not built or not SQL_WORDS.search(const) or call.lineno in seen_lines or id(source) in seen_sources:
            continue   # one finding per built statement, at the first sink it reaches
        seen_lines.add(call.lineno)
        seen_sources.add(id(source))
        interpolated = _names(values)
        sanitized = {n: allow[n] for n in interpolated if n in allow}
        # A value passed through int(), float(), bool() or UUID() cannot carry SQL text. Neither can a module constant.
        cast = set(interpolated) - set(_names([v for v in values if not (isinstance(v, ast.Call) and (_call_name(v.func) or "").split(".")[-1] in NUMERIC_CASTS)]))
        constants = {n: line for n, line in _module_constants(info).items() if n in interpolated and n not in deps and n not in local_strings}
        harmless = set(sanitized) | cast | set(constants)
        tainted = sorted(set().union(*[deps.get(n, set()) for n in interpolated if n not in harmless] or [set()]))
        evidence = [EvidenceItem(kind="code", file=info.rel, line=call.lineno, detail=f"Query text built with {', '.join(interpolated) or 'dynamic values'} interpolated into SQL passed to {name}()", code=index.line(info.rel, call.lineno))]
        if ":" in const and re.search(r":[a-zA-Z_]\w*", const):
            evidence.append(EvidenceItem(kind="sanitizer", file=info.rel, line=call.lineno, detail="Other values in this statement are bound parameters (:name)"))
        for var, (mapping, line) in sanitized.items():
            evidence.append(EvidenceItem(kind="sanitizer", file=info.rel, line=line, detail=f"`{var}` is selected from the fixed mapping `{mapping}` (constant values only)", code=index.line(info.rel, line)))
        for var in sorted(cast):
            evidence.append(EvidenceItem(kind="sanitizer", file=info.rel, line=call.lineno, detail=f"`{var}` is converted to a number or identifier type before it is interpolated"))
        for var, line in constants.items():
            evidence.append(EvidenceItem(kind="sanitizer", file=info.rel, line=line, detail=f"`{var}` is a module constant with a fixed value", code=index.line(info.rel, line)))
        if origin:
            evidence.append(origin)
        if tainted:
            evidence.append(EvidenceItem(kind="dataflow", file=info.rel, line=fn.start, detail=f"Interpolated value derives from {_origin_text(tainted, fn)}"))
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
        elif interpolated and set(interpolated) <= harmless:
            f.actionability.verdict = "likely_non_actionable"
            f.actionability.reasons.append(f"Every interpolated value ({', '.join(interpolated)}) is a fixed constant, a value from a fixed allow-list, or converted to a number first.")
            f.disposition = "false_positive"
        yield f


NUMERIC_CASTS = {"int", "float", "bool", "UUID", "Decimal"}


def _module_constants(info: FileInfo) -> dict[str, int]:
    """Module-level names assigned once to a string or number literal."""
    if info.tree is None:
        return {}
    seen: dict[str, list[ast.Assign]] = {}
    for node in info.tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            seen.setdefault(node.targets[0].id, []).append(node)
    return {name: nodes[0].lineno for name, nodes in seen.items()
            if len(nodes) == 1 and isinstance(nodes[0].value, ast.Constant) and isinstance(nodes[0].value.value, (str, int, float))}


def _origin_text(tainted: list[str], fn: FunctionInfo) -> str:
    own_request = any(p.name == "request" for p in fn.params)
    params = [t for t in tainted if t != "request" or own_request]
    parts = [f"parameter(s) {', '.join(params)} of {fn.short}()"] if params else []
    if "request" in tainted and not own_request:
        parts.append(f"request data read in {fn.short}()")
    return " and ".join(parts)


def _names_outside(expr: ast.AST, cleaners: set[str]) -> list[str]:
    """Names used in ``expr``, not counting those passed through a cleaning call such as secure_filename()."""
    if isinstance(expr, ast.Call) and (_call_name(expr.func) or "").split(".")[-1] in cleaners:
        return []
    if isinstance(expr, ast.Name):
        return [expr.id]
    return [name for child in ast.iter_child_nodes(expr) for name in _names_outside(child, cleaners)]


def _cleaned_locals(nodes: list[ast.AST], deps: dict[str, set[str]], cleaners: set[str]) -> set[str]:
    """Locals whose every assignment is a cleaned value (``name = secure_filename(upload.filename)``), possibly
    combined with values that do not come from the caller."""
    assigns = [n for n in nodes if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)]
    clean: set[str] = set()
    for _ in range(3):
        for name in {a.targets[0].id for a in assigns} - clean:
            values = [a.value for a in assigns if a.targets[0].id == name]
            others = [[n for n in _names_outside(v, cleaners) if n != name] for v in values]
            cleaned_once = any(len(_names_outside(v, cleaners)) < len([n for n in ast.walk(v) if isinstance(n, ast.Name)]) or any(n in clean for n in o)
                               for v, o in zip(values, others, strict=True))
            if cleaned_once and all(not deps.get(n) or n in clean for o in others for n in o):
                clean.add(name)
    return clean


def _caller_text(tainted: list[str], fn: FunctionInfo) -> str:
    own_request = any(p.name == "request" for p in fn.params)
    return ", ".join("request data" if t == "request" and not own_request else t for t in tainted)


def _is_path_build(expr: ast.AST) -> bool:
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Div)):
        return True
    if isinstance(expr, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in expr.values)
    return isinstance(expr, ast.Call) and (_call_name(expr.func) or "").endswith(("path.join", "joinpath"))


def _looks_like_path(expr: ast.AST) -> bool:
    """A string concatenation is treated as a path only when a constant part looks like one (has a slash)."""
    return any(isinstance(n, ast.Constant) and isinstance(n.value, str) and "/" in n.value for n in ast.walk(expr))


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
    cleaners = index.packs.path_cleaners()
    clean = _cleaned_locals(nodes, deps, cleaners)

    def taint(*exprs: ast.AST) -> list[str]:
        names = [n for e in exprs for n in _names_outside(e, cleaners) if n not in clean]
        return sorted(set().union(*[deps.get(n, set()) for n in names] or [set()]))

    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = node.value
            if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Div):
                tainted = taint(v.right)
                if tainted:
                    built[node.targets[0].id] = (node.lineno, tainted)
            if isinstance(v, ast.Call) and (_call_name(v.func) or "").endswith("path.join"):
                tainted = taint(*v.args[1:])
                if tainted:
                    built[node.targets[0].id] = (node.lineno, tainted)
            if isinstance(v, (ast.JoinedStr, ast.BinOp)) and not (isinstance(v, ast.BinOp) and isinstance(v.op, ast.Div)) and _is_path_build(v) and _looks_like_path(v):
                tainted = taint(v)
                if tainted:
                    built[node.targets[0].id] = (node.lineno, tainted)
    file_calls = PATH_CALLS | index.packs.sinks("path_traversal")
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        target = None
        full = _call_name(node.func) or ""
        callee = full.split(".")[-1]
        if isinstance(node.func, ast.Attribute) and node.func.attr in PATH_READS and isinstance(node.func.value, ast.Name):
            target = node.func.value.id
        elif isinstance(node.func, ast.Attribute) and node.func.attr in PATH_READS and isinstance(node.func.value, ast.BinOp) and isinstance(node.func.value.op, ast.Div):
            tainted = taint(node.func.value.right)  # (ROOT / name).read_bytes(), built in place
            if tainted:
                target = f"<inline:{node.lineno}>"
                built[target] = (node.lineno, tainted)
        elif (_call_name(node.func) or "") in {"open", "send_file", "FileResponse"} and node.args and isinstance(node.args[0], ast.Name):
            target = node.args[0].id
        elif full in FILE_OPS:
            target = next((a.id for a in node.args if isinstance(a, ast.Name) and a.id in built), None)
        elif (callee in file_calls or any(full == n or full.endswith("." + n) for n in file_calls if "." in n)) and node.args and _is_path_build(node.args[0]):
            # the path is built in place: open(ROOT + name), send_file("/srv/files/" + request.args["name"])
            tainted = taint(node.args[0])
            if tainted:
                target = f"<inline:{node.lineno}>"
                built[target] = (node.lineno, tainted)
        if target in built:
            line, tainted = built[target]
            ev = [
                EvidenceItem(kind="code", file=info.rel, line=line, detail=f"Path built from {_origin_text(tainted, fn)} with no resolve()/containment check", code=index.line(info.rel, line)),
                EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail="File accessed at the unchecked location", code=index.line(info.rel, node.lineno)),
            ]
            sibling = _contained_sibling(index, fn)
            if sibling:
                ev.append(EvidenceItem(kind="sanitizer", file=sibling.file, line=sibling.start, detail=f"Sibling {sibling.short}() resolves the path and enforces containment: the house pattern to reuse"))
            yield make_finding(
                family="path_traversal", rule_id="RIPPLE-PY-PATH", file=info.rel, start=line, end=node.lineno, symbol=fn.short,
                snippet=index.source(info.rel, line, node.lineno), message=f"{fn.short}() joins caller-supplied {_caller_text(tainted, fn)} to a root without a containment check",
                evidence=ev, sink_api=callee if target.startswith("<inline") else f"Path.{getattr(node.func, 'attr', 'open')}", tainted_params=tainted,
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
    if index.packs.is_destination_policy(fn.qualname):
        return
    if not url_params:
        yield from _request_destination(index, info, fn)
        return
    nodes = _walk_own(fn.node)
    parsed_vars = set()
    for node in nodes:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and (_call_name(node.value.func) or "").endswith(("urlparse", "urlsplit")):
            if any(isinstance(n, ast.Name) and n.id in url_params for n in ast.walk(node.value)):
                parsed_vars.update(t.id for t in node.targets if isinstance(t, ast.Name))
    clients = HTTP_PREFIXES + tuple(index.packs.python.get("http_client_calls", []))
    io_calls = [c for c in fn.calls if c.full.startswith(clients) or c.full in {"urlopen"}]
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


def _request_destination(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    """An outbound call whose destination comes from the framework request object (Flask/Django globals)."""
    deps = _param_deps(fn)
    if "request" not in deps:
        return
    clients = HTTP_PREFIXES + tuple(index.packs.python.get("http_client_calls", []))
    for node in _walk_own(fn.node):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func) or ""
        if not (name.startswith(clients) or name in {"urlopen"}):
            continue
        dest = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "url"), None)
        if dest is None or (isinstance(dest, ast.Subscript) and isinstance(dest.value, ast.Name) and dest.value.id not in deps):
            continue  # a lookup in a fixed table (PARTNERS[name]) is an allow-list
        names = [n.id for n in ast.walk(dest) if isinstance(n, ast.Name)]
        if not any("request" in deps.get(n, set()) for n in names):
            continue
        detail = f"{name}() sends to a destination taken from the request, with no approved-destination check"
        yield make_finding(
            family="ssrf", rule_id="RIPPLE-PY-URL-DESTINATION", file=info.rel, start=node.lineno, end=node.end_lineno, symbol=fn.short,
            snippet=index.line(info.rel, node.lineno), message=f"{fn.short}() calls a destination the caller chooses",
            evidence=[EvidenceItem(kind="code", file=info.rel, line=node.lineno, detail=detail, code=index.line(info.rel, node.lineno))],
            sink_api=name, tainted_params=["request"],
        )


# ---------------------------------------------------------------- generic call rules
def _rule_calls(index: RepoIndex, info: FileInfo, fn: FunctionInfo) -> Iterator[Finding]:
    py = index.packs.python
    builtin = {fam: set(py.get(key, [])) for fam, key in (("cmdi", "command_sinks"), ("code_injection", "code_sinks"), ("deserialization", "deserialization_sinks"))}
    profile = {fam: index.packs.sinks(fam) - builtin.get(fam, set()) for fam in ("cmdi", "code_injection", "deserialization", "ssrf")}
    weak = set(py.get("weak_hashes", []))
    templates = set(py.get("template_sinks", []))
    deps: dict[str, set[str]] | None = None
    for node in [n for n in _walk_own(fn.node) if isinstance(n, ast.Call)]:
        name = _call_name(node.func) or ""
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        first_dynamic = bool(node.args) and not isinstance(node.args[0], ast.Constant)
        family = None
        detail = ""
        learned = next(((fam, n) for fam, names in profile.items() for n in names if name == n or name.endswith("." + n) or name.split(".")[-1] == n), None)
        if name.startswith("subprocess.") and isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True and first_dynamic:
            family, detail = "cmdi", "subprocess with shell=True and a dynamic command"
        elif name in builtin["cmdi"] and not name.startswith("subprocess.") and first_dynamic:
            family, detail = "cmdi", f"{name}() with a dynamic command"
        elif name in builtin["code_injection"] and first_dynamic:
            family, detail = "code_injection", f"{name}() on runtime data"
        elif name in builtin["deserialization"] - {"yaml.load"}:
            family, detail = "deserialization", f"{name}() deserialises untrusted bytes"
        elif name == "yaml.load" and "Safe" not in ast.unparse(kw.get("Loader", ast.Constant(""))):
            family, detail = "deserialization", "yaml.load() without SafeLoader"
        elif name.split(".")[-1] in {"mark_safe", "Markup"} and first_dynamic:
            deps = deps if deps is not None else _param_deps(fn)
            origin = sorted(set().union(*[deps.get(n.id, set()) for n in ast.walk(node.args[0]) if isinstance(n, ast.Name)] or [set()]))
            if origin:
                family, detail = "xss", f"{name}() marks text built from {_origin_text(origin, fn)} as safe HTML, so it is not escaped"
        elif name.split(".")[-1] in templates and first_dynamic:
            deps = deps if deps is not None else _param_deps(fn)
            origin = sorted(set().union(*[deps.get(n.id, set()) for n in ast.walk(node.args[0]) if isinstance(n, ast.Name)] or [set()]))
            if origin:
                family, detail = "code_injection", f"{name}() renders template text built from {_origin_text(origin, fn)} (server-side template injection)"
        elif learned and first_dynamic:
            family, detail = learned[0], f"{name}() with a dynamic argument ({index.packs.sink_evidence(*learned) or 'sink named in the repository profile'})"
        elif name.split(".")[-1] in weak and name.startswith("hashlib") and not (isinstance(kw.get("usedforsecurity"), ast.Constant) and kw["usedforsecurity"].value is False):
            family, detail = "weak_hash", f"{name}() used without usedforsecurity=False"
        elif name.split(".")[-1] == "decode" and (
                (isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False)
                or (isinstance(kw.get("options"), ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) and v.value is False
                                                                    for k, v in zip(kw["options"].keys, kw["options"].values, strict=False)))):
            family, detail = "signature_check_off", f"{name}() decodes a token with signature verification switched off"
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
            shortest = 8
            if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                t = ast.copy_location(ast.Name(id=t.slice.value), t)   # app.config["SECRET_KEY"] = "..."
                shortest = 4                                            # a named configuration key: a short value is still the key
            if not isinstance(t, ast.Name) or not pattern.search(t.id) or exclude.search(t.id):
                continue
            v = node.value
            # Only a literal, a table of literals or an environment default can hold a credential;
            # re.compile(...), Union[...] and Literal["..."] annotations are code, not values.
            if not (isinstance(v, (ast.Constant, ast.Dict, ast.JoinedStr))
                    or (isinstance(v, ast.Call) and (_call_name(v.func) or "").endswith(("getenv", "environ.get", ".get")))):
                continue
            if isinstance(node, ast.AnnAssign) and "Literal" in ast.unparse(node.annotation):
                continue
            literals = [n.value for n in ast.walk(v) if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) >= shortest and " " not in n.value
                        and not DOTTED_NAME.fullmatch(n.value)   # a dotted module path is a setting, not a credential
                        and not (shortest == 8 and IDENT_WORD.fullmatch(n.value))]   # "form_limits": a lookup key's name, not a secret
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


def _module_calls(index: RepoIndex, info: FileInfo) -> Iterator[Finding]:
    """The call rules on statements outside any function (``app.run(debug=True)`` under ``if __name__ == "__main__"``)."""
    assert info.tree is not None
    module = FunctionInfo(qualname=f"{info.rel}:<module>", name="<module>", cls=None, file=info.rel, start=1, end=info.loc,
                          params=[], decorators=[], calls=[], node=info.tree)  # type: ignore[arg-type]
    for f in _rule_calls(index, info, module):
        f.message = f.message.replace(" in <module>()", " at module level")
        f.location.symbol = None
        yield f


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
