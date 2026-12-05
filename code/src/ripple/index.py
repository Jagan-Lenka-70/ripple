"""Repository knowledge graph.

Parses every Python file with the standard-library ``ast`` module and records
functions, call sites, FastAPI routes with their dependencies, settings reads,
and test-to-route links. Non-Python files are inventoried by language for the
coverage report and handed to the IaC/dependency scanners.

Call resolution is name-based and best effort; every edge records how it was
resolved, and unresolved calls are counted (they widen diff scope, never hide
findings).
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .packs import Packs

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".ripple", "dist", "build", ".mypy_cache", ".pytest_cache"}
MAX_FILE_BYTES = 1_000_000

LANGUAGE_BY_SUFFIX = {
    ".py": "python", ".tf": "terraform", ".toml": "toml", ".lock": "lockfile", ".yml": "yaml", ".yaml": "yaml",
    ".md": "docs", ".ini": "config", ".cfg": "config", ".json": "json", ".txt": "text", ".mako": "template",
    ".js": "javascript", ".ts": "typescript", ".java": "java", ".go": "go", ".sh": "shell", ".ps1": "shell",
    ".jsx": "javascript", ".mjs": "javascript", ".tsx": "typescript", ".kt": "kotlin", ".cs": "csharp", ".rb": "ruby",
    ".php": "php", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".rs": "rust", ".scala": "scala", ".swift": "swift",
    ".groovy": "groovy",
}
# Languages the inventory recognises but no rule reads. Files in them are reported as not analysed, never as covered.
NO_RULES = {"kotlin", "ruby", "php", "c", "cpp", "rust", "scala", "swift",
            "groovy", "shell", "dependency-manifest"}
# Dependency manifests of ecosystems the dependency scanner does not read.
READ_MANIFESTS = {"pom.xml", "build.gradle", "build.gradle.kts", "package.json", "package-lock.json"}   # Maven, Gradle, npm
UNREAD_MANIFESTS = {"yarn.lock", "pnpm-lock.yaml",
                    "go.mod", "go.sum", "gemfile", "gemfile.lock", "cargo.toml", "cargo.lock", "composer.json", "composer.lock"}


def language_of(path: Path) -> str:
    name = path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
        return "compose"
    if name == "requirements.txt" or name.endswith("requirements.txt"):
        return "requirements"
    if name in READ_MANIFESTS:
        return "manifest"
    if name in UNREAD_MANIFESTS or name.endswith(".csproj"):
        return "dependency-manifest"
    return LANGUAGE_BY_SUFFIX.get(path.suffix.lower(), "other")


def is_test_path(rel: str) -> bool:
    parts = rel.replace("\\", "/").split("/")
    return any(p in {"tests", "test", "testing", "fixtures"} for p in parts[:-1]) or parts[-1].startswith("test_") or parts[-1] in {"conftest.py", "test.py", "tests.py", "testing.py"}


@dataclass
class Param:
    name: str
    annotation: str
    default: str | None
    dependency: str | None = None  # name of the Depends(...) target, if any
    dependency_args: list[str] = field(default_factory=list)


@dataclass
class CallSite:
    name: str  # short callee name, e.g. "read_by_name"
    full: str  # dotted source, e.g. "self.store.read_by_name"
    line: int
    receiver_class: str | None  # resolved class of the receiver, when known
    arg_names: list[str]  # names appearing in the arguments
    positional: list[list[str]] = field(default_factory=list)  # names per positional argument
    keywords: dict[str, list[str]] = field(default_factory=dict)  # names per keyword argument
    resolved: list[str] = field(default_factory=list)  # qualnames
    resolution: str = "external"  # unique | class_hint | ambiguous | external


@dataclass
class FunctionInfo:
    qualname: str
    name: str
    cls: str | None
    file: str
    start: int
    end: int
    params: list[Param]
    decorators: list[str]
    calls: list[CallSite]
    node: ast.FunctionDef | ast.AsyncFunctionDef
    settings_keys: list[str] = field(default_factory=list)
    is_test: bool = False

    @property
    def short(self) -> str:
        return f"{self.cls}.{self.name}" if self.cls else self.name


@dataclass
class Route:
    method: str
    path: str
    handler: str  # qualname
    file: str
    line: int  # decorator line
    params: list[Param]
    dependencies: list[str]
    auth_level: str | None  # None = no auth guard
    auth_evidence: str | None
    router_var: str
    response_model: str | None
    user_inputs: list[Param]

    @property
    def requires_auth(self) -> bool:
        """True when a caller must authenticate. "optional" auth is a deliberate public route."""
        return self.auth_level is not None and self.auth_level != "optional"

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"


@dataclass
class FileInfo:
    rel: str
    language: str
    loc: int
    text: str
    is_test: bool
    tree: ast.Module | None = None
    parse_error: str | None = None


class RepoIndex:
    """Whole-repository index for one revision."""

    def __init__(self, root: Path, packs: Packs) -> None:
        self.root = root
        self.packs = packs
        self.files: dict[str, FileInfo] = {}
        self.functions: dict[str, FunctionInfo] = {}
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.classes: dict[str, str] = {}  # class name -> file
        self.routes: list[Route] = []
        self.callers: dict[str, set[str]] = defaultdict(set)  # callee qualname -> caller qualnames
        self.edges_resolved = 0
        self.edges_unresolved = 0
        self.unknown_decorators: set[str] = set()
        self.skipped: list[str] = []
        self.dependency_aliases: dict[str, dict[str, tuple[str, list[str]]]] = defaultdict(dict)
        self._literal_names: dict[str, dict[str, str]] = defaultdict(dict)
        self._build()

    # ------------------------------------------------------------------ build
    def _build(self) -> None:
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(self.root).parts):
                continue
            rel = path.relative_to(self.root).as_posix()
            if path.stat().st_size > MAX_FILE_BYTES:
                self.skipped.append(f"{rel} (larger than {MAX_FILE_BYTES} bytes)")
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                self.skipped.append(f"{rel} (binary or unreadable)")
                continue
            info = FileInfo(rel=rel, language=language_of(path), loc=text.count("\n") + 1, text=text, is_test=is_test_path(rel))
            if info.language == "python":
                try:
                    info.tree = ast.parse(text, filename=rel)
                except SyntaxError as exc:
                    info.parse_error = f"{exc.msg} (line {exc.lineno})"
                    self.skipped.append(f"{rel} (python syntax error: {info.parse_error})")
            self.files[rel] = info
        for info in self.files.values():
            if info.tree is not None:
                self._index_python(info)
        self._resolve_calls()
        self._extract_routes()

    def _index_python(self, info: FileInfo) -> None:
        module = info.rel[:-3].replace("/", ".").removeprefix("src.")
        tree = info.tree
        assert tree is not None
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                self.classes[node.name] = info.rel
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, (ast.Dict, ast.Set, ast.List, ast.Tuple, ast.Constant)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        self._literal_names[info.rel][t.id] = "builtins.literal"
            # Annotated[T, Depends(fn)] aliases, e.g. PrincipalDependency
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                dep = _depends_in(node.value, self.packs)
                if dep:
                    self.dependency_aliases[info.rel][node.targets[0].id] = dep
        self._walk_scope(tree.body, info, module, cls=None, prefix=module)

    def _walk_scope(self, body: list[ast.stmt], info: FileInfo, module: str, cls: str | None, prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                self._walk_scope(node.body, info, module, cls=node.name, prefix=f"{prefix}.{node.name}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{node.name}"
                fn = FunctionInfo(
                    qualname=qual, name=node.name, cls=cls, file=info.rel, start=node.lineno,
                    end=node.end_lineno or node.lineno, params=self._params(node, info.rel),
                    decorators=[ast.unparse(d) for d in node.decorator_list], calls=[], node=node,
                    is_test=info.is_test,
                )
                fn.calls, fn.settings_keys = self._calls(node, cls, info)
                self.functions[qual] = fn
                self.by_name[node.name].append(qual)
                # nested functions (e.g. routes declared inside a helper)
                self._walk_scope(node.body, info, module, cls=None, prefix=qual)

    def _params(self, node: ast.FunctionDef | ast.AsyncFunctionDef, rel: str) -> list[Param]:
        args = node.args
        positional = args.posonlyargs + args.args
        defaults: list[ast.expr | None] = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
        pairs = list(zip(positional, defaults, strict=True)) + list(zip(args.kwonlyargs, args.kw_defaults, strict=True))
        params: list[Param] = []
        for arg, default in pairs:
            ann = ast.unparse(arg.annotation) if arg.annotation is not None else ""
            p = Param(name=arg.arg, annotation=ann, default=ast.unparse(default) if default is not None else None)
            dep = None
            if arg.annotation is not None:
                dep = _depends_in(arg.annotation, self.packs)
                if dep is None and isinstance(arg.annotation, ast.Name):
                    dep = self.dependency_aliases[rel].get(arg.annotation.id)
            if dep is None and default is not None:
                dep = _depends_in(default, self.packs)
            if dep:
                p.dependency, p.dependency_args = dep
            params.append(p)
        return params

    def _calls(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, cls: str | None, info: FileInfo) -> tuple[list[CallSite], list[str]]:
        local_types: dict[str, str] = {}
        for arg in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]:
            if arg.annotation is not None:
                base = ast.unparse(arg.annotation).split("[")[0].split(".")[-1].strip("'\"")
                if base[:1].isupper():
                    local_types[arg.arg] = base
        settings_keys: list[str] = []
        calls: list[CallSite] = []
        for node in _walk_own(fn):
            if isinstance(node, ast.Assign) and isinstance(node.value, (ast.Dict, ast.Set, ast.List, ast.Tuple, ast.Constant)):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        local_types[target.id] = "builtins." + type(node.value).__name__.lower()
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                ctor = _call_name(node.value.func)
                if ctor and ctor.split(".")[-1][:1].isupper():
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            local_types[target.id] = ctor.split(".")[-1]
                        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                            local_types[f"self.{target.attr}"] = ctor.split(".")[-1]
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
                inner = _call_name(node.value.func)
                if inner and inner.endswith("get_settings"):
                    settings_keys.append(node.attr)
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "settings":
                settings_keys.append(node.attr)
            if isinstance(node, ast.Call):
                full = _call_name(node.func) or ast.unparse(node.func)
                short = full.split(".")[-1].split("(")[0]
                receiver_class = None
                if isinstance(node.func, ast.Attribute):
                    recv = node.func.value
                    if isinstance(recv, ast.Call):
                        ctor = _call_name(recv.func)
                        if ctor and ctor.split(".")[-1][:1].isupper():
                            receiver_class = ctor.split(".")[-1]
                    else:
                        recv_src = ast.unparse(recv)
                        receiver_class = local_types.get(recv_src)
                        root_name = recv_src.split(".")[0].split("[")[0]
                        if receiver_class is None and root_name != "self":
                            receiver_class = local_types.get(root_name) or self._literal_names.get(info.rel, {}).get(root_name)
                        if receiver_class is None and recv_src == "self":
                            receiver_class = cls
                arg_names = sorted({n.id for a in [*node.args, *(k.value for k in node.keywords)] for n in ast.walk(a) if isinstance(n, ast.Name)})
                positional = [sorted({n.id for n in ast.walk(a) if isinstance(n, ast.Name)}) for a in node.args]
                keywords = {k.arg: sorted({n.id for n in ast.walk(k.value) if isinstance(n, ast.Name)}) for k in node.keywords if k.arg}
                calls.append(CallSite(name=short, full=full, line=node.lineno, receiver_class=receiver_class, arg_names=arg_names,
                                      positional=positional, keywords=keywords))
        # self.attr types assigned in __init__ of the same class
        return calls, sorted(set(settings_keys))

    def _resolve_calls(self) -> None:
        init_types: dict[str, dict[str, str]] = defaultdict(dict)
        for fn in self.functions.values():
            if fn.name == "__init__" and fn.cls:
                for node in ast.walk(fn.node):
                    if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                        ctor = _call_name(node.value.func)
                        for t in node.targets:
                            if ctor and isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                                init_types[fn.cls][t.attr] = ctor.split(".")[-1]
        for fn in self.functions.values():
            for call in fn.calls:
                if call.receiver_class is None and call.full.startswith("self.") and fn.cls and call.full.count(".") >= 2:
                    attr = call.full.split(".")[1]
                    call.receiver_class = init_types.get(fn.cls, {}).get(attr)
                candidates = self.by_name.get(call.name, [])
                if "." not in call.full:  # bare-name call: module-level functions only
                    candidates = [q for q in candidates if self.functions[q].cls is None]
                if call.name[:1].isupper() and call.name in self.classes:
                    init = [q for q in self.by_name.get("__init__", []) if self.functions[q].cls == call.name]
                    candidates = init
                if not candidates:
                    call.resolution = "external"
                    continue
                if call.receiver_class:
                    hinted = [q for q in candidates if self.functions[q].cls == call.receiver_class]
                    if hinted:
                        call.resolved, call.resolution = hinted, "class_hint"
                    elif call.receiver_class not in self.classes:
                        # receiver is a library type (e.g. sqlalchemy Session): not our code
                        call.resolution = "external"
                        continue
                if not call.resolved:
                    if len(candidates) == 1:
                        call.resolved, call.resolution = candidates, "unique"
                    else:
                        # Unknown receiver type and several same-named methods: do not invent an
                        # edge. Count it as unresolved; the context planner widens scope instead.
                        call.resolved = [q for q in candidates if self.functions[q].file == fn.file] or candidates
                        call.resolution = "ambiguous"
                        self.edges_unresolved += 1
                        continue
                for target in call.resolved:
                    self.callers[target].add(fn.qualname)
                self.edges_resolved += 1

    def _resolve_cross_file_aliases(self) -> None:
        """`CurrentUser = Annotated[User, Depends(get_current_user)]` defined in one module and used in another."""
        aliases = {name: dep for per_file in self.dependency_aliases.values() for name, dep in per_file.items()}
        if not aliases:
            return
        for fn in self.functions.values():
            for p in fn.params:
                base = p.annotation.split("[")[0].split(".")[-1].strip()
                if not p.dependency and base in aliases:
                    p.dependency, p.dependency_args = aliases[base]

    def _guard(self, dependency: str, args: list[str], depth: int = 0) -> tuple[str, str] | None:
        """Auth guard for a dependency: named in a pack, or a dependency function that itself depends on a guard
        (e.g. a permission check that takes the current user). Optional authentication is reported as such."""
        g = self.packs.auth_guard_for(dependency)
        if g:
            optional = any(a.replace(" ", "") in {"required=False", "auto_error=False"} for a in args)
            return ("optional" if optional else g[0]), g[1]
        if depth >= 3:
            return None
        short = dependency.split(".")[-1]
        fn = next((f for f in self.functions.values() if f.name == short and f.cls is None), None)
        if fn is None:
            return None
        found = [(inner[0], f"{short}() depends on {p.dependency} → {inner[1]}")
                 for p in fn.params if p.dependency and (inner := self._guard(p.dependency, p.dependency_args, depth + 1))]
        return _strongest(found)

    def _extract_routes(self) -> None:
        """Routes from decorators (FastAPI, Flask and any decorator the profile names) and from Django ``urlpatterns``."""
        verbs = self.packs.route_decorators
        factories = self.packs.router_factories
        self._resolve_cross_file_aliases()
        prefixes: dict[tuple[str, str], str] = {}
        router_deps: dict[tuple[str, str], list[tuple[str, list[str]]]] = {}
        for info in self.files.values():
            if info.tree is None:
                continue
            for node in ast.walk(info.tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    ctor = _call_name(node.value.func)
                    if ctor and ctor.split(".")[-1] in factories:
                        prefix = next((k.value.value for k in node.value.keywords
                                       if k.arg in {"prefix", "url_prefix"} and isinstance(k.value, ast.Constant)), "")
                        deps_kw = next((k.value for k in node.value.keywords if k.arg == "dependencies"), None)
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                prefixes[(info.rel, t.id)] = str(prefix)
                                if deps_kw is not None:
                                    router_deps[(info.rel, t.id)] = _depends_list(deps_kw, self.packs)
        for fn in list(self.functions.values()):
            for dec in fn.node.decorator_list:
                if not _is_route_decorator(dec, verbs):
                    continue
                assert isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                router_var = ast.unparse(dec.func.value)
                path = prefixes.get((fn.file, router_var), "") + _normalise_path(dec.args[0].value)  # type: ignore[attr-defined]
                response_model = next((ast.unparse(k.value) for k in dec.keywords if k.arg == "response_model"), None)
                dec_deps = next((k.value for k in dec.keywords if k.arg == "dependencies"), None)
                extra = [*router_deps.get((fn.file, router_var), []), *(_depends_list(dec_deps, self.packs) if dec_deps is not None else [])]
                for method in _methods(dec):
                    self._add_route(fn, method, path, dec.lineno, router_var, response_model, extra)
        self._django_routes()
        self._openapi_routes()

    def _add_route(self, fn: FunctionInfo, method: str, path: str, line: int, router_var: str, response_model: str | None,
                   extra_deps: list[tuple[str, list[str]]]) -> None:
        non_input = set(self.packs.fastapi["non_input_types"])
        deps = [p.dependency for p in fn.params if p.dependency]
        candidates: list[tuple[str, str]] = []
        for name, args in extra_deps:
            deps.append(name)
            guard = self._guard(name, args)
            if guard:
                level = f"role:{args[0]}" if guard[0] == "role" and args and "=" not in args[0] else guard[0]
                candidates.append((level, f"{fn.file}:{line} dependencies=[Depends({name})] → {guard[1]}"))
        for p in fn.params:
            if not p.dependency:
                continue
            guard = self._guard(p.dependency, p.dependency_args)
            if guard:
                level = f"role:{p.dependency_args[0]}" if guard[0] == "role" and p.dependency_args else guard[0]
                candidates.append((level, f"{fn.file}:{fn.start} parameter `{p.name}: {p.annotation or p.default}` → {guard[1]}"))
            elif self.packs.explicit_auth and p.dependency.split(".")[-1] not in {"get_session", "get_settings", "get_db"}:
                self.unknown_decorators.add(p.dependency)
        candidates += self._decorator_guards(fn)
        candidates += self._class_guards(fn)
        if not candidates:
            candidates += self._inline_guard(fn)
        auth_level, auth_ev = _strongest(candidates) or (None, None)
        user_inputs = [
            p for p in fn.params
            if not p.dependency and p.annotation.split("[")[0].split(".")[-1] not in non_input and p.name not in {"self", "request"}
        ]
        self.routes.append(Route(
            method=method, path=path, handler=fn.qualname, file=fn.file, line=line,
            params=fn.params, dependencies=deps, auth_level=auth_level, auth_evidence=auth_ev,
            router_var=router_var, response_model=response_model, user_inputs=user_inputs,
        ))

    def _inline_guard(self, fn: FunctionInfo) -> list[tuple[str, str]]:
        """A sign-in check written in the handler itself: a top-level ``if`` on ``<user>.is_authenticated``
        (Django, Flask-Login). The handler does its work on one branch and turns the caller away on the other."""
        attributes = set(self.packs.web.get("inline_auth_attributes", []))
        for stmt in fn.node.body:
            if isinstance(stmt, ast.If) and any(isinstance(n, ast.Attribute) and n.attr in attributes for n in ast.walk(stmt.test)):
                return [("authenticated", f"{fn.file}:{stmt.lineno} the handler checks `{ast.unparse(stmt.test)[:60]}` before doing its work")]
        return []

    def _openapi_routes(self) -> None:
        """Routes bound in an OpenAPI contract: ``operationId: package.module.function`` (connexion and similar).
        The contract's ``security`` requirement for the operation is its authentication guard."""
        handled = {r.handler for r in self.routes}
        for info in list(self.files.values()):
            if info.language != "yaml" or "operationId" not in info.text or "paths" not in info.text:
                continue
            try:
                spec = yaml.safe_load(info.text)
            except yaml.YAMLError:
                self.skipped.append(f"{info.rel} (API contract not parseable)")
                continue
            if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
                continue
            lines = info.text.splitlines()
            for path, operations in spec["paths"].items():
                for method, op in operations.items() if isinstance(operations, dict) else []:
                    if str(method).lower() not in HTTP_METHODS or not isinstance(op, dict) or not op.get("operationId"):
                        continue
                    controller = op.get("x-openapi-router-controller") or op.get("x-swagger-router-controller")
                    dotted = str(op["operationId"]) if "." in str(op["operationId"]) or not controller else f"{controller}.{op['operationId']}"
                    module, _, name = dotted.rpartition(".")
                    fn = next((self.functions[q] for q in self.by_name.get(name, [])
                               if self.functions[q].cls is None and not self.functions[q].is_test
                               and (not module or self.functions[q].file[:-3].replace("/", ".").endswith(module))), None)
                    if fn is None or fn.qualname in handled:
                        continue
                    self._add_route(fn, str(method).upper(), str(path), fn.start, f"openapi@{info.rel}", None, [])
                    required = op["security"] if "security" in op else spec.get("security")
                    route = self.routes[-1]
                    at = next((i for i, text in enumerate(lines, 1) if dotted in text), 1)
                    if "security" in op and op["security"] == [] and route.auth_level is None:
                        # An explicit empty list is the contract's own statement that this operation is public.
                        # Omitting `security` is NOT treated as public: the same author may simply have forgotten it.
                        route.auth_level = "optional"
                        route.auth_evidence = f"{info.rel}:{at} the API contract declares this operation public (security: [])"
                    elif required and route.auth_level is None:
                        schemes = ", ".join(sorted({k for item in required if isinstance(item, dict) for k in item}))
                        route.auth_level = "authenticated"
                        route.auth_evidence = f"{info.rel}:{at} the API contract requires {schemes or 'a security scheme'} for this operation"

    def _decorator_guards(self, fn: FunctionInfo) -> list[tuple[str, str]]:
        """Decorators on a handler that are authentication guards (``@login_required``, an in-house ``@requires_x``)."""
        verbs = self.packs.route_decorators
        out: list[tuple[str, str]] = []
        for dec in fn.node.decorator_list:
            if _is_route_decorator(dec, verbs):
                continue
            target = dec.func if isinstance(dec, ast.Call) else dec
            short = (_call_name(target) or ast.unparse(target)).split(".")[-1]
            args = [ast.unparse(a) for a in dec.args] if isinstance(dec, ast.Call) else []
            # wrappers that carry the real control in their argument: judge the argument, not the wrapper's name
            names = sorted({n.id for a in dec.args for n in ast.walk(a) if isinstance(n, ast.Name)}) if short in GUARD_WRAPPERS and isinstance(dec, ast.Call) else [short]
            hit = next(((n, g) for n in names if (g := self._guard(n, args))), None)
            if hit:
                level = f"role:{args[0].strip(chr(34) + chr(39))}" if hit[1][0] == "role" and args else hit[1][0]
                out.append((level, f"{fn.file}:{dec.lineno} decorator @{hit[0]} → {hit[1][1]}"))
            elif self.packs.explicit_auth and short not in PLAIN_DECORATORS:
                self.unknown_decorators.add(short)
        return out

    def _class_guards(self, fn: FunctionInfo) -> list[tuple[str, str]]:
        """Class-based views: a guard mixin among the bases, or ``permission_classes = [...]`` on the class."""
        if not fn.cls or self.files[fn.file].tree is None:
            return []
        out: list[tuple[str, str]] = []
        for node in ast.walk(self.files[fn.file].tree):  # type: ignore[arg-type]
            if not (isinstance(node, ast.ClassDef) and node.name == fn.cls):
                continue
            names = [(ast.unparse(b).split(".")[-1], node.lineno, "base class") for b in node.bases]
            for stmt in node.body:
                if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id in {"permission_classes", "authentication_classes"} for t in stmt.targets):
                    names += [(n.id, stmt.lineno, "permission class") for n in ast.walk(stmt.value) if isinstance(n, ast.Name)]
            for name, line, kind in names:
                guard = self._guard(name, [])
                if guard:
                    out.append((guard[0], f"{fn.file}:{line} {kind} {name} → {guard[1]}"))
        return out

    def _django_routes(self) -> None:
        """``urlpatterns = [path("orders/<int:id>/", views.detail), path("x/", View.as_view())]``."""
        binders = set(self.packs.web.get("url_binders", []))
        for info in self.files.values():
            if info.tree is None or info.is_test:
                continue
            for node in info.tree.body:
                if not isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) or not isinstance(node.value, (ast.List, ast.Tuple)):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if not any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in targets):
                    continue
                for el in node.value.elts:
                    if not (isinstance(el, ast.Call) and (_call_name(el.func) or "").split(".")[-1] in binders and len(el.args) >= 2
                            and isinstance(el.args[0], ast.Constant) and isinstance(el.args[0].value, str)):
                        continue
                    path = "/" + _normalise_path(el.args[0].value).lstrip("^/").rstrip("$")
                    view, router = el.args[1], f"urlpatterns@{info.rel}"
                    if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == "as_view":
                        cls = (_call_name(view.func.value) or "").split(".")[-1]
                        for fn in list(self.functions.values()):
                            if fn.cls == cls and fn.name in HTTP_METHODS and not fn.is_test:
                                self._add_route(fn, fn.name.upper(), path, fn.start, router, None, [])
                        continue
                    name = (_call_name(view) or "").split(".")[-1]
                    found = [self.functions[q] for q in self.by_name.get(name, []) if self.functions[q].cls is None and not self.functions[q].is_test]
                    if found:
                        fn = next((f for f in found if f.file.endswith("views.py")), found[0])
                        self._add_route(fn, "ANY", path, fn.start, router, None, [])

    # ------------------------------------------------------------------ queries
    def function_at(self, rel: str, line: int) -> FunctionInfo | None:
        """Innermost function containing ``line`` in ``rel``."""
        best: FunctionInfo | None = None
        for fn in self.functions.values():
            if fn.file == rel and fn.start <= line <= fn.end and (best is None or fn.start >= best.start):
                best = fn
        return best

    def routes_for_handler(self, qualname: str) -> list[Route]:
        return [r for r in self.routes if r.handler == qualname]

    def paths_to_entry(self, qualname: str, max_depth: int = 6) -> list[list[str]]:
        """Reverse BFS from a function to route handlers. Returns handler→…→function chains."""
        handlers = {r.handler for r in self.routes}
        results: list[list[str]] = []
        frontier: list[list[str]] = [[qualname]]
        seen = {qualname}
        for _ in range(max_depth):
            nxt: list[list[str]] = []
            for chain in frontier:
                head = chain[0]
                if head in handlers:
                    results.append(chain)
                    continue
                for caller in sorted(self.callers.get(head, ())):
                    if caller not in seen:
                        seen.add(caller)
                        nxt.append([caller, *chain])
            frontier = nxt
            if not frontier:
                break
        results.extend(c for c in frontier if c[0] in handlers)
        return results

    def tests_for(self, route: Route | None = None, function: str | None = None) -> list[FunctionInfo]:
        out: list[FunctionInfo] = []
        pattern = None
        if route is not None:
            pattern = re.compile(re.sub(r"\\\{[^}]+\\\}", r"[^/\"']+", re.escape(route.path)) + r"(?:[?\"']|$)")
        for fn in self.functions.values():
            if not fn.is_test or not fn.name.startswith("test"):
                continue
            src = ast.get_source_segment(self.files[fn.file].text, fn.node) or ""
            if (pattern and pattern.search(src)) or (function and re.search(rf"\b{re.escape(function)}\b", src)):
                out.append(fn)
        return out

    def source(self, rel: str, start: int, end: int) -> str:
        lines = self.files[rel].text.splitlines()
        return "\n".join(lines[max(start - 1, 0):end])

    def line(self, rel: str, line: int) -> str:
        lines = self.files[rel].text.splitlines()
        return lines[line - 1].strip() if 0 < line <= len(lines) else ""


# ---------------------------------------------------------------------- helpers
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
GUARD_WRAPPERS = {"method_decorator", "permission_classes", "authentication_classes"}
PLAIN_DECORATORS = {"staticmethod", "classmethod", "property", "wraps", "cache", "lru_cache", "cached_property", "override",
                    "api_view", "csrf_exempt", "require_http_methods", "require_GET", "require_POST"}


def _is_route_decorator(dec: ast.expr, verbs: set[str]) -> bool:
    return (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in verbs
            and bool(dec.args) and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str))


def _methods(dec: ast.Call) -> list[str]:
    """HTTP methods of a route decorator: the verb itself, or ``methods=[...]`` for ``@app.route`` (default GET)."""
    attr = dec.func.attr  # type: ignore[attr-defined]
    if attr.lower() in HTTP_METHODS:
        return [attr.upper()]
    listed = next((k.value for k in dec.keywords if k.arg == "methods"), None)
    if isinstance(listed, (ast.List, ast.Tuple, ast.Set)):
        found = [e.value.upper() for e in listed.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        if found:
            return found
    return ["GET"] if attr != "websocket" else ["WEBSOCKET"]


def _normalise_path(path: str) -> str:
    """Flask ``<int:order_id>`` and Django ``<int:pk>`` path variables become ``{order_id}``, like FastAPI."""
    return re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", path)


def _walk_own(fn: ast.AST) -> list[ast.AST]:
    """Walk a function body without descending into nested functions/classes."""
    out: list[ast.AST] = []
    body = getattr(fn, "body", None)
    stack: list[ast.AST] = list(body) if isinstance(body, list) else list(ast.iter_child_nodes(fn))
    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        stack.extend(fn.args.defaults)
        stack.extend(d for d in fn.args.kw_defaults if d is not None)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        out.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return out


def _call_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        base = _call_name(func.value) if not isinstance(func.value, ast.Call) else (_call_name(func.value.func) or "") + "()"
        return f"{base}.{func.attr}" if base else func.attr
    return None


def _strongest(found: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Prefer a role check, then required authentication, then optional authentication."""
    rank = lambda lv: 0 if lv.startswith("role") else (2 if lv == "optional" else 1)  # noqa: E731
    return min(found, key=lambda g: rank(g[0])) if found else None


def _depends_list(expr: ast.expr, packs: Packs) -> list[tuple[str, list[str]]]:
    """Each Depends(...) in a `dependencies=[...]` list."""
    items = expr.elts if isinstance(expr, (ast.List, ast.Tuple)) else [expr]
    return [d for d in (_depends_in(e, packs) for e in items) if d]


def _depends_in(expr: ast.expr, packs: Packs) -> tuple[str, list[str]] | None:
    markers = set(packs.fastapi["dependency_markers"])
    for node in ast.walk(expr):
        if isinstance(node, ast.Call) and (_call_name(node.func) or "").split(".")[-1] in markers and node.args:
            target = node.args[0]
            if isinstance(target, ast.Call):
                name = _call_name(target.func) or ast.unparse(target.func)
                args = [ast.literal_eval(a) if isinstance(a, ast.Constant) else ast.unparse(a) for a in target.args]
                args += [f"{k.arg}={ast.unparse(k.value)}" for k in target.keywords if k.arg]
                return name, [str(a) for a in args]
            return (_call_name(target) or ast.unparse(target)), []
    return None
