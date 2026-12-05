"""Remediation: deterministic fix templates and the fix verifier.

A fix is VERIFIED only when, on a temporary copy of the repository:
  1. a rescan no longer reports the finding and reports nothing new in the file,
  2. the repository's own tests still pass (coverage reported when configured),
  3. a generated regression test FAILS on the vulnerable code and PASSES on the fix.
The regression test is an ordinary pytest file the team can commit. PARTIAL
means some proof could not run (stated); FAILED means a check disproved it.
Ripple never commits, merges or deploys a fix.
"""

from __future__ import annotations

import ast
import difflib
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .diffmode import Diff, apply_diff, copy_tree, parse_diff, workdir
from .engine import ScanOptions, full_scan
from .index import RepoIndex
from .models import Finding, Verification
from .packs import load_packs

TEST_TIMEOUT_S = 180


@dataclass
class Fix:
    patch: str
    summary: str
    regression_test: str | None  # pytest source
    regression_path: str | None


class NoTemplate(Exception):
    pass


# ---------------------------------------------------------------------- templates
def propose_fix(finding: Finding, repo: Path, org_pack: str | None = None) -> Fix:
    index = RepoIndex(repo, load_packs(repo, org_pack))
    makers = {"sqli": _fix_sqli, "missing_auth": _fix_missing_auth, "sensitive_logging": _fix_logging, "path_traversal": _fix_path,
              **{fam: _fix_one_line for fam in ONE_LINE}}
    if finding.rule_family not in makers:
        raise NoTemplate(f"no deterministic template for {finding.rule_family}; follow the guidance: {finding.remediation.summary}")
    return makers[finding.rule_family](finding, index)


def candidate_fix(finding: Finding, repo: Path, patch: str, org_pack: str | None = None, source: str = "candidate patch") -> Fix:
    """A fix someone else wrote (a developer or an AI agent), held to the same proof as Ripple's own fixes.

    The regression test comes from the finding, not from the fix, so Ripple's test for the weakness type is reused
    when one exists. Without one, the best possible verdict is PARTIAL (rescan + the repository's own tests).
    """
    try:
        own = propose_fix(finding, repo, org_pack)
        test, path = own.regression_test, own.regression_path
    except (NoTemplate, AssertionError, ValueError, StopIteration):
        test = path = None
    return Fix(patch=patch, summary=f"{source} (written outside Ripple)", regression_test=test, regression_path=path)


def _udiff(rel: str, old: str, new: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True), f"a/{rel}", f"b/{rel}", n=3))


def _fix_sqli(f: Finding, index: RepoIndex) -> Fix:
    """Turn interpolated values into named bind parameters and pass them at execution."""
    rel = f.location.file
    text = index.files[rel].text
    fn = index.function_at(rel, f.location.start_line)
    assert fn is not None
    src_lines = text.splitlines(keepends=True)
    body = "".join(src_lines[fn.start - 1:fn.end])
    new_body = body
    params: dict[str, str] = {}

    def to_bind(match: re.Match[str]) -> str:
        literal = match.group(0)
        inner = literal[2:-1]
        def repl(m: re.Match[str]) -> str:
            before, name, after = m.group(1), m.group(2), m.group(3)
            if before == "'%" and after == "%'":
                params[name] = f'f"%{{{name}}}%"'
            elif before == "'" and after == "'":
                params[name] = name
            else:
                params[name] = name
            return f":{name}"
        converted = re.sub(r"('%|')?\{(\w+)\}(%'|')?", repl, inner)
        return f'"{converted}"'

    new_body = re.sub(r'f"[^"\n]*\{\w+\}[^"\n]*"', to_bind, _as_fstrings(new_body))
    if not params:
        raise NoTemplate("could not locate interpolated values to bind")
    bound = new_body
    # pass the parameters where the statement executes
    new_body = re.sub(r"\.from_statement\((\w+)\)\.all\(\)", lambda m: f".from_statement({m.group(1)}).params({_kw(params)}).all()", new_body)
    new_body = re.sub(r"session\.execute\((\w+)\)", lambda m: f"session.execute({m.group(1)}, {{{_dict(params)}}})", new_body)
    new_body = re.sub(r"session\.execute\(text\((\"[^\"]*\")\)\)", lambda m: f"session.execute(text({m.group(1)}), {{{_dict(params)}}})", new_body)
    if new_body == bound:
        # Not SQLAlchemy: a DB-API cursor or connection. The values go in a dictionary; the placeholder style is the driver's.
        style = _dbapi_style(text)
        if style is None:
            raise NoTemplate("the statement runs through a database API Ripple has no fix template for; bind the values with that driver's placeholders")
        if style == "pyformat":
            for name in params:
                new_body = re.sub(rf":{name}\b", f"%({name})s", new_body)
        with_values = re.sub(r"\.(execute|executemany)\(\s*((?:\"[^\"\n]*\")|[A-Za-z_]\w*)\s*\)", lambda m: f".{m.group(1)}({m.group(2)}, {{{_dict(params)}}})", new_body)
        if with_values == new_body:
            raise NoTemplate("could not find where the statement is executed, so no patch is proposed")
        new_body = with_values
    new_text = "".join(src_lines[:fn.start - 1]) + new_body + "".join(src_lines[fn.end:])
    patch = _udiff(rel, text, new_text)
    # router parameter type: a path id typed `str` while siblings use int
    patch += _tighten_route_types(f, index)
    test = _regression_test_sqli(f, index)
    return Fix(patch=patch, summary=f"Bind {', '.join(params)} as named parameters in {fn.short}() instead of interpolating them into SQL",
               regression_test=test[1] if test else None, regression_path=test[0] if test else None)


SQL_VERB = re.compile(r"(?i)\b(?:select|insert|update|delete)\b")


def _as_fstrings(body: str) -> str:
    """Rewrite ``"... %s" % value`` and ``"..." + value + "..."`` as f-strings, so one template binds all three spellings."""
    def percent(m: re.Match[str]) -> str:
        literal, names = m.group(1), [a.strip() for a in m.group(2).strip("() ").split(",") if a.strip()]
        if not SQL_VERB.search(literal) or "{" in literal or not all(re.fullmatch(r"[A-Za-z_]\w*", n) for n in names):
            return m.group(0)
        if len(re.findall(r"%[sd]", literal.replace("%%", ""))) != len(names):
            return m.group(0)
        left = iter(names)
        return 'f"' + re.sub(r"%%|%[sd]", lambda x: "%" if x.group(0) == "%%" else "{" + next(left) + "}", literal[1:-1]) + '"'

    def plus(m: re.Match[str]) -> str:
        parts = re.findall(r'"[^"\n]*"|str\(\w+\)|[A-Za-z_]\w*', m.group(0))
        if not SQL_VERB.search(m.group(0)) or "{" in m.group(0) or all(p.startswith('"') for p in parts):
            return m.group(0)
        return 'f"' + "".join(p[1:-1] if p.startswith('"') else "{" + (p[4:-1] if p.startswith("str(") else p) + "}" for p in parts) + '"'

    body = re.sub(r'(?<![\w"])("[^"\n]*%[sd][^"\n]*")\s*%\s*(\([^()\n]*\)|[A-Za-z_]\w*)', percent, body)
    return re.sub(r'(?<![\w"])"[^"\n]*"(?:\s*\+\s*(?:"[^"\n]*"|str\(\w+\)|[A-Za-z_]\w*(?![\w(.\[])))+', plus, body)


def _dbapi_style(source: str) -> str | None:
    """Placeholder style of the database driver the file imports: named (:name) or pyformat (%(name)s)."""
    if re.search(r"^\s*(?:import|from)\s+sqlite3\b", source, re.M):
        return "named"
    if re.search(r"^\s*(?:import|from)\s+(?:psycopg2?|pymysql|MySQLdb|mysql\.connector)\b", source, re.M):
        return "pyformat"
    return None


def _kw(params: dict[str, str]) -> str:
    return ", ".join(f"{k}={v}" for k, v in params.items())


def _dict(params: dict[str, str]) -> str:
    return ", ".join(f'"{k}": {v}' for k, v in params.items())


def _tighten_route_types(f: Finding, index: RepoIndex) -> str:
    patches = []
    for ep in f.exploitability.entry_points:
        route = next((r for r in index.routes if r.key == ep), None)
        if route is None:
            continue
        siblings = [r for r in index.routes if r.router_var == route.router_var and r.file == route.file and r is not route]
        fn = index.functions[route.handler]
        for p in route.user_inputs:
            types = {sp.annotation for s in siblings for sp in s.user_inputs if sp.name == p.name}
            if p.annotation == "str" and types == {"int"}:
                text = index.files[route.file].text
                lines = text.splitlines(keepends=True)
                for i in range(fn.start - 1, fn.end):
                    if f"{p.name}: str" in lines[i]:
                        lines[i] = lines[i].replace(f"{p.name}: str", f"{p.name}: int", 1)
                        patches.append(_udiff(route.file, text, "".join(lines)))
                        break
    return "".join(patches)


def _fix_missing_auth(f: Finding, index: RepoIndex) -> Fix:
    """Add the authentication parameter that the sibling routes use."""
    key = (f.sink_api or "").removeprefix("route:")
    route = next(r for r in index.routes if r.key == key)
    fn = index.functions[route.handler]
    siblings = [r for r in index.routes if r.router_var == route.router_var and r.file == route.file and r.requires_auth and r is not route]
    if not siblings:
        raise NoTemplate("no authenticated sibling route to copy the guard from")
    deps = [p for p in siblings[0].params if p.dependency]
    shared = [p for p in deps if all(any(q.dependency == p.dependency for q in r.params) for r in siblings)]
    # a known guard first; otherwise the dependency every authenticated sibling uses (user=Depends(me), me -> OAuth2 scheme)
    guard = next((p for p in deps if index.packs.auth_guard_for(p.dependency)), None) or next(iter(shared), None)
    if guard is None:
        raise NoTemplate("the sibling routes' guard could not be identified")
    text = index.files[route.file].text
    lines = text.splitlines(keepends=True)
    sig_line = next(i for i in range(fn.start - 1, fn.end) if f"def {fn.name}(" in lines[i])
    session = next((p for p in fn.params if p.dependency and "session" in p.dependency.lower()), None)
    anchor = f"{session.name}: {session.annotation}, " if session else f"def {fn.name}("
    insert = f"{guard.name}: {guard.annotation}, "
    if not guard.annotation:
        # user=Depends(current_user): a parameter with a default goes last
        dep = f"{guard.name}=Depends({guard.dependency})"
        new, n = re.subn(r"\((.*)\)(\s*(->[^:]*)?):", lambda m: f"({m.group(1)}{', ' if m.group(1).strip() else ''}{dep}){m.group(2)}:", lines[sig_line], count=1)
        if not n:
            raise NoTemplate("route signature spans several lines")
        lines[sig_line] = new
        test = _regression_test_auth(f, route, index)
        return Fix(patch=_udiff(route.file, text, "".join(lines)), summary=f"Require `{dep}` on {route.key}, as its sibling routes do",
                   regression_test=test[1] if test else None, regression_path=test[0] if test else None)
    if session and anchor in lines[sig_line]:
        lines[sig_line] = lines[sig_line].replace(anchor, anchor + insert, 1)
    else:
        lines[sig_line] = lines[sig_line].replace(f"def {fn.name}(", f"def {fn.name}({insert}", 1)
    patch = _udiff(route.file, text, "".join(lines))
    test = _regression_test_auth(f, route, index)
    return Fix(patch=patch, summary=f"Require `{guard.name}: {guard.annotation}` on {route.key}, as its sibling routes do",
               regression_test=test[1] if test else None, regression_path=test[0] if test else None)


def _fix_logging(f: Finding, index: RepoIndex) -> Fix:
    rel = f.location.file
    text = index.files[rel].text
    line = text.splitlines()[f.location.start_line - 1]
    m = re.search(r'("headers"\s*:\s*)(.+?)(,?)\s*$', line)
    if not m:
        raise NoTemplate("logging statement shape not recognised")
    allow = '{k: v for k, v in request.headers.items() if k.lower() in {"user-agent", "x-correlation-id", "content-type"}}'
    new_line = line[: m.start(2)] + allow + m.group(3)
    new_text = text.replace(line, new_line, 1)
    reg = _regression_test_logging(f, index)
    return Fix(patch=_udiff(rel, text, new_text), summary="Log an allow-list of operational headers only (no Authorization, Cookie or caller metadata)",
               regression_test=reg[1] if reg else None, regression_path=reg[0] if reg else None)


# Mechanical one-line fixes: (pattern, replacement, summary). Proven like any fix: rescan + the repository's tests.
ONE_LINE: dict[str, list[tuple[str, str, str]]] = {
    "tls_verify_off": [(r"\bverify\s*=\s*False\b", "verify=True", "Turn certificate verification back on (verify=True)")],
    "debug_enabled": [(r"\bdebug\s*=\s*True\b", "debug=False", "Start the server with debug off"),
                      (r"^(\s*DEBUG\s*=\s*)True\b", r"\1False", "Ship with DEBUG off")],
    "weak_hash": [(r"\bhashlib\.(md5|sha1)\(", "hashlib.sha256(",
                   "Use SHA-256 (use a password KDF such as hashlib.scrypt for passwords; re-hash stored values)")],
    "deserialization": [(r"\byaml\.load\(([^,()]+?)(?:,\s*Loader\s*=\s*[\w.]+)?\)", r"yaml.safe_load(\1)", "Parse YAML with yaml.safe_load")],
    "signature_check_off": [(r"([\"']verify_signature[\"']\s*:\s*)False", r"\1True", "Verify the token signature"),
                            (r"\bverify\s*=\s*False\b", "verify=True", "Verify the token signature")],
}


def _fix_one_line(f: Finding, index: RepoIndex) -> Fix:
    rel = f.location.file
    text = index.files[rel].text
    lines = text.splitlines(keepends=True)
    for n in range(f.location.start_line - 1, min(len(lines), (f.location.end_line or f.location.start_line))):
        for pattern, repl, summary in ONE_LINE[f.rule_family]:
            new, count = re.subn(pattern, repl, lines[n], count=1)
            if count:
                lines[n] = new
                return Fix(patch=_udiff(rel, text, "".join(lines)), summary=summary, regression_test=None, regression_path=None)
    raise NoTemplate(f"{f.rule_family} statement shape not recognised; follow the guidance: {f.remediation.summary}")


def _fix_path(f: Finding, index: RepoIndex) -> Fix:
    rel = f.location.file
    fn = index.function_at(rel, f.location.start_line)
    assert fn is not None
    text = index.files[rel].text
    lines = text.splitlines(keepends=True)
    param = f.tainted_params[0]
    for i in range(fn.start - 1, fn.end):
        m = re.match(r"(\s*)(\w+) = (self\.\w+|\w+) / " + re.escape(param) + r"\s*$", lines[i])
        if m:
            ind, var, root = m.groups()
            lines[i] = (f"{ind}root = {root}.resolve()\n{ind}{var} = (root / {param}).resolve()\n"
                        f"{ind}if not {var}.is_relative_to(root):\n{ind}    raise ValueError(\"Document name is outside the configured store\")\n")
            reg = _regression_test_path(f, fn, index)
            return Fix(patch=_udiff(rel, text, "".join(lines)), summary=f"Resolve the path and reject names outside the root in {fn.short}()",
                       regression_test=reg[1] if reg else None, regression_path=reg[0] if reg else None)
    raise NoTemplate("path construction shape not recognised")


# ---------------------------------------------------------------------- regression tests
def _fixtures(index: RepoIndex) -> tuple[str | None, str | None]:
    """Find the repository's test-client fixture and its lowest-privilege auth-header fixture."""
    client, headers = None, None
    for info in index.files.values():
        if not info.rel.endswith("conftest.py") or info.tree is None:
            continue
        for node in info.tree.body:
            if isinstance(node, ast.FunctionDef) and any("fixture" in ast.unparse(d) for d in node.decorator_list):
                src = ast.get_source_segment(info.text, node) or ""
                if "TestClient" in src and client is None:
                    client = node.name
                elif "Authorization" in src and headers is None:
                    headers = node.name
    return client, headers


def _regression_test_sqli(f: Finding, index: RepoIndex) -> tuple[str, str] | None:
    client, headers = _fixtures(index)
    if not client or not f.exploitability.entry_points:
        return None
    method, path = f.exploitability.entry_points[0].split(" ", 1)
    route = next(r for r in index.routes if r.key == f.exploitability.entry_points[0])
    payload = "1 OR 1=1"
    inputs = [p.name for p in route.user_inputs]
    path_params = re.findall(r"\{(\w+)(?::\w+)?\}", path)
    if path_params:
        url = re.sub(r"\{\w+(?::\w+)?\}", payload.replace(" ", "%20").replace("=", "%3D"), path, count=1)
        expectation = "assert response.status_code in (401, 403, 404, 422), response.text"
        why = "a non-numeric identifier must be rejected, never executed as SQL"
    elif inputs:
        url = f"{path}?{inputs[0]}=zzz%25%27%20OR%201%3D1%20--"
        expectation = "assert response.status_code == 200, response.text\n    assert response.json() == [], 'injected OR 1=1 returned rows'"
        why = "a quote in the search text must be treated as data"
    else:
        return None
    hdr = f", headers={headers}" if headers and route.auth_level else ""
    sig = f"{client}: TestClient" + (f", {headers}: dict[str, str]" if hdr else "")
    name = re.sub(r"\W+", "_", (f.location.symbol or "query").lower()).strip("_")
    source = f'''"""Regression test generated by Ripple for {f.id} ({f.cwe} {f.vuln_type}).

Fails on the vulnerable code, passes once values are bound. Commit it with the fix.
"""

from fastapi.testclient import TestClient


def test_{name}_rejects_sql_injection({sig}) -> None:
    # {why}
    response = {client}.{method.lower()}("{url}"{hdr})
    {expectation}
'''
    return f"tests/test_ripple_{name}_sqli.py", source


def _regression_test_auth(f: Finding, route: object, index: RepoIndex) -> tuple[str, str] | None:
    client, _ = _fixtures(index)
    if not client:
        return None
    method, path = route.key.split(" ", 1)  # type: ignore[attr-defined]
    url = re.sub(r"\{\w+(?::\w+)?\}", "1", path)
    name = re.sub(r"\W+", "_", path.strip("/")).strip("_")
    source = f'''"""Regression test generated by Ripple for {f.id} ({f.cwe}): {route.key} must require authentication."""  # type: ignore[attr-defined]

from fastapi.testclient import TestClient


def test_{name}_requires_authentication({client}: TestClient) -> None:
    response = {client}.{method.lower()}("{url}")
    assert response.status_code == 401, response.text
'''
    return f"tests/test_ripple_{name}_auth.py", source


def _regression_test_logging(f: Finding, index: RepoIndex) -> tuple[str, str] | None:
    """Send a request carrying a credential and a canary cookie; no log record may contain either."""
    client, headers = _fixtures(index)
    route = next((r for r in index.routes if r.key.startswith("GET ") and "{" not in r.key), None)
    if not client or route is None:
        return None
    path = route.key.split(" ", 1)[1]
    sig = f"{client}: TestClient" + (f", {headers}: dict[str, str]" if headers else "")
    creds = f"dict({headers})" if headers else '{"Authorization": "Bearer ripple-canary-token"}'
    name = re.sub(r"\W+", "_", (f.location.symbol or "logging").lower()).strip("_")
    source = f'''"""Regression test generated by Ripple for {f.id} ({f.cwe} {f.vuln_type}).

Fails while request headers are logged, passes once only an allow-list is logged. Commit it with the fix.
"""

import logging

import pytest
from fastapi.testclient import TestClient


def test_{name}_keeps_credentials_out_of_logs({sig}, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    sent = {creds}
    sent["Cookie"] = "session=ripple-canary-cookie"
    {client}.get("{path}", headers=sent)
    logged = " ".join(str(record.__dict__) for record in caplog.records)
    assert "ripple-canary-cookie" not in logged, "cookie value written to the logs"
    assert sent["Authorization"] not in logged, "bearer credential written to the logs"
'''
    return f"tests/test_ripple_{name}_logging.py", source


def _regression_test_path(f: Finding, fn: object, index: RepoIndex) -> tuple[str, str] | None:
    """Call the vulnerable method directly with ../ and a canary file outside its root."""
    cls, method = getattr(fn, "cls", None), getattr(fn, "name", "")
    if not cls or not f.tainted_params:
        return None
    init = index.functions.get(f"{fn.qualname.rsplit('.', 1)[0]}.__init__")  # type: ignore[attr-defined]
    if init is None or len([p for p in init.params if p.name != "self"]) != 1:
        return None
    module = f.location.file[:-3].replace("/", ".").removeprefix("src.")
    name = re.sub(r"\W+", "_", f"{cls}_{method}".lower())
    source = f'''"""Regression test generated by Ripple for {f.id} ({f.cwe} {f.vuln_type}).

Fails while {cls}.{method}() follows ../ out of its root, passes once the path is contained. Commit it with the fix.
"""

from pathlib import Path

from {module} import {cls}


def test_{name}_rejects_path_traversal(tmp_path: Path) -> None:
    (tmp_path / "outside.txt").write_text("ripple-canary", encoding="utf-8")
    store = {cls}(tmp_path / "root")
    try:
        content = store.{method}("../outside.txt")
    except (ValueError, PermissionError, OSError):
        return
    assert "ripple-canary" not in content, "a name with ../ read a file outside the configured root"
'''
    return f"tests/test_ripple_{name}_traversal.py", source


# ---------------------------------------------------------------------- verifier
@dataclass
class SuiteRun:
    """What one pytest run proved. ``complete`` is False when it timed out or ran no test at all."""
    passed: int
    failed: int        # assertion failures inside tests
    errors: int        # collection, import or fixture errors: the test did not really run
    coverage: float | None
    tail: str
    timed_out: bool = False
    exit_code: int | None = None   # pytest's own verdict: 0 only when every test passed and no plugin failed the run

    @property
    def complete(self) -> bool:
        return not self.timed_out and (self.passed + self.failed + self.errors) > 0


def run_tests(tree: Path, extra: list[str] | None = None) -> SuiteRun:
    """Run the repository's pytest suite offline in a subprocess."""
    src = tree / "src"
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tree), "PYTHONDONTWRITEBYTECODE": "1",
           "PYTHONPATH": str(src if src.is_dir() else tree), "NO_PROXY": "*", "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *(extra or [])]
    try:
        proc = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True, timeout=TEST_TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        return SuiteRun(0, 0, 0, None, f"tests timed out after {TEST_TIMEOUT_S}s", timed_out=True)
    out = proc.stdout + proc.stderr
    count = lambda word: int(m.group(1)) if (m := re.search(rf"(\d+) {word}", out)) else 0  # noqa: E731
    cov = float(m.group(1)) if (m := re.search(r"Total coverage: ([\d.]+)%", out)) else None
    return SuiteRun(count("passed"), count("failed"), count("error"), cov, "\n".join(out.strip().splitlines()[-6:]), exit_code=proc.returncode)


def verify_fix(finding: Finding, repo: Path, fix: Fix, *, org_pack: str | None = None, base_patch: str | None = None,
               run_code: bool = True) -> Verification:
    """Apply ``fix`` to a temp copy of ``repo`` (optionally after ``base_patch``) and prove it.

    With ``run_code=False`` only the re-scan is done: no test of the repository is executed.
    """
    notes: list[str] = []
    vulnerable = workdir() / "vulnerable"
    if base_patch:
        apply_diff(repo, parse_diff(base_patch), vulnerable)
    else:
        copy_tree(repo, vulnerable)
    fixed = workdir() / "fixed"
    try:
        apply_diff(vulnerable, parse_diff(fix.patch), fixed)
    except ValueError as exc:
        return Verification(verdict="FAILED", finding_gone=False, new_findings=0, notes=[f"patch does not apply: {exc}"])
    opts = ScanOptions(org_pack=org_pack, use_bandit=False)
    before = full_scan(vulnerable, opts)
    after = full_scan(fixed, opts)
    gone = not any(f.loose_key == finding.loose_key or f.fingerprint == finding.fingerprint for f in after.findings
                   if f.actionability.verdict == "actionable")
    before_keys = {f.loose_key for f in before.findings}
    new = [f for f in after.findings if f.loose_key not in before_keys and f.location.file in fix.patch]
    notes.append("rescan: finding no longer reported" if gone else "rescan: finding STILL reported")
    has_tests = any(p.name.startswith("test_") for p in fixed.rglob("test_*.py"))
    passed = failed = None
    coverage = None
    suite_proven = False
    if not run_code:
        notes.append("tests not run: the server executes code from an upload only when RIPPLE_RUN_UPLOADED_CODE=1")
        has_tests = False
    elif has_tests:
        suite = run_tests(fixed)
        passed, failed, coverage = suite.passed, suite.failed + suite.errors, suite.coverage
        if suite.timed_out:
            notes.append(f"existing tests on the fixed code: {suite.tail}; behaviour preservation not proven")
        elif not suite.complete:
            notes.append("existing tests on the fixed code: no test ran (none collected); behaviour preservation not proven")
        else:
            notes.append(f"existing tests on the fixed code: {passed} passed, {failed} failed" + (f", coverage {coverage}%" if coverage is not None else ""))
        if failed:
            notes.append(suite.tail)
        suite_proven = suite.complete and suite.exit_code == 0
        if suite.complete and not failed and suite.exit_code != 0:
            # e.g. a coverage threshold or a plugin failed the run although no test failed: pytest did not succeed
            notes.append(f"pytest exited with code {suite.exit_code} although no test failed; behaviour preservation not proven")
    else:
        notes.append("no test suite found: behaviour preservation not proven")
    fail_before = pass_after = None
    if fix.regression_test and fix.regression_path and has_tests:
        for tree in (vulnerable, fixed):
            (tree / fix.regression_path).write_text(fix.regression_test, encoding="utf-8")
        b = run_tests(vulnerable, [fix.regression_path, "-o", "addopts="])
        a = run_tests(fixed, [fix.regression_path, "-o", "addopts="])
        if not b.complete or b.errors or not a.complete:
            # A test that crashed or never ran proves nothing either way.
            why = "timed out" if (b.timed_out or a.timed_out) else "did not run (collection or import error)"
            notes.append(f"regression test {fix.regression_path} {why}: not counted as proof")
            if a.complete and (a.failed or a.errors):
                pass_after = False
        else:
            fail_before = b.failed > 0
            pass_after = a.passed > 0 and a.failed == 0 and a.errors == 0 and a.exit_code == 0
            notes.append(f"regression test {fix.regression_path}: {'fails' if fail_before else 'does NOT fail'} on the vulnerable code, "
                         f"{'passes' if pass_after else 'does NOT pass'} on the fix")
    elif not fix.regression_test:
        notes.append("no regression-test template for this finding type: verified by rescan + existing tests only")
    if not gone or new or (failed or 0) > 0 or fail_before is False or pass_after is False:
        verdict = "FAILED"
    elif has_tests and suite_proven and fail_before and pass_after:
        verdict = "VERIFIED"
    else:
        verdict = "PARTIAL"
    return Verification(verdict=verdict, finding_gone=gone, new_findings=len(new), tests_passed=passed, tests_failed=failed,  # type: ignore[arg-type]
                        coverage_percent=coverage, regression_test_failed_before=fail_before, regression_test_passed_after=pass_after,
                        regression_test=fix.regression_test, notes=notes)


def combined_patch(*patches: str) -> str:
    return "".join(p for p in patches if p)


def changed_paths(patch: str) -> list[str]:
    return parse_diff(patch).changed_files if patch.strip() else []


__all__ = ["Diff", "Fix", "NoTemplate", "SuiteRun", "candidate_fix", "propose_fix", "verify_fix", "run_tests"]
