"""Code rules for JavaScript, TypeScript, Java, Go and C#.

This is not the Python analysis. The rules match statements. For JavaScript/TypeScript (Express-style routes) and
Java (Spring mappings) Ripple also reads the routes, their guards and the request values a handler uses, and it
looks one call deep by name, so a finding there can say which route reaches it and whether that route is guarded.
Go (net/http, gin, echo, chi) and C# (controller attributes, minimal API) are read the same way. Every finding states which of these applied. The diff classification,
scoring, gate, decision memory and reports are the same as for Python.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..findings import make_finding
from ..index import RepoIndex
from ..models import EvidenceItem, Finding

LANGUAGES = {"javascript": "JS", "typescript": "JS", "java": "JAVA", "go": "GO", "csharp": "CS"}
WITH_ROUTES = {"JS", "JAVA", "GO", "CS"}
SQL_WORD = r"(?i:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)"
PLACEHOLDER = re.compile(r"(?i)changeme|example|placeholder|your[_-]|xxxx|<[^>]+>|\$\{|process\.env|System\.getenv|os\.Getenv|dummy|test")
GUARD_NAME = re.compile(r"(?i)auth|require|verify|protect|ensure|guard|passport|jwt|session|login|permission|role")
PUBLIC_PATH = re.compile(r"(?i)/(health|healthz|ready|live|ping|status|metrics|login|signin|sign-in|register|signup|public|docs|favicon)\b")
COMMENT = re.compile(r"^\s*(?://|\*|/\*|#)")


@dataclass(frozen=True)
class Rule:
    family: str
    rule_id: str
    pattern: re.Pattern[str]
    message: str
    sink: str
    needs: re.Pattern[str] | None = None     # the file must also contain this, or the rule stays quiet


@dataclass
class Route:
    file: str
    start: int
    end: int
    key: str                                  # "GET /orders/search"
    guard: str | None
    text: str
    inputs: set[str] = field(default_factory=set)      # names that hold request values inside the handler


def _r(text: str) -> re.Pattern[str]:
    return re.compile(text)


def _secret(decl: str, quote: str = "\"") -> re.Pattern[str]:
    return _r(r"(?i)" + decl + r"\w*(?:password|passwd|secret|api_?key|token)\w*\s*:?=\s*" + quote + r"([^\"'`\s]{8,})" + quote)


RULES = {
    "JS": [
        Rule("sqli", "RIPPLE-JS-SQLI", _r(r"`[^`]*" + SQL_WORD + r"[^`]*\$\{(?!\s*[\d.]+\s*\})[^`]*`|\"[^\"]*" + SQL_WORD + r"[^\"]*\"\s*\+\s*[A-Za-z_$]|'[^']*" + SQL_WORD + r"[^']*'\s*\+\s*[A-Za-z_$]"),
             "SQL statement built from a variable (template literal or string concatenation)", "sql-string"),
        Rule("cmdi", "RIPPLE-JS-CMDI", _r(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[A-Za-z_$][\w$.]*\s*[,)])"),
             "Shell command built from a variable and run through child_process", "child_process.exec", needs=_r(r"child_process")),
        Rule("code_injection", "RIPPLE-JS-EVAL", _r(r"(?<![\w.$])eval\s*\(\s*(?![\"'`])|new\s+Function\s*\(\s*(?![\"'`)])"),
             "A value is evaluated as code (eval or new Function)", "eval"),
        Rule("hardcoded_secret", "RIPPLE-JS-SECRET", _r(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\w*[\"']?\s*[:=]\s*[\"'`]([^\"'`\s]{8,})[\"'`]"),
             "A credential is written in the source", "literal"),
        Rule("path_traversal", "RIPPLE-JS-PATH", _r(r"\b(?:readFile|readFileSync|createReadStream|sendFile|download|unlink|unlinkSync|writeFile|writeFileSync)\s*\([^;]*?(?:req\.(?:query|params|body)|\+\s*[A-Za-z_$]|\$\{)"),
             "File path built from a variable", "fs"),
        Rule("ssrf", "RIPPLE-JS-SSRF", _r(r"\b(?:axios(?:\.(?:get|post|put|request))?|fetch|got|needle|superagent\.get|https?\.get)\s*\(\s*(?:req\.(?:query|params|body)|`[^`]*\$\{\s*req\.)"),
             "Outbound request to an address taken from the request", "http-client"),
        Rule("weak_hash", "RIPPLE-JS-WEAK-HASH", _r(r"createHash\s*\(\s*[\"'](?i:md5|sha1)[\"']"), "MD5 or SHA-1 used as a digest", "crypto"),
        Rule("tls_verify_off", "RIPPLE-JS-TLS", _r(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*\]?\s*=\s*[\"']?0"),
             "TLS certificate verification is switched off", "tls"),
    ],
    "JAVA": [
        Rule("sqli", "RIPPLE-JAVA-SQLI", _r(r"\"[^\"]*" + SQL_WORD + r"[^\"]*\"\s*\+\s*[A-Za-z_]"), "SQL statement built by string concatenation", "sql-string"),
        Rule("cmdi", "RIPPLE-JAVA-CMDI", _r(r"(?:getRuntime\(\)\s*\.\s*exec|new\s+ProcessBuilder)\s*\([^;]*\+\s*[A-Za-z_]"),
             "Operating-system command built by string concatenation", "Runtime.exec"),
        Rule("deserialization", "RIPPLE-JAVA-DESERIALIZATION", _r(r"new\s+ObjectInputStream\s*\("), "Java native deserialisation (ObjectInputStream) of a stream", "ObjectInputStream"),
        Rule("weak_hash", "RIPPLE-JAVA-WEAK-HASH", _r(r"MessageDigest\s*\.\s*getInstance\s*\(\s*\"(?i:md5|sha-?1)\""), "MD5 or SHA-1 used as a digest", "MessageDigest"),
        Rule("path_traversal", "RIPPLE-JAVA-PATH", _r(r"(?:new\s+File(?:InputStream|Reader|OutputStream)?|Paths\.get|Path\.of)\s*\([^;)]*\+\s*[A-Za-z_]"),
             "File path built by string concatenation", "java.io"),
        Rule("ssrf", "RIPPLE-JAVA-SSRF", _r(r"new\s+URL\s*\(\s*[A-Za-z_]\w*\s*\)|\.(?:getForObject|getForEntity|postForObject)\s*\(\s*[A-Za-z_]\w*\s*,"),
             "Outbound request to an address held in a variable", "http-client", needs=_r(r"openConnection|openStream|RestTemplate|HttpClient")),
        Rule("tls_verify_off", "RIPPLE-JAVA-TLS", _r(r"NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\([^;]*->\s*true"), "TLS host name verification is switched off", "tls"),
        Rule("hardcoded_secret", "RIPPLE-JAVA-SECRET", _secret(r"\bString\s+"), "A credential is written in the source", "literal"),
    ],
    "GO": [
        Rule("sqli", "RIPPLE-GO-SQLI", _r(r"\"[^\"]*" + SQL_WORD + r"[^\"]*\"\s*\+\s*[A-Za-z_]|Sprintf\s*\(\s*\"[^\"]*" + SQL_WORD + r"[^\"]*%[svdq]"),
             "SQL statement built from a variable (concatenation or Sprintf)", "sql-string"),
        Rule("cmdi", "RIPPLE-GO-CMDI", _r(r"exec\.Command(?:Context)?\s*\([^)]*\"(?:sh|bash|cmd)\"\s*,\s*\"(?:-c|/c)\"\s*,\s*[^\")]*[A-Za-z_]"),
             "Shell command built from a variable", "exec.Command"),
        Rule("weak_hash", "RIPPLE-GO-WEAK-HASH", _r(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\("), "MD5 or SHA-1 used as a digest", "crypto"),
        Rule("tls_verify_off", "RIPPLE-GO-TLS", _r(r"InsecureSkipVerify\s*:\s*true"), "TLS certificate verification is switched off", "tls"),
        Rule("path_traversal", "RIPPLE-GO-PATH", _r(r"\b(?:os\.Open|os\.ReadFile|os\.Create|os\.Remove|ioutil\.ReadFile|http\.ServeFile)\s*\([^;]*?\+\s*[A-Za-z_]"),
             "File path built by string concatenation", "os"),
        Rule("ssrf", "RIPPLE-GO-SSRF", _r(r"\bhttp\.(?:Get|Head|Post)\s*\(\s*[A-Za-z_]\w*\s*[,)]"), "Outbound request to an address held in a variable", "http-client"),
        Rule("hardcoded_secret", "RIPPLE-GO-SECRET", _secret(r"\b"), "A credential is written in the source", "literal"),
    ],
    "CS": [
        Rule("sqli", "RIPPLE-CS-SQLI", _r(r"\$\"[^\"]*" + SQL_WORD + r"[^\"]*\{|\"[^\"]*" + SQL_WORD + r"[^\"]*\"\s*\+\s*[A-Za-z_]"),
             "SQL statement built from a variable (interpolated string or concatenation)", "sql-string"),
        Rule("cmdi", "RIPPLE-CS-CMDI", _r(r"Process\.Start\s*\([^;]*(?:\+\s*[A-Za-z_]|\$\")"), "Operating-system command built from a variable", "Process.Start"),
        Rule("deserialization", "RIPPLE-CS-DESERIALIZATION", _r(r"new\s+BinaryFormatter\s*\("), "BinaryFormatter deserialisation of a stream", "BinaryFormatter"),
        Rule("weak_hash", "RIPPLE-CS-WEAK-HASH", _r(r"\b(?:MD5|SHA1)\.Create\s*\(|new\s+(?:MD5|SHA1)CryptoServiceProvider"), "MD5 or SHA-1 used as a digest", "crypto"),
        Rule("tls_verify_off", "RIPPLE-CS-TLS", _r(r"DangerousAcceptAnyServerCertificateValidator|ServerCertificateValidationCallback\s*[+]?=\s*[^;]*=>\s*true"),
             "TLS certificate verification is switched off", "tls"),
        Rule("path_traversal", "RIPPLE-CS-PATH", _r(r"\b(?:File\.(?:ReadAllText|ReadAllBytes|OpenRead|Delete|WriteAllText)|new\s+FileStream|PhysicalFile)\s*\([^;]*?(?:\+\s*[A-Za-z_]|\$\"[^\"]*\{)"),
             "File path built from a variable", "System.IO"),
        Rule("ssrf", "RIPPLE-CS-SSRF", _r(r"\.(?:GetAsync|GetStringAsync|GetStreamAsync|PostAsync)\s*\(\s*[A-Za-z_]\w*\s*[,)]"),
             "Outbound request to an address held in a variable", "http-client", needs=_r(r"HttpClient")),
        Rule("hardcoded_secret", "RIPPLE-CS-SECRET", _secret(r"\bstring\s+"), "A credential is written in the source", "literal"),
    ],
}

# The catalogue's remediation text is written for Python. These say the same thing in each language's own terms.
FIX = {
    "sqli": {"JS": "Pass the value as a bound parameter (db.query(\"... WHERE id = $1\", [value])). Choose column and table names from a fixed list.",
             "JAVA": "Use a PreparedStatement with ? placeholders and set each value. Choose column and table names from a fixed list.",
             "GO": "Pass the value as a query argument (db.Query(\"... WHERE id = $1\", value)) instead of building the string.",
             "CS": "Use a parameterised command (command.Parameters.AddWithValue). Choose column and table names from a fixed list."},
    "cmdi": {"JS": "Use execFile or spawn with an argument array and no shell, and allow-list the command.",
             "JAVA": "Give ProcessBuilder the program and each argument separately, and allow-list the values.",
             "GO": "Call exec.Command with the program and separate arguments, without a shell.",
             "CS": "Use ProcessStartInfo with ArgumentList and UseShellExecute = false, and allow-list the values."},
    "code_injection": {"JS": "Do not evaluate request data. Parse it (JSON.parse) or map it to a fixed set of operations."},
    "deserialization": {"JAVA": "Do not read untrusted streams with ObjectInputStream. Use a data-only format such as JSON, or an ObjectInputFilter allow-list.",
                        "CS": "Do not use BinaryFormatter. Use System.Text.Json or another data-only format."},
    "path_traversal": {"*": "Resolve the path against a fixed base folder and refuse a result outside it. Where you can, take the file name from a fixed list."},
    "ssrf": {"*": "Check the destination against an allow-list of hosts before the request, and do not follow redirects to other hosts."},
    "weak_hash": {"*": "Use SHA-256 or stronger. For passwords use a password hashing function (bcrypt, scrypt, Argon2)."},
    "tls_verify_off": {"*": "Keep certificate verification on, and trust the corporate CA bundle instead."},
    "hardcoded_secret": {"*": "Remove the value from the source, rotate it, and read it from the secret store or the environment."},
    "missing_auth": {"*": "Add the guard its sibling routes use, or record why this route is public."},
}


def _fix(f: Finding, kind: str) -> Finding:
    text = FIX.get(f.rule_family, {})
    f.remediation.summary = text.get(kind) or text.get("*") or f.remediation.summary
    return f


METHOD = r"(?:public|private|protected|internal|static|final|async|override|virtual|\s)+[\w<>\[\],.? ]+\s+([A-Za-z_]\w*)\s*\([^;{]*\)\s*(?:throws [\w., ]+)?\s*\{?\s*$"
SYMBOL = {
    "JS": re.compile(r"(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\())"),
    "JAVA": re.compile(METHOD), "CS": re.compile(METHOD),
    "GO": re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),
}
NOT_A_NAME = {"if", "for", "while", "switch", "catch", "return", "new", "else", "using", "lock"}

JS_ROUTE = re.compile(r"""\b[A-Za-z_$][\w$]*\.(get|post|put|patch|delete)\s*\(\s*(["'`])(/[^"'`]*)\2\s*,(.*)""")
JS_USE = re.compile(r"""\b[A-Za-z_$][\w$]*\.use\s*\(\s*([A-Za-z_$][\w$.]*)\s*(?:\([^)]*\))?\s*\)""")
JS_HANDLER = re.compile(r"(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|\w+\s*=>)")
JS_INPUT = re.compile(r"req\.(?:query|params|body|headers|cookies)\b")
JS_INPUT_NAME = re.compile(r"(?:const|let|var)\s+(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))\s*=\s*req\.(?:query|params|body|headers|cookies)")
JAVA_MAPPING = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(([^)]*)\))?")
JAVA_GUARD = re.compile(r"@(PreAuthorize|Secured|RolesAllowed)\b")
JAVA_INPUT = re.compile(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)(?:\([^)]*\))?\s+(?:final\s+)?[\w<>\[\],.? ]+?\s+(\w+)\s*[,)]")


GO_ROUTE = re.compile(r"""\b[A-Za-z_][\w.]*\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\s*\(\s*"((?:[A-Z]+ )?/[^"]*)"\s*,(.*)""")
GO_USE = re.compile(r"\.Use\s*\(\s*([A-Za-z_][\w.]*)")
GO_READ = r"(?:\.URL\.Query\(\)|\.FormValue\(|\.PostFormValue\(|\.Query\(|\.Param\(|\.PathValue\(|mux\.Vars\(|\.Header\.Get\()"
GO_INPUT = re.compile(GO_READ)
GO_INPUT_NAME = re.compile(r"\b([A-Za-z_]\w*)\s*:?=\s*[^\n]*" + GO_READ)
CS_HTTP = re.compile(r"\[Http(Get|Post|Put|Patch|Delete)\s*(?:\(\s*\"([^\"]*)\")?")
CS_ROUTE = re.compile(r"\[Route\s*\(\s*\"([^\"]*)\"")
CS_MAP = re.compile(r"\.Map(Get|Post|Put|Patch|Delete)\s*\(\s*\"([^\"]*)\"\s*,\s*(?:async\s*)?\(([^)]*)\)")
DIRECT_INPUT = {"JS": JS_INPUT, "GO": GO_INPUT}


def _block_end(lines: list[str], start: int) -> int:
    """Last line (1-based) of the brace block that opens at or after line ``start``."""
    depth, opened = 0, False
    for i in range(start - 1, min(len(lines), start + 300)):
        depth += lines[i].count("{") - lines[i].count("}")
        opened = opened or "{" in lines[i]
        if opened and depth <= 0:
            return i + 1
        if not opened and i > start + 3:
            break
    return start


def _js_routes(rel: str, lines: list[str]) -> list[Route]:
    out, global_guard = [], None
    for i, line in enumerate(lines, 1):
        if COMMENT.match(line):
            continue
        use = JS_USE.search(line)
        if use and GUARD_NAME.search(use.group(1)):
            global_guard = global_guard or use.group(1)
        m = JS_ROUTE.search(line)
        if not m:
            continue
        before_handler = JS_HANDLER.split(m.group(4), maxsplit=1)[0]
        named = [name for name in re.findall(r"[A-Za-z_$][\w$.]*", before_handler) if GUARD_NAME.search(name)]
        end = _block_end(lines, i)
        text = "\n".join(lines[i - 1:end])
        inputs: set[str] = set()
        for found in JS_INPUT_NAME.finditer(text):
            inputs |= {n.split(":")[0].strip() for n in (found.group(1) or found.group(2)).split(",") if n.strip()}
        out.append(Route(rel, i, end, f"{m.group(1).upper()} {m.group(3)}", named[0] if named else global_guard, text, inputs))
    return out


def _java_routes(rel: str, lines: list[str]) -> list[Route]:
    out: list[Route] = []
    prefix, class_guard, pending = "", None, []
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("@"):
            pending.append(s)
            continue
        if not s or COMMENT.match(line):
            continue
        notes = " ".join(pending)
        pending = []
        if re.search(r"\b(?:class|interface)\s+\w+", s):
            m = JAVA_MAPPING.search(notes)
            path = re.search(r"\"([^\"]*)\"", m.group(2) or "") if m else None
            prefix = path.group(1).rstrip("/") if path else ""
            g = JAVA_GUARD.search(notes)
            class_guard = g.group(1) if g else None
            continue
        m = JAVA_MAPPING.search(notes)
        if not m:
            continue
        path = re.search(r"\"([^\"]*)\"", m.group(2) or "")
        verb = m.group(1).upper() if m.group(1) != "Request" else (re.search(r"RequestMethod\.(\w+)", m.group(2) or "") or [None, "ANY"])[1]
        g = JAVA_GUARD.search(notes)
        end = _block_end(lines, i)
        signature = " ".join(x.strip() for x in lines[i - 1:min(end, i + 6)]).split("{")[0]
        out.append(Route(rel, i, end, f"{verb} {prefix}{path.group(1) if path else ''}" or verb, g.group(1) if g else class_guard,
                         "\n".join(lines[i - 1:end]), set(JAVA_INPUT.findall(signature + ")"))))
    return out


def _go_routes(rel: str, lines: list[str]) -> list[Route]:
    out, global_guard = [], None
    for i, line in enumerate(lines, 1):
        if COMMENT.match(line):
            continue
        use = GO_USE.search(line)
        if use and GUARD_NAME.search(use.group(1)):
            global_guard = global_guard or use.group(1)
        m = GO_ROUTE.search(line)
        if not m:
            continue
        verb, path = m.group(1).upper(), m.group(2)
        if " " in path:
            verb, path = path.split(" ", 1)
        elif verb in {"HANDLEFUNC", "HANDLE"}:
            verb = "ANY"
        before = m.group(3).split("func(")[0]
        names = re.findall(r"[A-Za-z_][\w.]*", before)
        start = i
        if "func(" not in m.group(3) and names:                       # a named handler: its body is the route's body
            handler = names[-1].split(".")[-1]
            names = names[:-1]
            start = next((n for n, l in enumerate(lines, 1) if re.match(rf"func\s+(?:\([^)]*\)\s*)?{re.escape(handler)}\s*\(", l)), i)
        guard = next((n for n in names if GUARD_NAME.search(n)), None)
        end = _block_end(lines, start)
        text = "\n".join(lines[start - 1:end])
        out.append(Route(rel, start, end, f"{verb} {path}", guard or global_guard, text, set(GO_INPUT_NAME.findall(text)) - {"err", "_"}))
    return out


def _cs_routes(rel: str, lines: list[str]) -> list[Route]:
    out: list[Route] = []
    prefix, class_guard, pending = "", None, []

    def names(parameters: str) -> set[str]:
        cleaned = re.sub(r"\[[^\]]*\]", "", parameters)
        return {p.split("=")[0].split()[-1] for p in cleaned.split(",") if p.split("=")[0].split()}

    for i, line in enumerate(lines, 1):
        s = line.strip()
        mapped = CS_MAP.search(s)
        if mapped:                                                    # minimal API: app.MapGet("/x", (string q) => ...)
            end = _block_end(lines, i)
            text = "\n".join(lines[i - 1:end])
            guard = "RequireAuthorization" if "RequireAuthorization" in text else None
            out.append(Route(rel, i, end, f"{mapped.group(1).upper()} {mapped.group(2)}", guard, text, names(mapped.group(3))))
            continue
        if s.startswith("["):
            pending.append(s)
            continue
        if not s or COMMENT.match(line):
            continue
        notes = " ".join(pending)
        pending = []
        declared = re.search(r"\bclass\s+(\w+)", s)
        if declared:
            route = CS_ROUTE.search(notes)
            prefix = "/" + route.group(1).strip("/").replace("[controller]", re.sub(r"Controller$", "", declared.group(1)).lower()) if route else ""
            class_guard = "Authorize" if "[Authorize" in notes else None
            continue
        m = CS_HTTP.search(notes)
        if not m:
            continue
        guard = None if "[AllowAnonymous" in notes else "Authorize" if "[Authorize" in notes else class_guard
        end = _block_end(lines, i)
        signature = re.search(r"\((.*)\)", " ".join(x.strip() for x in lines[i - 1:min(end, i + 6)]).split("{")[0])
        path = "/".join(x for x in (prefix.strip("/"), (m.group(2) or "").strip("/")) if x)
        out.append(Route(rel, i, end, f"{m.group(1).upper()} /{path}", guard, "\n".join(lines[i - 1:end]), names(signature.group(1)) if signature else set()))
    return out


ROUTE_READERS = {"JS": _js_routes, "JAVA": _java_routes, "GO": _go_routes, "CS": _cs_routes}


def _routes(kind: str, rel: str, lines: list[str]) -> list[Route]:
    return ROUTE_READERS[kind](rel, lines)


def _sources(index: RepoIndex) -> dict[str, tuple[str, list[str]]]:
    return {info.rel: (LANGUAGES[info.language], info.text.splitlines()) for info in index.files.values()
            if info.language in LANGUAGES and not any(len(line) > 2000 for line in info.text.splitlines()[:5])}     # skip minified bundles


def route_counts(index: RepoIndex) -> tuple[int, int]:
    """(routes read, routes with a guard) in the languages these rules read routes for."""
    found = [r for rel, (kind, lines) in _sources(index).items() for r in _routes(kind, rel, lines)]
    return len(found), sum(1 for r in found if r.guard)


def scan_patterns(index: RepoIndex, files: set[str] | None = None) -> list[Finding]:
    sources = _sources(index)
    routes = {rel: _routes(kind, rel, lines) for rel, (kind, lines) in sources.items()}
    out: list[Finding] = []
    for rel, (kind, lines) in sources.items():
        if files is not None and rel not in files:
            continue
        language = index.files[rel].language
        text = "\n".join(lines)
        seen: set[tuple[str, int]] = set()
        for i, line in enumerate(lines, 1):
            if COMMENT.match(line):
                continue
            window = " ".join(part.strip() for part in lines[i - 1:i + 2])      # a call often spans two or three lines
            for rule in RULES[kind]:
                if rule.needs and not rule.needs.search(text):
                    continue
                m = rule.pattern.search(line)
                if not m and rule.family in {"sqli", "cmdi"}:
                    m = rule.pattern.search(window)
                    if m and m.start() >= len(line.strip()):          # the statement starts on a later line: it is reported there
                        m = None
                if not m or (rule.family, i) in seen:
                    continue
                if rule.family == "hardcoded_secret" and PLACEHOLDER.search(m.group(1) if m.lastindex else line):
                    continue
                seen.add((rule.family, i))
                inside = next((r for r in routes[rel] if r.start <= i <= r.end), None)
                symbol = inside.key if inside else _symbol(kind, lines, i)
                f = make_finding(family=rule.family, rule_id=rule.rule_id, file=rel, start=i, symbol=symbol, snippet=line.strip(), message=rule.message,
                                 sink_api=rule.sink, discriminator=rule.sink,
                                 evidence=[EvidenceItem(kind="code", file=rel, line=i, detail=rule.message, code=line.strip()[:200])])
                _reach(f, kind, language, inside, symbol, window, routes, sources)
                out.append(_fix(f, kind))
        out.extend(_unguarded(kind, rel, lines, routes[rel]))
    return out


def _reach(f: Finding, kind: str, language: str, inside: Route | None, symbol: str | None, statement: str, routes: dict[str, list[Route]],
           sources: dict[str, tuple[str, list[str]]]) -> None:
    """Say which route reaches the statement, when Ripple can tell, and say so plainly when it cannot."""
    exp = f.exploitability
    if inside:
        exp.reachable, exp.entry_points, exp.authenticated = True, [inside.key], bool(inside.guard)
        exp.attack_path = [f"{inside.key} ({'auth: ' + inside.guard if inside.guard else 'no auth guard'})"]
        direct = DIRECT_INPUT[kind].search(statement) if kind in DIRECT_INPUT else None
        named = sorted(n for n in inside.inputs if re.search(rf"\b{re.escape(n)}\b", statement))
        if direct or named:
            exp.user_controlled_input = True
            f.tainted_params = named
            f.evidence.append(EvidenceItem(kind="dataflow", file=f.location.file, line=f.location.start_line,
                                           detail=f"The statement uses a request value ({direct.group(0) if direct else ', '.join(named)}) inside the handler of {inside.key}"))
        f.evidence.append(EvidenceItem(kind="auth", file=inside.file, line=inside.start,
                                       detail=f"Route {inside.key}: " + (f"guarded by {inside.guard}" if inside.guard else "no authentication guard on the route")))
        return
    callers = [r for rs in routes.values() for r in rs if symbol and len(symbol) >= 4 and _calls(r, symbol, f.location.file, kind, sources)]
    if callers:
        exp.reachable, exp.entry_points = True, [r.key for r in callers[:3]]
        exp.authenticated = all(r.guard for r in callers)
        first = callers[0]
        exp.attack_path = [f"{first.key} ({'auth: ' + first.guard if first.guard else 'no auth guard'})", f"{symbol}()"]
        call = re.search(rf"\b{re.escape(symbol)}\s*\(([^)]*)\)", first.text)
        passed = sorted(n for n in first.inputs if call and re.search(rf"\b{re.escape(n)}\b", call.group(1)))
        if passed or (kind in DIRECT_INPUT and call and DIRECT_INPUT[kind].search(call.group(1))):
            exp.user_controlled_input = True
            f.tainted_params = passed
        f.evidence.append(EvidenceItem(kind="dataflow", file=first.file, line=first.start,
                                       detail=f"{symbol}() is called from the handler of {first.key}" + (f" with the request value {', '.join(passed)}" if passed else "")
                                       + " (matched by name, one call deep)"))
        return
    f.evidence.append(EvidenceItem(kind="scanner", file=f.location.file, detail=f"No route in the {language} code calls this by name. Ripple looks one call deep here, "
                                   "so a longer call chain would not be seen"))


def _calls(route: Route, symbol: str, target_file: str, kind: str, sources: dict[str, tuple[str, list[str]]]) -> bool:
    """Does the route's handler call ``symbol`` as defined in ``target_file``? By name; in Java the receiver's declared type must be that file's class."""
    if sources[route.file][0] != kind or not re.search(rf"\b{re.escape(symbol)}\s*\(", route.text):
        return False
    if kind not in {"JAVA", "CS"}:
        return True
    owner = target_file.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    caller_text = "\n".join(sources[route.file][1])
    receivers = set(re.findall(rf"\b(\w+)\s*\.\s*{re.escape(symbol)}\s*\(", route.text))
    if not receivers:
        return route.file == target_file
    return any(re.search(rf"\b{re.escape(owner)}\s+{re.escape(x)}\b", caller_text) for x in receivers)


def _unguarded(kind: str, rel: str, lines: list[str], routes: list[Route]) -> list[Finding]:
    """A route without a guard in a file where the other routes have one."""
    guarded = [r for r in routes if r.guard]
    out = []
    for r in routes:
        if r.guard or len(guarded) < 2 or PUBLIC_PATH.search(r.key):
            continue
        names = sorted({g.guard for g in guarded if g.guard})
        f = make_finding(family="missing_auth", rule_id=f"RIPPLE-{kind}-MISSING-AUTH", file=rel, start=r.start, symbol=r.key, snippet=lines[r.start - 1].strip(),
                         message=f"{r.key} has no authentication guard", sink_api=f"route:{r.key}", discriminator=r.key,
                         evidence=[EvidenceItem(kind="auth", file=rel, line=r.start, detail=f"{len(guarded)} sibling routes in this file require {', '.join(names)}; {r.key} does not",
                                                code=lines[r.start - 1].strip()[:200])])
        f.exploitability.reachable, f.exploitability.entry_points, f.exploitability.authenticated = True, [r.key], False
        f.exploitability.user_controlled_input = bool(r.inputs) or bool(kind in DIRECT_INPUT and DIRECT_INPUT[kind].search(r.text))
        f.exploitability.attack_path = [f"{r.key} (no auth guard)"]
        out.append(_fix(f, kind))
    return out


def _symbol(kind: str, lines: list[str], at: int) -> str | None:
    for line in reversed(lines[:at]):
        m = SYMBOL[kind].search(line)
        if m:
            name = next((g for g in m.groups() if g), None)
            if name and name not in NOT_A_NAME:
                return name
    return None
