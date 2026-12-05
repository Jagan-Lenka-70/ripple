"""Code rules for JavaScript, TypeScript and Java.

These are statement patterns, not the Python analysis: there is no call graph and no data flow for these
languages, so a finding says what the statement does and not whether a request can reach it. Each finding
carries that limit as evidence. The diff classification, scoring, gate, decision memory and reports are the
same as for Python.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..findings import make_finding
from ..index import RepoIndex
from ..models import EvidenceItem, Finding

LANGUAGES = {"javascript": "JS", "typescript": "JS", "java": "JAVA"}
SQL_WORD = r"(?i:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)"
PLACEHOLDER = re.compile(r"(?i)changeme|example|placeholder|your[_-]|xxxx|<[^>]+>|\$\{|process\.env|System\.getenv|dummy|test")


@dataclass(frozen=True)
class Rule:
    family: str
    rule_id: str
    pattern: re.Pattern[str]
    message: str
    sink: str
    needs: re.Pattern[str] | None = None     # the file must also contain this, or the rule stays quiet


def _r(text: str) -> re.Pattern[str]:
    return re.compile(text)


JS_RULES = [
    Rule("sqli", "RIPPLE-JS-SQLI", _r(r"`[^`]*" + SQL_WORD + r"[^`]*\$\{[^`]*`|[\"'][^\"']*" + SQL_WORD + r"[^\"']*[\"']\s*\+\s*[A-Za-z_$]"),
         "SQL statement built from a variable (template literal or string concatenation)", "sql-string"),
    Rule("cmdi", "RIPPLE-JS-CMDI", _r(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[A-Za-z_$][\w$.]*\s*[,)])"),
         "Shell command built from a variable and run through child_process", "child_process.exec", needs=_r(r"child_process")),
    Rule("code_injection", "RIPPLE-JS-EVAL", _r(r"(?<![\w.$])eval\s*\(\s*(?![\"'`])|new\s+Function\s*\(\s*(?![\"'`)])"),
         "A value is evaluated as code (eval or new Function)", "eval"),
    Rule("hardcoded_secret", "RIPPLE-JS-SECRET", _r(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\w*[\"']?\s*[:=]\s*[\"'`]([^\"'`\s]{8,})[\"'`]"),
         "A credential is written in the source", "literal"),
    Rule("tls_verify_off", "RIPPLE-JS-TLS", _r(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*\]?\s*=\s*[\"']?0"),
         "TLS certificate verification is switched off", "tls"),
]

JAVA_RULES = [
    Rule("sqli", "RIPPLE-JAVA-SQLI", _r(r"\"[^\"]*" + SQL_WORD + r"[^\"]*\"\s*\+\s*[A-Za-z_]"),
         "SQL statement built by string concatenation", "sql-string"),
    Rule("cmdi", "RIPPLE-JAVA-CMDI", _r(r"(?:getRuntime\(\)\s*\.\s*exec|new\s+ProcessBuilder)\s*\([^;]*\+\s*[A-Za-z_]"),
         "Operating-system command built by string concatenation", "Runtime.exec"),
    Rule("deserialization", "RIPPLE-JAVA-DESERIALIZATION", _r(r"new\s+ObjectInputStream\s*\("),
         "Java native deserialisation (ObjectInputStream) of a stream", "ObjectInputStream"),
    Rule("weak_hash", "RIPPLE-JAVA-WEAK-HASH", _r(r"MessageDigest\s*\.\s*getInstance\s*\(\s*\"(?i:md5|sha-?1)\""),
         "MD5 or SHA-1 used as a digest", "MessageDigest"),
    Rule("hardcoded_secret", "RIPPLE-JAVA-SECRET", _r(r"(?i)\bString\s+\w*(?:password|passwd|secret|apikey|api_key|token)\w*\s*=\s*\"([^\"\s]{8,})\""),
         "A credential is written in the source", "literal"),
]

RULES = {"JS": JS_RULES, "JAVA": JAVA_RULES}
COMMENT = re.compile(r"^\s*(?://|\*|/\*|#)")
SYMBOL = {
    "JS": re.compile(r"(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\()|"
                     r"\.(get|post|put|patch|delete)\s*\(\s*([\"'`][^\"'`]+[\"'`]))"),
    "JAVA": re.compile(r"(?:public|private|protected|static|\s)+[\w<>\[\], ]+\s+([A-Za-z_]\w*)\s*\([^;{]*\)\s*(?:throws [\w., ]+)?\s*\{"),
}


def scan_patterns(index: RepoIndex, files: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for info in index.files.values():
        kind = LANGUAGES.get(info.language)
        if kind is None or (files is not None and info.rel not in files):
            continue
        lines = info.text.splitlines()
        if any(len(line) > 2000 for line in lines[:5]):          # minified bundle: not source a person wrote
            continue
        seen: set[tuple[str, int]] = set()
        for i, line in enumerate(lines, 1):
            if COMMENT.match(line):
                continue
            window = " ".join(part.strip() for part in lines[i - 1:i + 2])      # a call often spans two or three lines
            for rule in RULES[kind]:
                if rule.needs and not rule.needs.search(info.text):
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
                out.append(make_finding(
                    family=rule.family, rule_id=rule.rule_id, file=info.rel, start=i, symbol=_symbol(kind, lines, i), snippet=line.strip(),
                    message=rule.message, sink_api=rule.sink, discriminator=rule.sink,
                    evidence=[EvidenceItem(kind="code", file=info.rel, line=i, detail=rule.message, code=line.strip()[:200]),
                              EvidenceItem(kind="scanner", file=info.rel, detail=f"Statement pattern for {info.language}: Ripple has no call graph or data flow "
                                           "for this language, so it does not say whether a request reaches this line")],
                ))
    return out


def _symbol(kind: str, lines: list[str], at: int) -> str | None:
    for line in reversed(lines[:at]):
        m = SYMBOL[kind].search(line)
        if m:
            name = next((g for g in m.groups() if g), None)
            if kind == "JS" and m.group(3):
                return f"{m.group(3).upper()} {m.group(4).strip(chr(34) + chr(39) + chr(96))}"
            if name and name not in {"if", "for", "while", "switch", "catch", "return", "new"}:
                return name
    return None
