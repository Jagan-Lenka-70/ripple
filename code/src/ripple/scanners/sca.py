"""Software composition analysis against the resolved inventory.

The lock file is the source of truth for what is installed. A package named
only in configuration or documentation is reported as "named but not
installed" (non-actionable) instead of as a vulnerable component, and every
advisory match states whether the package is on the runtime path or dev-only.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any

from packaging.version import InvalidVersion, Version

from ..findings import make_finding
from ..index import RepoIndex
from ..models import EvidenceItem, Finding
from ..packs import PACK_DIR

PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*==\s*([\w.\-+]+)\s*$")
GRADLE = re.compile(r"""^\s*(\w+)\s*\(?\s*['"]([\w.\-]+):([\w.\-]+):([\w.\-+]+)['"]""")
SOURCE_LANGUAGES = {"python", "java", "kotlin", "groovy", "scala", "javascript", "typescript"}
BUILD_FILES = {"dockerfile", "shell", "compose", "yaml"}


@dataclass
class Package:
    name: str
    version: str
    source: str
    runtime: bool | None
    ecosystem: str = "pypi"
    note: str | None = None   # e.g. a declared range with no lock file


def key_for(ecosystem: str, name: str) -> str:
    return canonical(name) if ecosystem == "pypi" else f"{ecosystem}:{name.lower()}"


def older(version: str, bound: str) -> bool | None:
    """version < bound, for PEP 440 versions and for the looser Maven and npm forms. None when it cannot be compared."""
    try:
        return Version(version) < Version(bound)
    except InvalidVersion:
        a, b = [int(x) for x in re.findall(r"\d+", version)[:4]], [int(x) for x in re.findall(r"\d+", bound)[:4]]
        return (a < b) if a and b else None


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def load_snapshot() -> dict[str, Any]:
    return json.loads((PACK_DIR / "advisories.json").read_text(encoding="utf-8"))


def inventory(index: RepoIndex) -> dict[str, Package]:
    pkgs: dict[str, Package] = {}
    for info in index.files.values():
        name = info.rel.split("/")[-1]
        if name == "uv.lock" or name == "poetry.lock":
            try:
                data = tomllib.loads(info.text)
            except tomllib.TOMLDecodeError:
                index.skipped.append(f"{info.rel} (lock file not parseable)")
                continue
            entries = data.get("package", [])
            by_name = {canonical(p["name"]): p for p in entries if "name" in p}
            runtime = _runtime_closure(entries, by_name)
            for key, p in by_name.items():
                pkgs[key] = Package(p["name"], str(p.get("version", "")), info.rel, key in runtime if runtime else None)
        elif info.language == "requirements":
            for line in info.text.splitlines():
                m = PIN.match(line.split("#")[0])
                if m:
                    pkgs.setdefault(canonical(m.group(1)), Package(m.group(1), m.group(2), info.rel, "dev" not in info.rel))
        elif name == "pom.xml":
            for pkg in _maven(index, info.rel, info.text):
                pkgs.setdefault(key_for("maven", pkg.name), pkg)
        elif name in {"build.gradle", "build.gradle.kts"}:
            for line in info.text.splitlines():
                m = GRADLE.match(line)
                if m:
                    pkg = Package(f"{m.group(2)}:{m.group(3)}", m.group(4), info.rel, not m.group(1).lower().startswith("test"), "maven")
                    pkgs.setdefault(key_for("maven", pkg.name), pkg)
        elif name == "package-lock.json":
            for pkg in _npm_lock(index, info.rel, info.text):
                pkgs[key_for("npm", pkg.name)] = pkg            # the lock file wins over a declared range
        elif name == "package.json":
            for pkg in _npm_declared(index, info.rel, info.text):
                pkgs.setdefault(key_for("npm", pkg.name), pkg)
    return pkgs


def _maven(index: RepoIndex, rel: str, text: str) -> list[Package]:
    """Dependencies of a pom.xml. Read with patterns, not an XML parser: the file is untrusted input."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    block = re.search(r"<properties>(.*?)</properties>", text, re.S)
    props = dict(re.findall(r"<([\w.\-]+)>\s*([^<\s]+)\s*</\1>", block.group(1))) if block else {}
    out, unversioned = [], 0
    for dep in re.findall(r"<dependency>(.*?)</dependency>", text, re.S):
        tag = {t: (re.search(rf"<{t}>\s*([^<\s]+)\s*</{t}>", dep) or [None, None])[1] for t in ("groupId", "artifactId", "version", "scope")}
        if not tag["groupId"] or not tag["artifactId"]:
            continue
        version = tag["version"] or ""
        ref = re.fullmatch(r"\$\{([\w.\-]+)\}", version)
        version = props.get(ref.group(1), "") if ref else version
        if not version:
            unversioned += 1
            continue
        out.append(Package(f"{tag['groupId']}:{tag['artifactId']}", version, rel, tag["scope"] not in {"test", "provided"}, "maven"))
    if unversioned:
        index.skipped.append(f"{rel} ({unversioned} dependenc{'y' if unversioned == 1 else 'ies'} with the version managed elsewhere: not checked)")
    return out


def _npm_lock(index: RepoIndex, rel: str, text: str) -> list[Package]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        index.skipped.append(f"{rel} (lock file not parseable)")
        return []
    out = []
    for path, meta in (data.get("packages") or {}).items():          # lockfileVersion 2 and 3
        if path.startswith("node_modules/") and isinstance(meta, dict) and meta.get("version"):
            out.append(Package(path.split("node_modules/")[-1], str(meta["version"]), rel, not meta.get("dev", False), "npm"))
    for name, meta in (data.get("dependencies") or {}).items() if not out else []:   # lockfileVersion 1
        if isinstance(meta, dict) and meta.get("version"):
            out.append(Package(name, str(meta["version"]), rel, not meta.get("dev", False), "npm"))
    return out


def _npm_declared(index: RepoIndex, rel: str, text: str) -> list[Package]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        index.skipped.append(f"{rel} (not parseable)")
        return []
    out = []
    for section, runtime in (("dependencies", True), ("devDependencies", False)):
        for name, spec in (data.get(section) or {}).items() if isinstance(data, dict) else []:
            m = re.search(r"\d+(?:\.\d+){0,2}", str(spec))
            if m:
                out.append(Package(name, m.group(0), rel, runtime, "npm", note=f"declared as `{spec}` with no lock file beside it: the installed version may be newer"))
    return out


def _runtime_closure(entries: list[dict[str, Any]], by_name: dict[str, dict[str, Any]]) -> set[str]:
    roots = [p for p in entries if isinstance(p.get("source"), dict) and ("editable" in p["source"] or "virtual" in p["source"])]
    if not roots:
        return set()
    seen: set[str] = set()
    stack = [canonical(d["name"]) for r in roots for d in r.get("dependencies", [])]
    while stack:
        key = stack.pop()
        if key in seen or key not in by_name:
            continue
        seen.add(key)
        stack.extend(canonical(d["name"]) for d in by_name[key].get("dependencies", []))
    return seen


def scan_dependencies(index: RepoIndex) -> list[Finding]:
    snapshot = load_snapshot()
    pkgs = inventory(index)
    out: list[Finding] = []
    for adv in snapshot["advisories"]:
        ecosystem = adv.get("ecosystem", "pypi")
        if ecosystem == "system":
            out.extend(_system_package(index, adv, snapshot))
            continue
        pkg = pkgs.get(key_for(ecosystem, adv["package"]))
        if pkg is None or pkg.ecosystem != ecosystem:
            continue
        if not older(pkg.version, adv["fixed"]) or pkg.version in adv.get("also_fixed", []):
            continue
        if adv.get("introduced") and older(pkg.version, adv["introduced"]):
            continue
        line = _line_of(index, pkg.source, pkg.name.split(":")[-1])
        f = make_finding(
            family="vulnerable_dependency", rule_id=f"RIPPLE-SCA-{adv['id']}", file=pkg.source, start=line, symbol=pkg.name,
            snippet=f"{pkg.name}=={pkg.version}" if ecosystem == "pypi" else f"{pkg.name}@{pkg.version}",
            message=f"{pkg.name} {pkg.version} is affected by {adv['id']} (fixed in {adv['fixed']}): {adv['summary']}",
            discriminator=adv["id"], sink_api=f"dependency:{pkg.name}",
            evidence=[EvidenceItem(kind="dependency", file=pkg.source, line=line, detail=f"{'Declared' if pkg.note else 'Resolved'} version {pkg.version} < fixed {adv['fixed']} ({snapshot['snapshot']} {snapshot['snapshot_date']})")],
        )
        used = _symbol_used(index, adv.get("symbols", []))
        f.evidence.append(EvidenceItem(kind="dependency", detail=("Vulnerable symbol used: " + used) if used else "No use of the advisory's vulnerable symbols found in the code"))
        if pkg.note:
            f.evidence.append(EvidenceItem(kind="dependency", file=pkg.source, line=line, detail=f"{pkg.name} is {pkg.note}"))
        if adv.get("severity"):
            f.evidence.append(EvidenceItem(kind="dependency", detail=f"Advisory severity={adv['severity']} ({adv['id']})"))
        if pkg.runtime is False:
            f.actionability.verdict = "likely_non_actionable"
            f.actionability.reasons.append("Development-only dependency: not on the runtime path of the deployed service.")
            f.disposition = "non_actionable"
        elif adv.get("symbols") and not used and adv.get("severity") != "critical":
            f.actionability.verdict = "needs_context"
            f.disposition = "needs_context"
            f.actionability.confirmation_question = f"The vulnerable {pkg.name} symbols are not called directly. Confirm no framework path reaches them, or upgrade."
        elif pkg.note:
            f.actionability.verdict = "needs_context"
            f.disposition = "needs_context"
            f.actionability.confirmation_question = f"No lock file: which version of {pkg.name} does the build install?"
        f.remediation.summary = (f"Upgrade {pkg.name} to {adv.get('upgrade_to', adv['fixed'])} or later"
                                 + (f" and regenerate {pkg.source}." if ecosystem == "pypi" else f" in {pkg.source}, then rebuild."))
        out.append(f)
    out.extend(_named_not_installed(index, pkgs))
    return out


def _system_package(index: RepoIndex, adv: dict[str, Any], snapshot: dict[str, Any]) -> list[Finding]:
    """An operating-system package pinned to an affected version in a build file (Dockerfile, script, pipeline)."""
    pattern = re.compile(adv["pattern"])
    out = []
    for info in index.files.values():
        if info.language not in BUILD_FILES or info.is_test:
            continue
        for number, text in enumerate(info.text.splitlines(), 1):
            m = pattern.search(text)
            if not m or text.lstrip().startswith("#"):
                continue
            f = make_finding(
                family="vulnerable_dependency", rule_id=f"RIPPLE-SCA-{adv['id']}", file=info.rel, start=number, symbol=adv["package"],
                snippet=text.strip()[:200], message=f"{adv['package']} is pinned to a version affected by {adv['id']}: {adv['summary']}",
                discriminator=f"{adv['id']}:{number}", sink_api=f"dependency:{adv['package']}",
                evidence=[EvidenceItem(kind="dependency", file=info.rel, line=number, detail=f"Build file installs `{m.group(0).strip()}` ({snapshot['snapshot']} {snapshot['snapshot_date']})", code=text.strip()[:200]),
                          EvidenceItem(kind="dependency", detail=f"Advisory severity={adv.get('severity', 'high')} ({adv['id']})")],
            )
            f.remediation.summary = f"Install {adv['package']} {adv.get('upgrade_to', 'a fixed version')} and rebuild the image."
            out.append(f)
            break
    return out


def _named_not_installed(index: RepoIndex, pkgs: dict[str, Package]) -> list[Finding]:
    out = []
    if not pkgs:
        return out
    for info in index.files.values():
        if info.rel.split("/")[-1] != "pyproject.toml":
            continue
        try:
            data = tomllib.loads(info.text)
        except tomllib.TOMLDecodeError:
            continue
        for value in _strings(data.get("tool", {})):
            m = PIN.match(value)
            if not m or canonical(m.group(1)) in pkgs:   # PyPI names are keyed without a prefix
                continue
            line = _line_of(index, info.rel, value)
            f = make_finding(
                family="dependency_not_installed", rule_id="RIPPLE-SCA-NOT-INSTALLED", file=info.rel, start=line, symbol=m.group(1),
                snippet=index.line(info.rel, line), message=f"`{value}` is named in configuration but is not in the resolved inventory",
                discriminator=m.group(1), sink_api=f"dependency:{m.group(1)}",
                evidence=[
                    EvidenceItem(kind="dependency", file=info.rel, line=line, detail="Package pin appears in a [tool.*] configuration table, not in [project].dependencies", code=index.line(info.rel, line)),
                    EvidenceItem(kind="dependency", detail=f"Not present in the lock file ({len(pkgs)} resolved packages): it is never installed"),
                ],
            )
            f.actionability.verdict = "likely_non_actionable"
            f.actionability.reasons.append("A package-name match in configuration is not evidence that the component is installed.")
            f.disposition = "false_positive"
            out.append(f)
    return out


def _strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for v in node.values() for s in _strings(v)]
    if isinstance(node, list):
        return [s for v in node for s in _strings(v)]
    return []


def _line_of(index: RepoIndex, rel: str, needle: str) -> int:
    for i, line in enumerate(index.files[rel].text.splitlines(), 1):
        if needle.lower() in line.lower():
            return i
    return 1


def _symbol_used(index: RepoIndex, symbols: list[str]) -> str | None:
    for sym in symbols:
        short = sym.split(".")[-1]
        for info in index.files.values():
            if info.language in SOURCE_LANGUAGES and not info.is_test and re.search(rf"\b{re.escape(short)}\b", info.text):
                return f"{sym} in {info.rel}"
    return None
