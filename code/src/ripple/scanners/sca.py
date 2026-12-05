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


@dataclass
class Package:
    name: str
    version: str
    source: str
    runtime: bool | None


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
    return pkgs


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
        pkg = pkgs.get(canonical(adv["package"]))
        if pkg is None:
            continue
        try:
            vulnerable = Version(pkg.version) < Version(adv["fixed"])
        except InvalidVersion:
            continue
        if not vulnerable:
            continue
        line = _line_of(index, pkg.source, pkg.name)
        f = make_finding(
            family="vulnerable_dependency", rule_id=f"RIPPLE-SCA-{adv['id']}", file=pkg.source, start=line, symbol=pkg.name,
            snippet=f"{pkg.name}=={pkg.version}", message=f"{pkg.name} {pkg.version} is affected by {adv['id']} (fixed in {adv['fixed']}): {adv['summary']}",
            discriminator=adv["id"], sink_api=f"dependency:{pkg.name}",
            evidence=[EvidenceItem(kind="dependency", file=pkg.source, line=line, detail=f"Resolved version {pkg.version} < fixed {adv['fixed']} ({snapshot['snapshot']} {snapshot['snapshot_date']})")],
        )
        used = _symbol_used(index, adv.get("symbols", []))
        f.evidence.append(EvidenceItem(kind="dependency", detail=("Vulnerable symbol used: " + used) if used else "No use of the advisory's vulnerable symbols found in the code"))
        if pkg.runtime is False:
            f.actionability.verdict = "likely_non_actionable"
            f.actionability.reasons.append("Development-only dependency: not on the runtime path of the deployed service.")
            f.disposition = "non_actionable"
        elif adv.get("symbols") and not used:
            f.actionability.verdict = "needs_context"
            f.disposition = "needs_context"
            f.actionability.confirmation_question = f"The vulnerable {pkg.name} symbols are not called directly. Confirm no framework path reaches them, or upgrade."
        f.remediation.summary = f"Upgrade {pkg.name} to {adv['fixed']} or later and regenerate {pkg.source}."
        out.append(f)
    out.extend(_named_not_installed(index, pkgs))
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
            if not m or canonical(m.group(1)) in pkgs:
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
            if info.language == "python" and not info.is_test and re.search(rf"\b{re.escape(short)}\b", info.text):
                return f"{sym} in {info.rel}"
    return None
