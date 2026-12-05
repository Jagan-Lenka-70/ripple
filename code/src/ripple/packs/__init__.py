"""Framework, language and organisation packs (YAML).

Packs hold framework and in-house knowledge as data so that an AppSec team can
teach Ripple about an internal auth decorator or sanitiser without code changes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

PACK_DIR = Path(__file__).parent


SINK_LISTS = {"sqli": "sql_sinks", "cmdi": "command_sinks", "code_injection": "code_sinks", "deserialization": "deserialization_sinks"}
IN_EFFECT = {"approved", "reproduced"}


def _in_effect(entry: Any) -> bool:
    """A profile entry counts only when a person approved it or it reproduced a known finding.
    Hand-written entries carry no status and are in effect; `ripple learn` writes `proposed`."""
    return not isinstance(entry, dict) or entry.get("status", "approved") in IN_EFFECT


def _words(name: str) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Za-z][a-z0-9]*|[0-9]+", name)}


@dataclass
class Packs:
    fastapi: dict[str, Any]
    python: dict[str, Any]
    org: dict[str, Any] = field(default_factory=dict)
    org_path: str | None = None
    web: dict[str, Any] = field(default_factory=dict)

    # ---------------------------------------------------------------- authentication guards
    @property
    def guards(self) -> list[dict[str, Any]]:
        return [g for g in self.org.get("auth_guards", []) if _in_effect(g)]

    @property
    def proposed(self) -> list[str]:
        """Profile entries that are written down but not in effect yet (shown in coverage)."""
        out = [f"guard {g.get('decorator') or g.get('dependency') or g.get('dependency_factory') or g.get('class')}"
               for g in self.org.get("auth_guards", []) if not _in_effect(g)]
        for family, entries in (self.org.get("sinks") or {}).items():
            out += [f"{family} sink {e.get('function')}" for e in entries if isinstance(e, dict) and not _in_effect(e)]
        return out

    @property
    def explicit_auth(self) -> bool:
        """True when the profile declares auth guards that are in effect (strict mode, no name heuristics)."""
        return bool(self.guards)

    def auth_guard_for(self, dependency_name: str) -> tuple[str, str] | None:
        """Return (level, evidence) if ``dependency_name`` (a dependency, decorator, mixin or permission class)
        is an auth guard, else None."""
        short = dependency_name.split(".")[-1]
        if self.explicit_auth:
            for idx, guard in enumerate(self.guards):
                name = guard.get("dependency") or guard.get("dependency_factory") or guard.get("decorator") or guard.get("class")
                if name and name.split(".")[-1] == short:
                    return guard.get("level", "authenticated"), f"{self.org_path}: auth_guards[{idx}] = {name}"
            return None
        lowered = short.lower()
        for marker in self.fastapi.get("auth_name_heuristics", []):
            if marker in lowered:
                return "authenticated", f"name heuristic '{marker}' (built-in name list; add it to org.yaml to make it explicit)"
        for word in sorted(_words(short) & set(self.web.get("auth_name_tokens", []))):
            return "authenticated", f"name heuristic '{word}' (built-in name list; add it to org.yaml to make it explicit)"
        return None

    # ---------------------------------------------------------------- routes, sources, sinks
    @property
    def route_decorators(self) -> set[str]:
        extra = (self.org.get("routes") or {}).get("decorators", [])
        return set(self.fastapi["route_verbs"]) | set(self.web.get("route_decorators", [])) | set(extra)

    @property
    def router_factories(self) -> set[str]:
        return set(self.fastapi["router_factories"]) | set(self.web.get("router_factories", []))

    @property
    def request_sources(self) -> set[str]:
        return set(self.web.get("request_sources", [])) | set(self.org.get("sources", []))

    def sinks(self, family: str) -> set[str]:
        """Built-in sink names for a family plus the profile's entries that are in effect."""
        names = set(self.python.get(SINK_LISTS.get(family, ""), []))
        for entry in (self.org.get("sinks") or {}).get(family, []):
            if _in_effect(entry):
                names.add(entry["function"] if isinstance(entry, dict) else str(entry))
        return names

    def sink_evidence(self, family: str, name: str) -> str | None:
        for entry in (self.org.get("sinks") or {}).get(family, []):
            if isinstance(entry, dict) and entry.get("function") == name and entry.get("evidence"):
                return f"{self.org_path}: {family} sink `{name}` ({entry.get('status', 'approved')}: {entry['evidence']})"
        return None

    def path_cleaners(self) -> set[str]:
        """Calls whose result is safe to join to a directory: the built-in list plus the profile's CWE-22 sanitisers."""
        names = set(self.python.get("path_sanitizers", []))
        names |= {str(e["function"]).split(".")[-1] for e in self.org.get("sanitizers", []) if _in_effect(e) and e.get("cwe") == "CWE-22"}
        return names

    def is_destination_policy(self, qualname: str) -> bool:
        return any(qualname.endswith(p["function"]) for p in self.org.get("destination_policies", []))

    def sanitizer_for(self, qualname: str) -> str | None:
        for entry in self.org.get("sanitizers", []):
            if _in_effect(entry) and qualname.endswith(entry["function"]):
                return entry.get("cwe")
        return None

    def deployment_fact(self, key: str) -> Any:
        return self.org.get("deployment", {}).get(key, "unknown")

    @property
    def matched(self) -> list[str]:
        names = [self.fastapi["name"], self.web.get("name", "web"), self.python["name"]]
        if self.org:
            names.append(f"{self.org.get('name', 'org')} ({self.org_path})")
        return names

    @property
    def digest(self) -> str:
        """Changes whenever a pack or the profile changes; part of the baseline cache key."""
        blob = json.dumps([self.fastapi, self.web, self.python, self.org], sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()[:12]


def _load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Pack {path} must be a YAML mapping")
    return data


def load_packs(repo: Path | None = None, org_pack: str | Path | None = None) -> Packs:
    """Load built-in packs plus an optional organisation pack.

    Lookup order for the org pack: explicit argument, ``RIPPLE_ORG_PACK``, then
    ``<repo>/.ripple/org.yaml``. No org pack means heuristic auth detection.
    """
    packs = Packs(fastapi=_load(PACK_DIR / "fastapi.yaml"), python=_load(PACK_DIR / "python.yaml"), web=_load(PACK_DIR / "web.yaml"))
    candidate: Path | None = None
    if org_pack:
        candidate = Path(org_pack)
    elif os.environ.get("RIPPLE_ORG_PACK"):
        candidate = Path(os.environ["RIPPLE_ORG_PACK"])
    elif repo is not None and (repo / ".ripple" / "org.yaml").is_file():
        candidate = repo / ".ripple" / "org.yaml"
    if candidate is not None:
        packs.org = _load(candidate)
        packs.org_path = candidate.name
    return packs
