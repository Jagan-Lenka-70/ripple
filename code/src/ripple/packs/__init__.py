"""Framework, language and organisation packs (YAML).

Packs hold framework and in-house knowledge as data so that an AppSec team can
teach Ripple about an internal auth decorator or sanitiser without code changes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

PACK_DIR = Path(__file__).parent


@dataclass
class Packs:
    fastapi: dict[str, Any]
    python: dict[str, Any]
    org: dict[str, Any] = field(default_factory=dict)
    org_path: str | None = None

    @property
    def explicit_auth(self) -> bool:
        """True when an org pack declares auth guards (strict mode, no name heuristics)."""
        return bool(self.org.get("auth_guards"))

    def auth_guard_for(self, dependency_name: str) -> tuple[str, str] | None:
        """Return (level, evidence) if ``dependency_name`` is an auth guard, else None."""
        short = dependency_name.split(".")[-1]
        if self.explicit_auth:
            for idx, guard in enumerate(self.org["auth_guards"]):
                name = guard.get("dependency") or guard.get("dependency_factory")
                if name and name.split(".")[-1] == short:
                    return guard.get("level", "authenticated"), f"{self.org_path}: auth_guards[{idx}] = {name}"
            return None
        lowered = short.lower()
        for marker in self.fastapi.get("auth_name_heuristics", []):
            if marker in lowered:
                return "authenticated", f"name heuristic '{marker}' (fastapi pack; add it to org.yaml to make it explicit)"
        return None

    def is_destination_policy(self, qualname: str) -> bool:
        return any(qualname.endswith(p["function"]) for p in self.org.get("destination_policies", []))

    def sanitizer_for(self, qualname: str) -> str | None:
        for entry in self.org.get("sanitizers", []):
            if qualname.endswith(entry["function"]):
                return entry.get("cwe")
        return None

    def deployment_fact(self, key: str) -> Any:
        return self.org.get("deployment", {}).get(key, "unknown")

    @property
    def matched(self) -> list[str]:
        names = [self.fastapi["name"], self.python["name"]]
        if self.org:
            names.append(f"{self.org.get('name', 'org')} ({self.org_path})")
        return names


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
    packs = Packs(fastapi=_load(PACK_DIR / "fastapi.yaml"), python=_load(PACK_DIR / "python.yaml"))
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
