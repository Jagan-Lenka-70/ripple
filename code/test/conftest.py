"""Shared fixtures. Every test runs offline against the bundled Atlas sample and synthetic repos."""

from __future__ import annotations

import os
import sys
import tempfile
from functools import cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "code" / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
# isolate caches and memory from any developer state
os.environ["RIPPLE_HOME"] = tempfile.mkdtemp(prefix="ripple-test-home-")
os.environ.setdefault("LLM_PROVIDER", "none")

ATLAS = ROOT / "code" / "samples" / "atlas"
ORG = str(ROOT / "code" / "samples" / "org-packs" / "atlas.yaml")
PATCHES = ROOT / "code" / "samples" / "patches"
TRUTH = ROOT / "code" / "eval" / "ground_truth.yaml"


def patch_path(name: str) -> Path:
    for d in (PATCHES, ATLAS / "exercises"):
        if (d / name).is_file():
            return d / name
    raise FileNotFoundError(name)


@cache
def diff(name: str, scope: str = "adaptive"):  # type: ignore[no-untyped-def]
    from ripple.engine import ScanOptions, diff_scan

    return diff_scan(ATLAS, patch_text=patch_path(name).read_text(encoding="utf-8"),
                     opts=ScanOptions(org_pack=ORG, scope=scope, use_bandit=False), patch_name=name)


def by_key(result):  # type: ignore[no-untyped-def]
    return {f"{f.rule_family}@{f.location.symbol}": f for f in result.findings}


@pytest.fixture(scope="session")
def atlas_full():  # type: ignore[no-untyped-def]
    from ripple.engine import ScanOptions, full_scan

    return full_scan(ATLAS, ScanOptions(org_pack=ORG))


@pytest.fixture(scope="session")
def seeded_memory(tmp_path_factory):  # type: ignore[no-untyped-def]
    """Memory with the CSV precedents, D1-D4 and the verified G1 fix (D5)."""
    from ripple.demo import seed_atlas_memory

    home = tmp_path_factory.mktemp("memory")
    seed_atlas_memory(home, ATLAS, ORG, ATLAS / "participant_reference" / "historical_findings.csv", with_fix_memory=True)
    return home


@pytest.fixture(scope="session")
def memory_diff(seeded_memory):  # type: ignore[no-untyped-def]
    from ripple.engine import ScanOptions, diff_scan

    store: dict[str, object] = {}

    def run(name: str):  # type: ignore[no-untyped-def]
        if name not in store:
            store[name] = diff_scan(ATLAS, patch_text=patch_path(name).read_text(encoding="utf-8"),
                                    opts=ScanOptions(org_pack=ORG, memory_home=seeded_memory, use_bandit=False), patch_name=name)
        return store[name]

    return run
