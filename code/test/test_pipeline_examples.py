"""The commands in docs/PIPELINES.md for GitLab CI, Jenkins and Azure DevOps, run as written on a branch that carries candidate B.

This runs each platform's scan commands in a local git repository. It does not run the platforms themselves.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import ATLAS

ROOT = Path(__file__).resolve().parents[2]
PIPELINES = ROOT / "docs" / "PIPELINES.md"
DOC = PIPELINES.read_text(encoding="utf-8") if PIPELINES.is_file() else ""          # the image carries the code, not the documents
VARIABLES = {"$CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main", "$(System.PullRequest.TargetBranchName)": "main"}


def _commands(platform: str) -> list[str]:
    block = DOC.split(f"\n{platform}:\n```", 1)[1].split("```", 1)[0]
    found = [m.group(0).rstrip("'") for m in re.finditer(r"python -m ripple scan [^\n]*", block)]
    for name, value in VARIABLES.items():
        found = [c.replace(name, value) for c in found]
    return found


@pytest.fixture(scope="module")
def branch(tmp_path_factory) -> Path:  # type: ignore[no-untyped-def]
    if not shutil.which("git"):
        pytest.skip("git is not installed")
    repo = tmp_path_factory.mktemp("pipeline") / "service"
    shutil.copytree(ATLAS, repo)
    git = ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com"]
    steps = (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "base"], ["update-ref", "refs/remotes/origin/main", "main"],
             ["checkout", "-q", "-b", "feature"], ["apply", str(ATLAS / "exercises" / "candidate-b.patch")], ["add", "-A"], ["commit", "-q", "-m", "change"])
    for args in steps:
        subprocess.run([*git, *args], check=True, capture_output=True)
    return repo


@pytest.mark.parametrize("platform", ["GitLab CI", "Jenkins", "Azure DevOps"])
def test_the_commands_of_each_pipeline_example_fail_the_job_on_candidate_b(platform: str, branch: Path, tmp_path: Path) -> None:
    if not DOC:
        pytest.skip("docs/PIPELINES.md is not in this copy")
    commands = _commands(platform)
    assert commands, platform
    env = {**os.environ, "PYTHONPATH": str(ROOT / "code" / "src"), "RIPPLE_HOME": str(tmp_path / "home"), "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}
    codes = [subprocess.run(c.replace("python -m ripple", f'"{sys.executable}" -m ripple', 1), shell=True, cwd=branch, env=env, capture_output=True, text=True, timeout=120).returncode
             for c in commands]
    assert codes[-1] == 1                                   # the gate step fails the job
    if len(commands) == 2:                                  # the report step never fails the job, and leaves the SARIF file for the artifact
        assert codes[0] == 0 and '"version": "2.1.0"' in (branch / "ripple.sarif").read_text(encoding="utf-8")
