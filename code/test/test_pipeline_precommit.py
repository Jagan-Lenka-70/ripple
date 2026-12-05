"""The staged-change check: after `git add`, before the commit exists."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ATLAS = ROOT / "code" / "samples" / "atlas"
HOOK = ROOT / "code" / "hooks" / "pre-commit-hook.sh"          # under code/ so the image contains it
INSTALL = ROOT / "code" / "hooks" / "install-pre-commit.sh"

pytestmark = pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="needs git and bash")


def git(repo: Path, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.email=dev@example.test", "-c", "user.name=dev", *args],
                          capture_output=True, text=True, env=env)


@pytest.fixture()
def repo(tmp_path) -> tuple[Path, dict]:
    work = tmp_path / "service"
    shutil.copytree(ATLAS, work)
    assert git(work, "init", "-q").returncode == 0
    git(work, "add", "-A")
    assert git(work, "commit", "-q", "-m", "baseline").returncode == 0
    env = {**os.environ, "PYTHONPATH": str(ROOT / "code" / "src"), "RIPPLE_HOME": str(tmp_path / "ripple"),
           "RIPPLE_PYTHON": sys.executable, "RIPPLE_ORG_PACK": str(ROOT / "code" / "samples" / "org-packs" / "atlas.yaml")}
    return work, env


def stage(work: Path, patch: str) -> None:
    assert git(work, "apply", str(ATLAS / "exercises" / patch)).returncode == 0
    git(work, "add", "-A")


def hook(work: Path, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(HOOK)], cwd=work, env=env, capture_output=True, text=True)


def commits(work: Path) -> int:
    return int(git(work, "rev-list", "--count", "HEAD").stdout.strip())


def test_nothing_staged_passes_silently(repo) -> None:
    work, env = repo
    r = hook(work, env)
    assert r.returncode == 0 and r.stdout == ""


def test_vulnerable_staged_change_is_refused_before_the_commit_exists(repo) -> None:
    work, env = repo
    stage(work, "candidate-b.patch")
    assert subprocess.run(["bash", str(INSTALL), str(work)], capture_output=True, text=True, env=env).returncode == 0
    r = git(work, "commit", "-q", "-m", "add customer summary", env=env)
    out = r.stdout + r.stderr
    assert r.returncode != 0 and commits(work) == 1                 # the commit was not created
    assert "Ripple staged-change check: BLOCK" in out and "BLOCKING" in out and "SQL Injection" in out
    assert "ripple fix F-" in out and "--no-verify" in out


def test_clean_staged_change_is_committed(repo) -> None:
    work, env = repo
    stage(work, "candidate-a.patch")
    subprocess.run(["bash", str(INSTALL), str(work)], capture_output=True, text=True, env=env)
    r = git(work, "commit", "-q", "-m", "add customer summary", env=env)
    assert r.returncode == 0 and commits(work) == 2
    assert "Ripple staged-change check: PASS" in r.stdout + r.stderr


def test_warn_mode_reports_but_allows_the_commit(repo) -> None:
    work, env = repo
    stage(work, "candidate-b.patch")
    r = hook(work, {**env, "RIPPLE_HOOK_MODE": "warn"})
    assert r.returncode == 0 and "BLOCK" in r.stdout and "warn mode" in r.stderr


def test_a_scan_that_cannot_run_refuses_the_commit(repo) -> None:
    work, env = repo
    stage(work, "candidate-a.patch")
    r = hook(work, {**env, "RIPPLE_PYTHON": "/nonexistent/python"})
    assert r.returncode == 2 and "could not run" in r.stderr


def test_installer_does_not_overwrite_another_hook(repo) -> None:
    work, env = repo
    other = work / ".git" / "hooks" / "pre-commit"
    other.parent.mkdir(parents=True, exist_ok=True)
    other.write_text("#!/bin/sh\nexit 0\n")
    r = subprocess.run(["bash", str(INSTALL), str(work)], capture_output=True, text=True, env=env)
    assert r.returncode == 1 and other.read_text() == "#!/bin/sh\nexit 0\n"
