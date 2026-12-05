"""The requirement walkthrough: every mandatory scenario runs on the sample and every check it makes passes."""

from __future__ import annotations

import shutil

import pytest
from fastapi.testclient import TestClient

from ripple import walkthrough
from ripple.api import app
from ripple.cli import main


@pytest.fixture(scope="module")
def env(tmp_path_factory):  # type: ignore[no-untyped-def]
    return walkthrough.Env.default(tmp_path_factory.mktemp("walkthrough-home"))


def failed(result: dict) -> list[str]:
    return [f"{c['label']}: {c['detail']}" for c in result["checks"] if not c["ok"]]


@pytest.mark.parametrize("step", ["full", "diff", "fix", "memory", "pipeline", "offline"])
def test_step_passes_every_check(env, step: str) -> None:
    result = walkthrough.run(step, env)
    assert result["ok"], failed(result)
    assert len(result["checks"]) >= 4


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_staged_change_is_checked_and_the_commit_refused(env) -> None:
    result = walkthrough.run("staged", env)
    assert result["ok"], failed(result)


def test_a_step_that_breaks_is_reported_as_failed(env, monkeypatch) -> None:
    def broken(_env):  # type: ignore[no-untyped-def]
        raise RuntimeError("scanner unavailable")

    monkeypatch.setitem(walkthrough.RUNNERS, "full", broken)
    result = walkthrough.run("full", env)
    assert result["ok"] is False
    assert "scanner unavailable" in result["checks"][0]["detail"]


def test_unknown_step_is_an_error(env) -> None:
    with pytest.raises(KeyError):
        walkthrough.run("no-such-step", env)


def test_api_lists_the_steps_and_runs_one() -> None:
    client = TestClient(app)
    steps = client.get("/api/walkthrough").json()
    assert [s["id"] for s in steps] == ["full", "diff", "fix", "memory", "pipeline", "staged", "offline", "eval"]
    assert all(s["title"] and s["asks"] and s["refs"] for s in steps)
    result = client.post("/api/walkthrough/diff").json()
    assert result["ok"] is True
    assert {s["label"] for s in result["scans"]} == {"candidate A", "candidate B"}
    # the scans a step made can be opened in the review screen
    assert client.get(f"/api/scans/{result['scans'][1]['scan_id']}").json()["gate"]["verdict"] == "BLOCK"
    assert client.post("/api/walkthrough/no-such-step").status_code == 404


def test_command_line_walkthrough(capsys) -> None:
    assert main(["walkthrough", "--step", "offline"]) == 0
    out = capsys.readouterr().out
    assert "PASS" in out and "checks passed" in out
