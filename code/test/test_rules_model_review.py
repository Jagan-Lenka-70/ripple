"""Optional local-model review: off by default, advisory only, and it can never change a result."""
from __future__ import annotations

import io
import json
import urllib.error

import pytest
from fastapi.testclient import TestClient

from ripple import model_review as mr
from ripple.api import app


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


class _Reply:
    def __init__(self, text: str) -> None:
        self.text = text

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self) -> bytes:
        return json.dumps({"choices": [{"message": {"content": self.text}}]}).encode()


def _scan(client: TestClient) -> dict:
    return client.post("/api/scans", json={"repo": "atlas", "use_bandit": False}).json()


def test_off_by_default_and_never_calls_the_network(client, monkeypatch) -> None:
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.setattr(mr.urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network used")))
    scan = _scan(client)
    r = client.post(f"/api/scans/{scan['scan_id']}/model-review").json()
    assert r["enabled"] is False and r["reviews"] == [] and mr.status().startswith("not run")


def test_model_drafts_reasoning_only_for_judgement_calls_and_changes_nothing(client, monkeypatch) -> None:
    scan = _scan(client)
    eligible = [f for f in scan["findings"] if mr.needs_judgement(f)]
    assert eligible, "Atlas has findings that need context"
    monkeypatch.setenv("LLM_PROVIDER", "local")
    monkeypatch.setenv("LLM_BASE_URL", "http://model.invalid/v1")
    monkeypatch.setenv("LLM_MODEL", "qwen-test")
    sent = []

    def fake(req, timeout=0):
        sent.append(json.loads(req.data)["messages"][1]["content"])
        return _Reply('Sure. {"assessment": "unsure", "reasoning": "Depends on the gateway.", "question_for_owner": "Is the route exposed?"}')

    monkeypatch.setattr(mr.urllib.request, "urlopen", fake)
    r = client.post(f"/api/scans/{scan['scan_id']}/model-review").json()
    assert r["enabled"] and r["model"] == "qwen-test" and len(sent) == min(len(eligible), mr.MAX_FINDINGS)
    assert {x["finding_id"] for x in r["reviews"]} <= {f["id"] for f in eligible}
    assert r["reviews"][0]["assessment"] == "unsure" and r["reviews"][0]["question_for_owner"]
    again = client.get(f"/api/scans/{scan['scan_id']}").json()
    assert again["gate"] == scan["gate"]
    assert [(f["id"], f["change_status"], f["severity"], f["actionability"]) for f in again["findings"]] == \
        [(f["id"], f["change_status"], f["severity"], f["actionability"]) for f in scan["findings"]]


def test_unusable_or_unreachable_model_is_ignored(client, monkeypatch) -> None:
    scan = _scan(client)
    monkeypatch.setenv("LLM_PROVIDER", "local")
    monkeypatch.setenv("LLM_BASE_URL", "http://model.invalid/v1")
    monkeypatch.setattr(mr.urllib.request, "urlopen", lambda *a, **k: _Reply("I think it is fine."))
    r = client.post(f"/api/scans/{scan['scan_id']}/model-review").json()
    assert r["reviews"] == [] and r["unanswered"] == r["asked"] > 0
    monkeypatch.setattr(mr.urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError("offline")))
    assert client.post(f"/api/scans/{scan['scan_id']}/model-review").json()["reviews"] == []
    monkeypatch.setattr(mr.urllib.request, "urlopen", lambda *a, **k: _Reply('{"assessment": "definitely", "reasoning": "x"}'))
    assert client.post(f"/api/scans/{scan['scan_id']}/model-review").json()["reviews"] == []
    assert client.post("/api/scans/nope/model-review").status_code == 404


ANSWER = '{"assessment": "likely_real", "reasoning": "The query is built from caller input.", "question_for_owner": "Is the route public?"}'


def _local(monkeypatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "local")
    monkeypatch.setenv("LLM_BASE_URL", "http://model.invalid/v1")
    monkeypatch.delenv("LLM_REASONING_EFFORT", raising=False)


def test_thinking_is_switched_off_and_a_leaked_reasoning_block_is_ignored(monkeypatch) -> None:
    _local(monkeypatch)
    bodies = []

    def fake(req, timeout=0):
        bodies.append(json.loads(req.data))
        return _Reply('<think>Maybe {"assessment": "unsure"} first.</think>' + ANSWER)

    monkeypatch.setattr(mr.urllib.request, "urlopen", fake)
    assert mr._ask("a finding")["assessment"] == "likely_real"
    assert bodies[0]["reasoning_effort"] == "none" and bodies[0]["max_tokens"] > 0
    monkeypatch.setenv("LLM_REASONING_EFFORT", "")                 # leave the choice to the server
    mr._ask("a finding")
    assert "reasoning_effort" not in bodies[1]


def test_a_server_that_rejects_the_thinking_switch_is_asked_again_without_it(monkeypatch) -> None:
    _local(monkeypatch)
    bodies = []

    def strict(req, timeout=0):
        body = json.loads(req.data)
        bodies.append(body)
        if "reasoning_effort" in body:
            raise urllib.error.HTTPError(req.full_url, 400, "unknown field", {}, io.BytesIO(b""))
        return _Reply(ANSWER)

    monkeypatch.setattr(mr.urllib.request, "urlopen", strict)
    assert mr._ask("a finding")["assessment"] == "likely_real"
    assert ["reasoning_effort" in b for b in bodies] == [True, False]

    def broken(req, timeout=0):
        bodies.append(json.loads(req.data))
        raise urllib.error.HTTPError(req.full_url, 500, "server error", {}, io.BytesIO(b""))

    monkeypatch.setattr(mr.urllib.request, "urlopen", broken)
    assert mr._ask("a finding") is None and len(bodies) == 3      # any other error is not retried


def test_learn_uses_the_same_request_and_does_not_cache_an_empty_answer(monkeypatch, tmp_path) -> None:
    from ripple import learn as learn_mod

    _local(monkeypatch)
    monkeypatch.setenv("RIPPLE_HOME", str(tmp_path))
    replies = ["", '{"labels": []}']
    bodies = []

    def fake(req, timeout=0):
        bodies.append(json.loads(req.data))
        return _Reply(replies[len(bodies) - 1])

    monkeypatch.setattr(mr.urllib.request, "urlopen", fake)
    assert learn_mod._chat("which calls are sinks?") is None       # an empty answer is not kept
    assert learn_mod._chat("which calls are sinks?") == '{"labels": []}'
    assert learn_mod._chat("which calls are sinks?") == '{"labels": []}' and len(bodies) == 2   # the third call is the cache
    assert all(b["reasoning_effort"] == "none" for b in bodies)
