"""Optional local-model review of the findings a human reviewer has to judge.

Off by default (LLM_PROVIDER=none). When a local, OpenAI-compatible server is configured (LM Studio, Ollama),
the model drafts reasoning for findings that need a judgement call, so the reviewer starts from an argument
instead of a blank page.

Guardrails:
- It only sees findings Ripple already produced; it never scans the repository.
- Its output is advisory text attached to the API response. It is not stored and it never changes a status,
  a severity, a CVSS score, a decision or the gate.
- No model, an unreachable model or an unusable answer leaves the result exactly as it was.

Configuration: LLM_PROVIDER=local, LLM_BASE_URL (e.g. http://localhost:1234/v1), LLM_MODEL, optional LLM_API_KEY,
LLM_TIMEOUT_S and LLM_REASONING_EFFORT.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

MAX_FINDINGS = 6
VERDICTS = ("likely_real", "likely_not_real", "unsure")


def enabled() -> bool:
    return os.environ.get("LLM_PROVIDER", "none").lower() not in ("", "none") and bool(os.environ.get("LLM_BASE_URL"))


def status() -> str:
    return f"available ({os.environ.get('LLM_MODEL', 'default model')}, on request)" if enabled() else "not run (LLM_PROVIDER=none)"


def needs_judgement(f: dict[str, Any]) -> str | None:
    """Why a reviewer has to look at this finding, or None when no judgement call is needed."""
    if f.get("actionability", {}).get("verdict") == "needs_context":
        return "needs deployment or design context"
    match = (f.get("memory_matches") or [None])[0]
    if match and not str(match.get("applicability", "")).startswith("likely_applicable"):
        return f"earlier decision {match.get('decision_id')} is {match.get('applicability')}"
    if f.get("tools") == ["bandit"] and f.get("actionability", {}).get("verdict") == "likely_non_actionable":
        return "another scanner reports it and Ripple judged it not exploitable"
    return None


def _prompt(f: dict[str, Any], why: str) -> str:
    loc = f.get("location", {})
    evidence = "\n".join(f"- {e.get('kind')}: {e.get('file')}:{e.get('line')} {e.get('detail', '')}" for e in f.get("evidence", [])[:8])
    return (f"Finding: {f.get('vuln_type')} ({f.get('cwe', '')}) at {loc.get('file')}:{loc.get('start_line')} in {loc.get('symbol')}\n"
            f"Message: {f.get('message')}\nCode: {f.get('snippet', '')}\nSeverity: {f.get('severity', {}).get('level')} "
            f"{f.get('severity', {}).get('cvss_vector') or ''}\nRipple's verdict: {f.get('actionability', {}).get('verdict')}\n"
            f"Evidence:\n{evidence}\nWhy a reviewer is needed: {why}\n\n"
            'Reply with JSON only: {"assessment": "likely_real" | "likely_not_real" | "unsure", "reasoning": "two sentences, '
            'using only the facts above", "question_for_owner": "the one question a person must answer to settle it"}')


def post_chat(messages: list[dict[str, str]], max_tokens: int, timeout: float) -> str | None:
    """One request to the local OpenAI-compatible server. Returns the answer text, or None when there is none.

    The request switches the model's thinking off (``reasoning_effort: none``). Measured with Qwen 3.5 9B in
    LM Studio, one question: 85 s with thinking, 3 s without, and the same assessment. Set
    LLM_REASONING_EFFORT to another value, or to an empty string to leave the choice to the server. A server that
    rejects the field is asked once more without it.
    """
    body: dict[str, Any] = {"model": os.environ.get("LLM_MODEL", "local-model"), "temperature": 0, "stream": False,
                            "max_tokens": max_tokens, "messages": messages}
    headers = {"Content-Type": "application/json"}
    if os.environ.get("LLM_API_KEY"):
        headers["Authorization"] = "Bearer " + os.environ["LLM_API_KEY"]
    effort = os.environ.get("LLM_REASONING_EFFORT", "none")
    for extra in ([{"reasoning_effort": effort}, {}] if effort else [{}]):
        try:
            req = urllib.request.Request(os.environ["LLM_BASE_URL"].rstrip("/") + "/chat/completions",
                                         data=json.dumps(body | extra).encode(), headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                text = json.loads(resp.read())["choices"][0]["message"]["content"] or ""
            return re.sub(r"<think>.*?</think>", "", text, flags=re.S)     # some servers leave the reasoning in the answer
        except urllib.error.HTTPError as exc:
            if exc.code != 400 or not extra:
                return None
        except Exception:        # unreachable model or unusable reply
            return None
    return None


def _ask(prompt: str) -> dict[str, Any] | None:
    text = post_chat([{"role": "system", "content": "You are a careful application security reviewer. Do not invent facts."},
                      {"role": "user", "content": prompt}], 600, float(os.environ.get("LLM_TIMEOUT_S", "60")))
    try:
        data = json.loads(re.search(r"\{.*\}", text or "", re.S).group(0))
        if data.get("assessment") not in VERDICTS:
            return None
        return {"assessment": data["assessment"], "reasoning": str(data.get("reasoning", ""))[:600],
                "question_for_owner": str(data.get("question_for_owner", ""))[:300]}
    except Exception:            # unreachable model or unusable answer: the scan result stands unchanged
        return None


def review(scan: dict[str, Any]) -> dict[str, Any]:
    """Draft reasoning for the findings that need a human judgement. Returns advisory data only."""
    if not enabled():
        return {"enabled": False, "reviews": [], "note": "No local model is configured. Set LLM_PROVIDER=local, LLM_BASE_URL and LLM_MODEL."}
    todo = [(f, why) for f in scan.get("findings", []) if (why := needs_judgement(f))][:MAX_FINDINGS]
    reviews, failed = [], 0
    for f, why in todo:
        answer = _ask(_prompt(f, why))
        if answer is None:
            failed += 1
            continue
        loc = f.get("location", {})
        reviews.append({"finding_id": f.get("id"), "vuln_type": f.get("vuln_type"), "where": f"{loc.get('file')}:{loc.get('start_line')}",
                        "why": why, **answer})
    return {"enabled": True, "model": os.environ.get("LLM_MODEL", "local-model"), "reviews": reviews, "asked": len(todo), "unanswered": failed,
            "note": "Advisory only. The model cannot change a status, a score, a decision or the gate."}
