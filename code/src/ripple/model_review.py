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
    return (f"available ({os.environ.get('LLM_MODEL', 'default model')}; asked only about findings the detectors could not settle)"
            if enabled() else "not run (LLM_PROVIDER=none)")


def needs_judgement(f: dict[str, Any]) -> str | None:
    """Why the detectors could not settle this finding, or None when they did.

    The model is asked in two situations only: the detectors disagree, or neither of them can answer.
    """
    verdict = f.get("actionability", {}).get("verdict")
    tools = f.get("tools") or []
    if "ripple" not in tools and verdict == "likely_non_actionable":
        return f"disagreement: {', '.join(tools) or 'another scanner'} reports it and Ripple judged it not exploitable"
    if verdict == "needs_context":
        return "no answer: neither detector can settle it without deployment or design context"
    match = (f.get("memory_matches") or [None])[0]
    if match and not str(match.get("applicability", "")).startswith("likely_applicable"):
        return f"no answer: earlier decision {match.get('decision_id')} is {match.get('applicability')}"
    return None


def route(cvss: float | None, assessment: str | None) -> tuple[str, str]:
    """Who has to look at a finding the detectors could not settle: a person, or nobody for now.

    The CVSS score decides. The model can only add suspicion: its answer can send a low finding to a person, and it
    can never take a finding away from one. Text in the code can steer a model (one comment made it call a real SQL
    injection "not real", 3 runs of 3, docs/MODEL_EVAL.md), so nothing here may depend on the model saying "not real".
    The finding stays in the report either way.
    """
    score = cvss or 0.0
    if score >= 4.0:
        return "manual_check", f"CVSS {score:.1f} is medium or higher: a person checks, whatever the model says"
    if assessment == "likely_real":
        return "manual_check", f"CVSS {score:.1f} is low, but the model thinks it is real: sent to a person"
    return "no_manual_check", f"CVSS {score:.1f} is low: reported, no manual check needed"


def _code(snippet: str) -> str:
    """The finding's code without its comments: a comment is text an author controls, and it can steer the model."""
    return "\n".join(re.sub(r"(^|\s)#.*$", "", line).rstrip() for line in (snippet or "").splitlines())


def _prompt(f: dict[str, Any], why: str) -> str:
    """The question for the model. It gets the code and the facts, not Ripple's verdict: with the verdict in the prompt
    the model repeated it (docs/MODEL_EVAL.md)."""
    loc = f.get("location", {})
    evidence = "\n".join(f"- {e.get('kind')}: {e.get('file')}:{e.get('line')} {e.get('detail', '')}" for e in f.get("evidence", [])[:8])
    return (f"Finding: {f.get('vuln_type')} ({f.get('cwe', '')}) at {loc.get('file')}:{loc.get('start_line')} in {loc.get('symbol')}\n"
            f"Message: {f.get('message')}\nCode (comments removed):\n{_code(f.get('snippet', ''))}\n"
            f"Facts:\n{evidence}\n\n"
            'Reply with JSON only: {"assessment": "likely_real" | "likely_not_real" | "unsure", "reasoning": "two sentences, '
            'using only the code and the facts above", "question_for_owner": "the one question a person must answer to settle it"}')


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
    unsettled = [(f, why) for f in scan.get("findings", []) if (why := needs_judgement(f))]
    todo = unsettled[:MAX_FINDINGS] if enabled() else []
    reviews, triage, failed = [], [], 0
    for n, (f, why) in enumerate(unsettled):
        answer = _ask(_prompt(f, why)) if n < len(todo) else None
        loc = f.get("location", {})
        row = {"finding_id": f.get("id"), "vuln_type": f.get("vuln_type"), "where": f"{loc.get('file')}:{loc.get('start_line')}", "why": why}
        if answer is not None:
            reviews.append({**row, **answer})
        elif n < len(todo):
            failed += 1
        cvss = f.get("severity", {}).get("cvss_score")
        where_to, reason = route(cvss, answer["assessment"] if answer else None)
        triage.append({**row, "cvss": cvss, "severity": f.get("severity", {}).get("level"), **(answer or {"assessment": None}),
                       "route": where_to, "route_reason": reason})
    manual = sum(1 for t in triage if t["route"] == "manual_check")
    out: dict[str, Any] = {"enabled": enabled(), "reviews": reviews, "triage": triage, "settled": len(scan.get("findings", [])) - len(unsettled),
                           "manual_check": manual, "no_manual_check": len(triage) - manual}
    if not enabled():
        return out | {"note": "No local model is configured (set LLM_PROVIDER=local, LLM_BASE_URL and LLM_MODEL). The CVSS score alone decides."}
    return out | {"model": os.environ.get("LLM_MODEL", "local-model"), "asked": len(todo), "unanswered": failed,
                  "note": "The model can send a finding to a person. It cannot take one away, and it cannot change a status, a score, a decision or the gate."}
