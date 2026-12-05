# `ripple learn`: a finding made late becomes a check made early

A scanner usually misses a weakness because it does not know the repository's own names: the in-house guard, the
wrapper around the database driver, the shared library whose source is somewhere else. Ripple's rules read those
names from data, and `ripple learn` writes that data for a repository into a profile, `.ripple/org.yaml`. Every
later scan (staged change, pull request, full repository) loads the profile.

## Where a name comes from, and what it takes to trust it

| Source | Example | Status in the profile | Effect on scans |
|---|---|---|---|
| The code itself | `run_query(sql)` passes `sql` straight to `execute()` | not stored as a rule; listed under `observed` | used at once, cited as evidence in the finding |
| A finding somebody else made (`--from`) | a review reports SQL injection at a call to `warehouse.pull` | `reproduced`, only if Ripple then reports that finding itself | in effect |
| Structure, proposed for a person | a decorator on most routes whose code answers 401 | `proposed` | **none** until approved by name |
| A local model's label (`--model`) | "`warehouse.pull` runs the statement it is given" | `proposed` | **none** until approved by name |

The rule behind the table: an entry that can only add findings may be admitted on evidence (it reproduces a known
finding). An entry that can remove findings, such as a guard, needs a person. A model never decides either.

Each scan's coverage line states how many proposed entries are waiting.

## Walk-through on the second sample

`code/samples/flask-ledger` is a small Flask service. Its guard (`@staff_only`), its SQL wrapper
(`store.run_query`) and its shared library (`warehouse.pull`, source not in the repository) are in none of
Ripple's built-in lists. Work on a copy so the sample stays clean:

```bash
cp -R code/samples/flask-ledger /tmp/ledger && cd /tmp/ledger
```

**1. Before learning.** The scan finds the injection that goes through the in-house wrapper, because the wrapper
is read from the code. It reports 0 of 5 routes with authentication, and a later change that repeats a known
mistake passes:

```bash
python -m ripple scan . --no-bandit                                  # 1 finding; 5 routes (0 with auth)
python -m ripple scan . --no-bandit --patch changes/new-report.patch # Gate: PASS
```

**2. Learn, with the finding a later review made.**

```bash
python -m ripple learn . --from findings/pentest.sarif
```

```
## Read from the code (no approval needed)
- 6 Python files, 5 routes (0 with an authentication guard in effect); frameworks read: Flask
- in-house wrapper treated as a sqli sink: run_query(sql) passes it unchanged to execute() at ledger/store.py:9

## Authentication guards
| `staff_only` | proposed (no effect yet) | decorator on 4 of 5 route handlers; defined at ledger/access.py:10; refuses the request (answers 401) at ledger/access.py:17 |
| `audited`    | not proposed             | decorator on 5 of 5 route handlers; defined at ledger/access.py:24; no refusal found in its code, so it is not proposed as a guard |

If the proposed guards are approved:
- Ripple would also report: missing_auth at ledger/app.py:45 in statement()
- no finding would be removed

## Learned from findings (the ratchet)
| quarterly-review.SQLI-01 (CWE-89) at ledger/reports.py:7    | learned (reproduced) | sqli sink `warehouse.pull` |
| quarterly-review.CRYPTO-07 (CWE-327) at ledger/sessions.py:15 | not learned: CWE-327 is not a data-reaches-a-call weakness, so a sink entry cannot express it; it stays an imported finding |
```

`audited` sits on every route, and Ripple does not propose it: its code never refuses a request. The second
imported finding is not learned, and the report says why.

**3. The same mistake, made again, is now stopped before the commit.**

```bash
python -m ripple scan . --no-bandit --patch changes/new-report.patch # Gate: BLOCK, exit 1
```

```
⛔ F-c3aa0348 critical SQL Injection @ ledger/reports.py:15 [newly_introduced]
Evidence:
- ledger/reports.py:15 Query text built with holder interpolated into SQL passed to pull()
- org.yaml: sqli sink `warehouse.pull` (reproduced: with this entry Ripple reports the finding itself: quarterly-review.SQLI-01 at ledger/reports.py:7)
- ledger/app.py:52 Reachable from GET /ledger/reports/holder: holder_report() → holder_history() → warehouse.pull [sink]
```

The finding cites the profile entry and the earlier finding that taught it.

**4. A person approves the guard.** Without a name the command refuses:

```bash
python -m ripple learn . --approve staff_only                        # error: --approve needs --by NAME
python -m ripple learn . --approve staff_only --by "A. Reviewer"
python -m ripple scan . --no-bandit                                  # 5 routes (4 with auth); statement() has no guard
```

The profile now records `status: approved`, `approved_by` and `approved_at`, and the scan reports the one route
that lacks the guard its siblings have.

## The profile file

```yaml
name: ledger-profile
auth_guards:
- decorator: staff_only
  level: authenticated
  status: approved
  evidence: decorator on 4 of 5 route handlers; defined at ledger/access.py:10; refuses the request (answers 401) at ledger/access.py:17
  approved_by: A. Reviewer
  approved_at: '2026-12-05'
sinks:
  sqli:
  - function: warehouse.pull
    status: reproduced
    evidence: 'with this entry Ripple reports the finding itself: quarterly-review.SQLI-01 at ledger/reports.py:7'
    learned_from: pentest.sarif
```

It is a reviewed file in the repository: a change to it shows in a pull request like any other change. An entry
with no `status` was written by hand and is in effect (this is how `code/samples/org-packs/atlas.yaml` works).
Running `learn` again never changes or duplicates an entry that is already there. Comments in a hand-written
profile are not kept when `learn` rewrites the file; the `evidence` field carries the reason instead.

## Inputs for `--from`

- SARIF 2.1 from any scanner. The CWE is read from the rule or the result.
- CSV with the columns `file,line,cwe` and optionally `tool,rule,message`, for findings from a review or a
  penetration test.

For each finding Ripple did not report, `learn` tries each call in the enclosing function as a sink for that
weakness and re-scans. It keeps the first call with which Ripple reports the finding. It then lists every other
place the new entry fires; more than ten, and the entry is written as `proposed` for a person to decide. Sink
entries exist for SQL injection, command injection, code injection, unsafe deserialisation, path traversal and
server-side request forgery. A finding of another kind, or in a file Ripple does not parse, is reported as not
learned with the reason.

## The local model (`--model`)

Off unless `LLM_PROVIDER=local`, `LLM_BASE_URL` and `LLM_MODEL` point at an OpenAI-compatible server (LM Studio,
Ollama). It is asked one question: of the library calls that receive caller data and that no list names, which
run or open their first argument? A label is kept only if it names a call that exists in the code and a family
Ripple has. Ripple then scans with the label to see what it would add. A label that changes nothing is dropped;
the rest are written as `proposed` with the findings they would add. Replies are cached by prompt, so a second
run is free. The model is never called during a commit or pull-request scan.

Suggested settings for a 9B model on a laptop: 4-bit quantisation, context 8192, temperature 0, thinking off.
Ripple sends `reasoning_effort: none` with each request; `LLM_REASONING_EFFORT` changes it, and a server that
rejects the field is asked again without it.

### Live run (6 December 2026)

Qwen 3.5 9B (MLX, 4-bit, context 8192) in LM Studio 0.4.29 on an Apple M3 laptop with 16 GB. One run of each path:

| Path | Result |
|---|---|
| `learn --model` on a copy of `flask-ledger` | 1 call asked (`warehouse.pull`), labelled `sqli` in 4 s and written as `proposed`. The findings did not change, because nobody had approved the label |
| Review notes on the full Atlas scan (the six findings the detectors could not settle) | 6 of 6 questions answered in 48 s. All six answers were "unsure", each with one question for the owner. Gate, statuses and scores were the same afterwards |
| The same six findings after the prompt change of `docs/MODEL_EVAL.md` (code without comments, no Ripple verdict) | 6 of 6 answered in 97 s. All six answers were "likely real", so all six went to a person, including three with a CVSS score below 4.0. Gate, statuses and scores were the same afterwards |
| One question with thinking left on | 85 s, 1,409 reasoning tokens. With `reasoning_effort: none`: 3 s. `/no_think` in the prompt had no effect on this model |

Two of the six review notes misstated a fact from the evidence they were given: Atlas says the health probes
belong to the gateway, and the notes named a different owner. We did not check the other four line by line. The
notes are a draft for a reviewer. This is one run, not an evaluation of the model. In the second run the model
did not separate the six findings from each other: it only added work for a person. That is the safe direction,
and it is the only direction the routing allows.

The automated tests use recorded replies (`code/test/test_learn.py`, `code/test/test_rules_model_review.py`).

## Limits

- Routes are read for FastAPI, Starlette, Flask and Django (`urlpatterns`, function and class views). `learn` says
  so when it sees another framework imported.
- Wrapper sinks are derived for SQL only, and only when the parameter reaches the sink unchanged.
- A guard is proposed when its code refuses a request (401, 403, a permission exception, a redirect to login) or
  when its name is a well-known library guard. A guard that refuses in some other way must be added by hand.
- The ratchet teaches sinks. It does not yet teach sources, sanitisers or route styles.
