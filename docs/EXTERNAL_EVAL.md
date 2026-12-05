# Ripple on code it had never seen

The Atlas numbers in `docs/EVALUATION.md` show fit: we wrote the rules while we studied Atlas. This document
reports what happened on five public repositories that Ripple had never been run on, including the first run,
which was poor.

## Method

- Four public repositories, plus one **holdout** that was scanned once with the code frozen, before any change
  made because of it.
- Shallow clones, read only. Their code was never executed, and no dependency was installed.
- Command: `ripple scan <repo> --no-bandit`, with no profile and no organisation pack. Only the built-in rules ran.
- Every reported line was read and labelled **true** (the weakness is there), **false** (it is not) or
  **debatable**. The reading was done with the AI coding assistant we used to build Ripple, and no second
  reviewer has checked the labels.
- What is labelled: actionable findings in Python code. Dependency, container and probe findings are counted
  below but not labelled.

| Repository | Commit | What it is | Python files |
|---|---|---|---|
| `we45/Vulnerable-Flask-App` | b6a4f97 | Flask teaching app | 3 |
| `adeyosemanputra/pygoat` | 2aa4cc1 | Django teaching app with many small Flask labs | 116 |
| `Checkmarx/capital` | 70c0bfd | FastAPI app with deliberate API weaknesses | 103 |
| `pallets/flask`, `examples/tutorial` | 49943b5 | the Flask tutorial blog, used as a clean baseline | 12 routes |
| `erev0s/VAmPI` (holdout) | f16052d | Flask app whose routes are bound in an OpenAPI file | 11 |

## Result on the four repositories

| Code version | Findings | True | Debatable | False | Share true |
|---|---|---|---|---|---|
| First run (`d847ac7`) | 84 | 20 | 1 | 63 | 24% |
| After general fixes (`bff7b72`) | 30 | 26 | 1 | 3 | 87% |
| Current (`24cdb89`) | 50 | 46 | 1 | 3 | 92% |

Per repository, current version:

| Repository | Findings | True | Debatable | False |
|---|---|---|---|---|
| Vulnerable-Flask-App | 7 | 7 | 0 | 0 |
| PyGoat | 41 | 38 | 1 | 2 |
| capital | 1 | 1 | 0 | 0 |
| Flask tutorial | 1 | 0 | 0 | 1 |

Read the numbers with these two facts:

- The second and third rows are measured on the repositories that prompted the fixes. They show that the fixes
  work, not how Ripple does on new code. The holdout below is the unbiased number.
- 19 of the 20 findings added in the last row are one line, `app.run(host="0.0.0.0", debug=True)`, in 19 PyGoat
  lab apps. If that line is counted once, the last row is 28 true of 32 (88%).

Atlas results did not change during this work: the same 17 findings on a full scan, 16/16 labelled conditions,
14/14 statuses and 7/7 gate verdicts.

## What the first run got wrong, and the general fix

No fix names a repository. Each one has a regression test in `code/test/test_unseen_code.py`.

| First-run error | Count | Fix |
|---|---|---|
| "Missing authentication" on routes of an app where sign-in is checked inside the handler (`request.user.is_authenticated`) | 50 | an inline sign-in check is read as a guard |
| "Missing authentication" because a document mentioned the path `/` | 2 | a path is matched against prose only as a whole token with two or more fixed segments |
| "Missing authentication" where few sibling routes have a guard | 1 | siblings are a convention only when most of them are guarded |
| SQL built by interpolation in database migration scripts | 6 | still reported, marked likely non-actionable with the reason (deploy-time script, no request input) |
| `AUTH_PASSWORD_VALIDATORS` reported as a hard-coded secret | 2 | a dotted class path is not a secret value |
| Path traversal on a file name already passed through `secure_filename` | 1 | path cleaners are a list in the language pack and the profile |
| `jwt.decode(..., verify=False)` reported as a TLS problem | 1 (true, wrong label) | new rule: token signature check turned off (CWE-347) |

Weaknesses the first run missed and the current version reports: template text built from request data
(server-side template injection), secrets assigned as `app.config["KEY"] = "..."`, and two vulnerable packages
on adjacent manifest lines that had been merged into one finding.

## The three false findings that remain

- PyGoat `error` view: an empty public page whose sibling routes are guarded.
- PyGoat `_user_lab_lock`: a path built from a user name that the in-house `_sanitize_username` has cleaned.
  One approved profile line removes it (`sanitizers: - function: _sanitize_username, cwe: CWE-22`).
- Flask tutorial `index`: the public blog page, among routes that need a login.

The debatable one is PyGoat `auth_home`.

## Holdout: VAmPI

Scanned once with the code frozen at `bff7b72`.

| | Routes read | Code findings | True | False | Weaknesses a rule covers, missed |
|---|---|---|---|---|---|
| Frozen run | 0 of 14 | 0 | 0 | 0 | 3 |
| After fixes (`24cdb89`) | 14 (6 with a guard) | 7 | 4 | 3 | 0 |

The frozen run reported nothing and the gate passed. Three weaknesses that Ripple has rules for were in the code:

| Missed | Why | General fix |
|---|---|---|
| SQL injection, `models/user_model.py:73` | the statement is built on one line and wrapped in `text()` on the next | the SQL rule follows a local name to the expression that built it, and reports a statement once |
| Signing key `'random'`, `config.py:13` | the secret rule ignored values shorter than 8 characters | 4 characters is enough when the key name is a secret name in a config table |
| `app.run(debug=True)`, `app.py:17` | call rules looked only inside functions | call rules also run on module-level code |
| All 14 routes | routes are bound by `operationId` in `openapi_specs/openapi3.yml`, not by decorators | Ripple reads OpenAPI files: `operationId` to handler, `security` to guard |

After the fixes, the four true findings are the SQL injection, the signing key, the debug server and the
unauthenticated `/users/v1/_debug` route. The three false ones are public list routes (`GET /users/v1`,
`GET /users/v1/{username}`, `GET /books/v1`) that the contract leaves open on purpose while most of their
siblings need a token.

VAmPI lists nine weaknesses in its own README. Ripple now finds three (SQL injection, data exposure through the
debug route, weak signing key). It does not find the other six: unauthorised password change, broken object-level
authorisation, mass assignment, user and password enumeration, regular-expression denial of service, and missing
rate limits. The missing-authorisation rule needs three or more handlers on a resource of which most call the
same access check; VAmPI has no such convention to compare against.

## Held-out corpus (6 Dec 2026)

Two labelled sets written for this test, in styles Ripple's rules were not written against. Each vulnerable line
carries a `VULN:<type>` label and each safe twin (bound query, argument list, `secure_filename`, `safe_load`,
`usedforsecurity=False`, a fixed lookup table) carries `SAFE:<type>`.

| Set | Apps | Labelled weaknesses | First run, rules untouched | After the general fixes below | Safe lines flagged |
|---|---|---|---|---|---|
| A | Flask, FastAPI with routers, Django views + settings, a helper chain across files, Express | 30 | 27 found (90%) | 30 (100%) | 0 of 10 |
| B, written after the fixes and not tuned | aiohttp + psycopg2, Tornado, FastAPI with OAuth2 | 12 | 11 found (92%) | 12 (100%) | 0 of 4 |

What the misses were, and the general fix (each has a regression test in `test_unseen_code.py`):

- An outbound call to a URL taken from Flask's or Django's `request` was only seen when the URL was a function
  parameter (FastAPI style). Now any HTTP client call whose destination comes from the request is reported; a
  lookup in a fixed table (`PARTNERS[name]`) is treated as an allow-list.
- `mark_safe()` / `Markup()` around request text: new cross-site scripting rule (CWE-79).
- A path built from a parameter and used by `shutil.copy`, `os.remove` and similar, or read in place as
  `(ROOT / name).read_bytes()`.

Fix generation on the same sets: automatic fixes covered 2 of 25 findings in set A. After adding one-line fixes
for `verify=False`, `debug=True`, `DEBUG = True`, MD5/SHA-1, `yaml.load` and a switched-off token signature check, and
teaching the missing-auth fix the `user=Depends(...)` style (it had produced invalid code there), it covers 9 of 25.
Every fix still goes through the same rescan + tests check; these apps have no tests, so the best verdict is PARTIAL.

Noise on real code: Ripple run on seven installed open-source packages (fastapi, starlette, httpx, uvicorn, click,
python-dotenv, SQLAlchemy; 461 files) without errors, under a second per package except SQLAlchemy (262 files, 9.5 s).
The first run reported 9 "credentials" that were lookup-key names, `re.compile(...)` or type aliases
(`_FORM_LIMITS_KEY = "form_limits"`). The secret rule now requires a literal value that is not a plain snake_case
word; fastapi and python-dotenv go to 0 findings. What remains: 4 `exec`/`eval` uses in SQLAlchemy's code generation
(true, internal), 1 SHA-1 in httpx's digest authentication (required by the protocol) and 2 constants under
SQLAlchemy's `testing/` folder.

## What Ripple does not find

- No rule exists for XML external entities, CSRF, mass assignment, business-logic errors,
  rate limits or regular-expression denial of service.
- Missing authorisation is reported only where neighbouring handlers show a convention.
- Vulnerable-Flask-App has a second template injection (`app.py:281`, template text built from an exception
  message) that is not reported.
- Vulnerable-Flask-App checks tokens inside each handler in its own way, so Ripple shows 0 of 12 routes with a
  guard and reports no missing authentication there.
- Cross-site scripting is found only where request text is wrapped in `mark_safe()` / `Markup()`, not in
  templates with autoescape switched off.
- JavaScript is not analysed (56 files in capital). The coverage section of every report lists such files.
- Recall was not measured: nobody listed every weakness in these repositories.

## Changes after review (6 Dec 2026)

Measured on the same five repositories at the same commits, before and after. Atlas results unchanged (16/16, 5/5 fixes).

| Change | Effect on the five repositories |
|---|---|
| Error handlers, request hooks and middleware (`@app.errorhandler`, `before_request`, `exception_handler`, `middleware`) count as entry points | Vulnerable-Flask-App's template injection in its 404 handler (`app.py:114`, true) goes from high, confidence 0.4, "not reachable" to critical, 0.7, reachable by any caller. No other finding changed score or severity |
| When no call path is found, reachability is reported as **not determined**, not "not reachable" | 13 findings (all in Flask's own source and tests) now say "not determined"; scores unchanged, the confidence penalty is kept |
| Only an explicit `security: []` in an OpenAPI operation makes it public; an omitted `security` is still reported | No change on VAmPI. Treating omission as "public" would have removed the 3 false findings **and** the true `/users/v1/_debug` exposure, which the contract also leaves without `security`. The finding now tells the team how to settle it: write `security: []` if the route is meant to be public |
| Imported SARIF results outside the analysed files are counted in the coverage line | Not exercised by these repositories (no SARIF); on Atlas candidate B: "4 outside Ripple's selected analysis scope, not shown" |

The three false VAmPI findings therefore remain until the contract states the routes are public. We chose a
one-line, reviewable statement in the contract over a guess that would also hide a real exposure.

## Coverage and time

| Repository | Files analysed | Routes (with a guard) | Full scan | Dependency findings | Container and compose findings |
|---|---|---|---|---|---|
| Vulnerable-Flask-App | 17 of 18 | 12 (0) | 36 ms | 4 (1 actionable) | 2 |
| PyGoat | 446 of 451 | 224 (40) | 595 ms | 3 (2 actionable) | 77 |
| capital | 142 of 200 | 25 (17) | 190 ms | 1 | 9 |
| Flask tutorial | 22 of 22 | 12 (5) | 28 ms | 0 | 0 |
| VAmPI | 22 of 22 | 14 (6) | 56 ms | 0 | 4 |

## `ripple learn --dry-run` on the same repositories

- PyGoat: proposes `login_required` and its own `authentication_decorator` (its code redirects to the login page)
  as guards.
- capital: proposes `get_current_user_authorizer` and `check_article_modification_permissions`. It does not
  propose `get_repository`, which sits on as many routes but never refuses a request.
- Vulnerable-Flask-App: proposes nothing, and says it does not read Tornado routes.

Nothing proposed has any effect until a person approves it by name (`docs/LEARN.md`).

## Limits of this evaluation

- The labels were made with an AI assistant and have not been checked by a second reviewer. A person reading
  the same lines may disagree on some.
- Teaching apps are full of textbook weaknesses. Production code has fewer, and subtler ones.
- Five repositories is a small sample, and four of them shaped the fixes.

## Repeat it

```bash
git clone --depth 1 https://github.com/erev0s/VAmPI /tmp/eval/vampi
PYTHONPATH=code/src python -m ripple scan /tmp/eval/vampi --no-bandit --format json -o vampi.json
PYTHONPATH=code/src python -m ripple learn /tmp/eval/vampi --dry-run
```
