"""HTTP API and static web UI. A thin caller of the same engine the CLI uses.

The server reads two kinds of repository and no other path: the bundled samples under ``RIPPLE_REPOS``, and
repositories a user uploads as a zip archive, which are unpacked under ``RIPPLE_HOME/uploads``. Scanning is static.
Code from an upload or from a pasted diff is executed (to run its tests when a fix is verified) only when
``RIPPLE_RUN_UPLOADED_CODE=1``.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .engine import ScanOptions, ripple_home

PKG = Path(__file__).resolve().parent
WEB = PKG / "web"
SAMPLES = Path(os.environ.get("RIPPLE_REPOS", PKG.parents[1] / "samples")).resolve()
MAX_PATCH = 1_000_000
MAX_ZIP = 25_000_000            # upload size
MAX_UNPACKED = 120_000_000      # size after unpacking
MAX_FILES = 6000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
NOT_REPOS = {"patches", "org-packs", "sarif"}

app = FastAPI(title="Ripple", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json")


def _home() -> Path:
    h = ripple_home()
    h.mkdir(parents=True, exist_ok=True)
    return h


def _memory():  # type: ignore[no-untyped-def]
    from .memory import MemoryStore

    return MemoryStore(_home() / "memory")


def _uploads() -> Path:
    d = (_home() / "uploads").resolve()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _is_sample(name: str) -> bool:
    p = (SAMPLES / name).resolve()
    return bool(name) and not name.startswith(".") and name not in NOT_REPOS and p.is_relative_to(SAMPLES) and p.is_dir()


def _repo(name: str) -> Path:
    if _is_sample(name):
        return (SAMPLES / name).resolve()
    p = (_uploads() / name).resolve()
    if name and not name.startswith(".") and p.parent == _uploads() and p.is_dir():
        return p
    raise HTTPException(404, f"unknown repository {name!r}")


def _may_run_code(repo: str, own_patch: bool) -> bool:
    """Tests are executed for the bundled samples and bundled changes; for uploaded code only when the operator allows it."""
    return (_is_sample(repo) and not own_patch) or os.environ.get("RIPPLE_RUN_UPLOADED_CODE") == "1"


def _org_pack(repo: str) -> str | None:
    p = SAMPLES / "org-packs" / f"{repo}.yaml"
    return str(p) if p.is_file() else os.environ.get("RIPPLE_ORG_PACK") or None


def _patch_file(name: str) -> Path:
    for d in (SAMPLES / "patches", SAMPLES / "atlas" / "exercises"):
        p = (d / name).resolve()
        if p.is_relative_to(d.resolve()) and p.is_file() and p.suffix == ".patch":
            return p
    raise HTTPException(404, f"unknown patch {name!r}")


def _sarif_file(name: str) -> Path:
    d = SAMPLES / "sarif"
    p = (d / name).resolve()
    if p.is_relative_to(d.resolve()) and p.is_file() and p.suffix == ".sarif":
        return p
    raise HTTPException(404, f"unknown SARIF file {name!r}")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(WEB / "index.html")


app.mount("/static", StaticFiles(directory=WEB), name="static")


# ------------------------------------------------------------------ scans
class ScanRequest(BaseModel):
    repo: str = "atlas"
    patch: str | None = Field(None, description="name of a bundled patch, e.g. candidate-b.patch")
    patch_text: str | None = Field(None, description="unified diff to review", max_length=MAX_PATCH)
    scope: str = Field("adaptive", pattern="^(changed|adaptive|full)$")
    use_bandit: bool = True
    sarif: str | None = Field(None, description="name of a bundled SARIF export from an existing scanner, e.g. enterprise-sast-candidate-b.sarif")
    release: bool = Field(False, description="release gate: check the whole build and block on any critical/high without an approved exception")


# ------------------------------------------------------------------ repositories
def _unpack(data: bytes, dest: Path) -> int:
    """Unpack an uploaded archive into ``dest``. Refuses paths that leave it, links, and archives that are too large."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise HTTPException(422, "the upload is not a zip archive") from exc
    members = []
    for info in zf.infolist():
        name = info.filename.replace("\\", "/")
        parts = PurePosixPath(name).parts
        if info.is_dir() or not parts:
            continue
        if name.startswith("/") or ".." in parts or ":" in parts[0]:
            raise HTTPException(422, f"the archive has an unsafe path: {info.filename!r}")
        if (info.external_attr >> 16) & 0o170000 == 0o120000 or SKIP_DIRS & set(parts):
            continue                                              # links and dependency or tool folders are not unpacked
        members.append((info, parts))
    if not members:
        raise HTTPException(422, "the archive has no files")
    if len(members) > MAX_FILES or sum(i.file_size for i, _ in members) > MAX_UNPACKED:
        raise HTTPException(413, f"the archive is too large (limit: {MAX_FILES} files, {MAX_UNPACKED // 1_000_000} MB unpacked)")
    strip = 1 if len({parts[0] for _, parts in members}) == 1 and all(len(parts) > 1 for _, parts in members) else 0
    written = 0
    for info, parts in members:
        target = (dest / Path(*parts[strip:])).resolve()
        if not target.is_relative_to(dest):
            raise HTTPException(422, f"the archive has an unsafe path: {info.filename!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, target.open("wb") as out:
            while chunk := src.read(1 << 16):
                written += len(chunk)
                if written > MAX_UNPACKED:
                    raise HTTPException(413, "the archive is larger than it declares")
                out.write(chunk)
    return len(members)


@app.get("/api/repos")
def repos() -> dict[str, list[str]]:
    samples = sorted(p.name for p in SAMPLES.iterdir() if _is_sample(p.name))
    return {"samples": samples, "uploaded": sorted(p.name for p in _uploads().iterdir() if p.is_dir() and not p.name.startswith("."))}


@app.post("/api/repos")
async def upload_repo(request: Request, name: str = "repository") -> dict[str, Any]:
    """Upload a repository as a zip archive (the request body). It is unpacked under RIPPLE_HOME/uploads and scanned statically."""
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_ZIP:
            raise HTTPException(413, f"the upload is larger than {MAX_ZIP // 1_000_000} MB")
    base = re.sub(r"[^a-z0-9._-]+", "-", Path(name).stem.lower()).strip("-.")[:40] or "repository"
    final, n = base, 1
    while _is_sample(final) or (_uploads() / final).exists():
        n += 1
        final = f"{base}-{n}"
    tmp = _uploads() / f".incoming-{os.getpid()}-{final}"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    try:
        files = _unpack(bytes(data), tmp.resolve())
        tmp.rename(_uploads() / final)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"name": final, "files": files}


@app.delete("/api/repos/{name}")
def delete_repo(name: str) -> dict[str, str]:
    if _is_sample(name):
        raise HTTPException(403, "a bundled sample cannot be removed")
    shutil.rmtree(_repo(name))
    return {"removed": name}


@app.get("/api/demo")
def demo_catalog() -> dict[str, Any]:
    patches = sorted({p.name for d in (SAMPLES / "patches", SAMPLES / "atlas" / "exercises") if d.is_dir() for p in d.glob("*.patch")})
    repos = sorted(p.name for p in SAMPLES.iterdir() if _is_sample(p.name))
    sarif = sorted(p.name for p in (SAMPLES / "sarif").glob("*.sarif")) if (SAMPLES / "sarif").is_dir() else []
    return {"repos": repos, "patches": patches, "sarif": sarif}


def _dump(scan) -> dict[str, Any]:
    from .review import cvss_breakdown, review_summary

    from . import model_review

    data = {**scan.model_dump(mode="json"), "review_summary": review_summary(scan)}
    data["coverage"]["model_review"] = model_review.status()
    for f in data["findings"]:
        f["severity"]["cvss_breakdown"] = cvss_breakdown(f["severity"].get("cvss_vector"))
    return data


@app.post("/api/scans")
def create_scan(req: ScanRequest) -> dict[str, Any]:
    from .engine import diff_scan, full_scan
    from .store import save_patch, save_scan

    repo = _repo(req.repo)
    opts = ScanOptions(org_pack=_org_pack(req.repo), memory_home=_home() / "memory", scope=req.scope, use_bandit=req.use_bandit,
                       sarif=[_sarif_file(req.sarif)] if req.sarif else [], release=req.release)
    if req.release and (req.patch or req.patch_text):
        raise HTTPException(422, "the release gate checks a whole build, not a change")
    try:
        if req.patch_text:
            r = diff_scan(repo, patch_text=req.patch_text, opts=opts, patch_name="uploaded.patch")
        elif req.patch:
            p = _patch_file(req.patch)
            r = diff_scan(repo, patch_text=p.read_text(encoding="utf-8"), opts=opts, patch_name=p.name)
        else:
            r = full_scan(repo, opts)
    except FileNotFoundError as exc:
        raise HTTPException(422, f"the diff does not apply to this repository: {exc}") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    save_scan(_home(), r)
    if req.patch_text:
        save_patch(_home(), r.scan_id, req.patch_text)
    return _dump(r)


@app.get("/api/scans")
def scans() -> list[dict]:
    from .store import list_scans

    return list_scans(_home())


@app.get("/api/trends")
def get_trends(repo: str | None = None) -> dict[str, Any]:
    from .trends import trends

    return trends(_home(), repo)


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str) -> dict[str, Any]:
    from .store import load_scan

    try:
        return _dump(load_scan(_home(), scan_id))
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/scans/{scan_id}/model-review")
def model_review(scan_id: str) -> dict[str, Any]:
    """Advisory reasoning from an optional local model. Reads the stored scan; never modifies it."""
    from . import model_review as mr
    from .store import load_scan

    try:
        scan = load_scan(_home(), scan_id)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(404, str(exc)) from exc
    return mr.review(scan.model_dump(mode="json"))


@app.get("/api/scans/{scan_id}/compare")
def compare_scan(scan_id: str) -> dict[str, Any]:
    """Same change, two simpler approaches (changed files only; plain scanner + diff) next to Ripple's answer."""
    from .compare import compare
    from .store import load_scan

    try:
        scan = load_scan(_home(), scan_id)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(404, str(exc)) from exc
    text, _own = _patch_of(scan)
    if scan.mode != "diff" or not text:
        raise HTTPException(422, "comparison is available for reviews of a change")
    try:
        return compare(scan, _repo(scan.repo), text, _org_pack(scan.repo))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/scans/{scan_id}/report", response_class=PlainTextResponse)
def report(scan_id: str, format: str = "md") -> str:
    from .reports import render
    from .store import load_scan

    if format not in {"md", "json", "sarif", "assessment"}:
        raise HTTPException(422, "format must be md|json|sarif|assessment")
    try:
        return render(load_scan(_home(), scan_id), format)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(404, str(exc)) from exc


def _patch_of(scan) -> tuple[str | None, bool]:  # type: ignore[no-untyped-def]
    """The diff this scan reviewed, and whether a user supplied it (True) or it is a bundled change (False)."""
    from .store import load_patch

    own = load_patch(_home(), scan.scan_id)
    if own is not None:
        return own, True
    if scan.patch and scan.patch.endswith(".patch") and scan.patch != "uploaded.patch":
        return _patch_file(scan.patch).read_text(encoding="utf-8"), False
    return None, False


class FixRequest(BaseModel):
    verify: bool = True
    actor: str = "developer"
    record: bool = False


@app.post("/api/scans/{scan_id}/findings/{finding_id}/fix")
def fix(scan_id: str, finding_id: str, req: FixRequest) -> dict[str, Any]:
    from .diffmode import apply_diff, parse_diff, workdir
    from .memory import FixRecord
    from .remediate import NoTemplate, propose_fix, verify_fix
    from .store import find_finding, load_scan

    try:
        scan = load_scan(_home(), scan_id)
        f = find_finding(scan, finding_id)
    except (FileNotFoundError, KeyError, ValueError) as exc:
        raise HTTPException(404, str(exc).strip("'")) from exc
    repo = _repo(scan.repo)
    base_patch, own_patch = _patch_of(scan)
    target = repo
    if base_patch:
        target = workdir() / "head"
        try:
            apply_diff(repo, parse_diff(base_patch), target)
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(422, f"the change no longer applies to the repository: {exc}") from exc
    try:
        proposal = propose_fix(f, target, _org_pack(scan.repo))
    except NoTemplate as exc:
        return {"template": False, "message": str(exc)}
    out: dict[str, Any] = {"template": True, "summary": proposal.summary, "patch": proposal.patch,
                           "regression_test": proposal.regression_test, "regression_path": proposal.regression_path}
    if req.verify:
        v = verify_fix(f, repo, proposal, org_pack=_org_pack(scan.repo), base_patch=base_patch, run_code=_may_run_code(scan.repo, own_patch))
        out["verification"] = v.model_dump(mode="json")
        if req.record and v.verdict == "VERIFIED":
            d = _memory().record(f, disposition="fixed", rationale=proposal.summary, author=req.actor, repo=scan.repo,
                                 fix=FixRecord(summary=proposal.summary, patch=proposal.patch, regression_test=proposal.regression_path,
                                               verified=True, outcome=v.verdict))
            out["decision_id"] = d.decision_id
    return out


# ------------------------------------------------------------------ decision memory
class EvidenceIn(BaseModel):
    type: str = Field(pattern="^(ticket|link|test|control_id|comment)$")
    value: str = Field(min_length=1, max_length=300)


class DecideRequest(BaseModel):
    scan_id: str
    finding_id: str
    disposition: str = Field(pattern="^(false_positive|accepted_risk|mitigated_by_control|needs_context|true_positive)$")
    rationale: str = Field(min_length=10, max_length=2000)
    actor: str = Field(min_length=1, max_length=80)
    valid_days: int = Field(90, ge=1, le=90)
    assumptions: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[EvidenceIn] = Field(default_factory=list, max_length=10, description="supporting evidence the engineer attaches: a ticket, link, test or control id")


@app.get("/api/decisions")
def decisions() -> list[dict]:
    return [d.model_dump(mode="json") for d in _memory().current().values()]


@app.get("/api/decisions/{decision_id}/history")
def decision_history(decision_id: str) -> list[dict]:
    return [d.model_dump(mode="json") for d in _memory().all_versions() if d.decision_id == decision_id]


@app.post("/api/decisions")
def decide(req: DecideRequest) -> dict[str, Any]:
    from .index import RepoIndex
    from .memory import Assumption, EvidenceRef
    from .packs import load_packs
    from .store import find_finding, load_scan

    scan = load_scan(_home(), req.scan_id)
    f = find_finding(scan, req.finding_id)
    repo = _repo(scan.repo)
    assumptions = [Assumption(id=f"A{i}", description=a.get("description", a.get("type", "manual")),
                              check={"type": a.get("type", "manual"), "params": a.get("params", {})}) for i, a in enumerate(req.assumptions, 1)]
    index = RepoIndex(repo, load_packs(repo, _org_pack(scan.repo)))
    d = _memory().record(f, disposition=req.disposition, rationale=req.rationale, author=req.actor, assumptions=assumptions,  # type: ignore[arg-type]
                         valid_days=req.valid_days, repo=scan.repo, index=index,
                         evidence=[EvidenceRef(type=e.type, value=e.value) for e in req.evidence])  # type: ignore[arg-type]
    return d.model_dump(mode="json")


class ActorRequest(BaseModel):
    actor: str = Field(min_length=1, max_length=80)


@app.post("/api/decisions/{decision_id}/approve")
def approve(decision_id: str, req: ActorRequest) -> dict[str, Any]:
    try:
        return _memory().approve(decision_id, req.actor).model_dump(mode="json")
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc


class ConfirmRequest(BaseModel):
    scan_id: str
    finding_id: str
    actor: str = Field(min_length=1, max_length=80)
    comment: str = Field(min_length=1, max_length=2000)


@app.post("/api/decisions/{decision_id}/confirm")
def confirm(decision_id: str, req: ConfirmRequest) -> dict[str, Any]:
    from .store import find_finding, load_scan

    f = find_finding(load_scan(_home(), req.scan_id), req.finding_id)
    m = next((x for x in f.memory_matches if x.decision_id == decision_id), None)
    if m is None:
        raise HTTPException(404, f"{decision_id} is not a memory match for {f.id}")
    try:
        return _memory().confirm_reuse(decision_id, f, req.actor, req.comment, m.applicability).model_dump(mode="json")
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/review-queue")
def review_queue() -> list[dict]:
    return [d.model_dump(mode="json") for d in _memory().review_queue()]


@app.get("/api/audit")
def audit(limit: int = 200) -> dict[str, Any]:
    m = _memory()
    ok_d, msg_d = m.ledger.verify()
    ok_a, msg_a = m.audit.verify()
    return {"decisions_chain": {"ok": ok_d, "detail": msg_d}, "audit_chain": {"ok": ok_a, "detail": msg_a},
            "events": m.audit.records()[-max(1, min(limit, 2000)):][::-1]}


@app.post("/api/demo/seed")
def seed_demo() -> dict[str, Any]:
    from .demo import seed_atlas_memory

    atlas = _repo("atlas")
    log = seed_atlas_memory(_home() / "memory", atlas, _org_pack("atlas"), atlas / "participant_reference" / "historical_findings.csv")
    return {"log": log}


def run() -> None:
    import uvicorn

    uvicorn.run(app, host=os.environ.get("APP_HOST", "0.0.0.0"), port=int(os.environ.get("APP_PORT", "8080")))  # noqa: S104 container entrypoint


if __name__ == "__main__":
    run()
