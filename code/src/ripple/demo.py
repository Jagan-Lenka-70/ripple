"""Demo data for the Atlas scenarios (Scenario C seed and fix memory).

Records the engineering decisions D1-D4 an AppSec reviewer makes after the
Scenario A scan, imports the organisers' historical findings as precedents,
and stores the verified G1 fix as fix memory (D5). All Atlas-specific
knowledge used here is passed in by the caller; nothing is hard-coded in the
analysis code.
"""

from __future__ import annotations

from pathlib import Path

from .engine import ScanOptions, full_scan
from .memory import Assumption, FixRecord, MemoryStore
from .models import Finding
from .remediate import propose_fix, verify_fix


def _pick(findings: list[Finding], rule: str, symbol: str) -> Finding:
    return next(f for f in findings if f.rule_id.endswith(rule) and f.location.symbol == symbol)


def seed_atlas_memory(home: Path, atlas: Path, org_pack: str | None, csv_path: Path | None, with_fix_memory: bool = True) -> list[str]:
    store = MemoryStore(home)
    log: list[str] = []
    if csv_path and csv_path.is_file():
        accepted, rejected = store.import_csv(csv_path)
        if accepted or rejected:
            log.append(f"precedents imported from {csv_path.name}: {accepted} accepted, {len(rejected)} rejected")
        log.extend(f"  rejected: {r}" for r in rejected)
    scan = full_scan(atlas, ScanOptions(org_pack=org_pack, use_bandit=False))
    fs = scan.findings
    existing = store.current()
    if "D1" not in existing:
        store.record(_pick(fs, "SQLI", "filtered_products"), decision_id="D1", disposition="false_positive", author="alice.appsec", repo=scan.repo, index=None,
                     rationale="Sort column comes from a fixed three-entry mapping; the search phrase is bound (:pattern).",
                     assumptions=[Assumption(id="A1", description="ORDER BY value comes from a fixed allow-list",
                                             check={"type": "value_from_allowlist", "params": {"function": "filtered_products", "variable": "selected_column"}})])
        log.append("D1 recorded: filtered_products ORDER BY → false_positive (assumption: value_from_allowlist)")
    if "D2" not in existing:
        from .index import RepoIndex
        from .packs import load_packs

        idx = RepoIndex(atlas, load_packs(atlas, org_pack))
        store.record(_pick(fs, "PATH", "DocumentStore.read_by_name"), decision_id="D2", disposition="mitigated_by_control", author="alice.appsec", repo=scan.repo, index=idx,
                     rationale="read_by_name is only reached after DocumentService.read finds a stored record; records are created only by the containment-checked write path.",
                     assumptions=[Assumption(id="A2", description="read_by_name is only called via DocumentService.read",
                                             check={"type": "only_called_via", "params": {"function": "DocumentStore.read_by_name", "callers": ["DocumentService.read"]}})])
        store.approve("D2", "bob.lead")
        log.append("D2 recorded + approved (four-eyes): read_by_name → mitigated_by_control (assumption: only_called_via)")
    if "D3" not in existing:
        from .index import RepoIndex
        from .packs import load_packs

        idx = RepoIndex(atlas, load_packs(atlas, org_pack))
        store.record(_pick(fs, "URL-DESTINATION", "PartnerClient.send_event"), decision_id="D3", disposition="accepted_risk", author="alice.appsec", repo=scan.repo,
                     index=idx, valid_days=30,
                     rationale="No outbound call is made yet; revisit when partner delivery goes live (pending integration-owner confirmation).",
                     assumptions=[Assumption(id="A3", description="send_event performs no network I/O",
                                             check={"type": "no_network_io", "params": {"function": "PartnerClient.send_event"}})])
        store.approve("D3", "bob.lead")
        log.append("D3 recorded + approved: /callbacks destination → accepted_risk for 30 days (assumption: no_network_io)")
    if "D4" not in existing:
        store.record(_pick(fs, "PROBE", "health"), decision_id="D4", disposition="accepted_risk", author="carol.platform", repo=scan.repo,
                     rationale="Gateway owns probe exposure (deployment owner confirmed).",
                     assumptions=[Assumption(id="A4", description="gateway keeps probes off the public route table", check={"type": "manual"})])
        log.append("D4 recorded: probes → accepted (manual assumption: gateway)")
    if with_fix_memory and "D5" not in existing:
        g1 = _pick(fs, "SQLI", "catalog_search")
        fix = propose_fix(g1, atlas, org_pack)
        verification = verify_fix(g1, atlas, fix, org_pack=org_pack)
        store.record(g1, decision_id="D5", disposition="fixed", author="dev.morgan", repo=scan.repo,
                     rationale="catalog_search interpolated the search phrase into SQL; fixed by binding it as a named parameter.",
                     fix=FixRecord(summary=fix.summary, patch=fix.patch, regression_test=fix.regression_path,
                                   verified=verification.verdict == "VERIFIED", outcome=verification.verdict))
        log.append(f"D5 recorded: G1 fix stored as fix memory ({verification.verdict})")
    return log
