"""Finding construction and fingerprints.

Two keys identify a finding across revisions:

* ``fingerprint``: line-independent hash of rule family, file, enclosing symbol
  and the normalised sink snippet. Equal fingerprints = the same code.
* ``loose_key``: rule family + file + symbol (+ a stable discriminator). Equal
  loose keys with different fingerprints = the same finding whose code changed
  ("modified").
"""

from __future__ import annotations

import hashlib
import re

from .catalog import CATALOG
from .models import Confidence, EvidenceItem, Finding, Location, Remediation, Severity


def normalise(snippet: str) -> str:
    text = re.sub(r"#.*", "", snippet)
    return re.sub(r"\s+", " ", text).strip()


def make_finding(
    *,
    family: str,
    rule_id: str,
    file: str,
    start: int,
    end: int | None = None,
    symbol: str | None,
    snippet: str,
    message: str,
    tools: list[str] | None = None,
    evidence: list[EvidenceItem] | None = None,
    sink_api: str | None = None,
    tainted_params: list[str] | None = None,
    discriminator: str = "",
    origin: str = "builtin",
    cwe: str | None = None,
    standard_ref: str | None = None,
) -> Finding:
    meta = CATALOG[family]
    norm = normalise(snippet)
    fp = hashlib.sha256(f"{family}|{file}|{symbol}|{discriminator}|{norm}".encode()).hexdigest()[:16]
    loose = f"{family}|{file}|{symbol}|{discriminator}"
    return Finding(
        id=f"F-{fp[:8]}",
        fingerprint=fp,
        loose_key=loose,
        rule_id=rule_id,
        rule_family=family,
        tools=tools or ["ripple"],
        origin=origin,  # type: ignore[arg-type]
        vuln_type=meta.vuln_type,
        cwe=cwe or meta.cwe,
        owasp_2025=meta.owasp_2025,
        compliance=list(meta.compliance),
        location=Location(file=file, start_line=start, end_line=end or start, symbol=symbol),
        snippet=snippet.strip("\n"),
        message=message,
        severity=Severity(level="medium"),
        confidence=Confidence(score=meta.prior, level="medium"),
        evidence=evidence or [],
        remediation=Remediation(summary=meta.remediation, standard_ref=standard_ref),
        sink_api=sink_api,
        tainted_params=tainted_params or [],
    )
