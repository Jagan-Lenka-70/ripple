"""Infrastructure and container rules: Terraform, Dockerfile, docker-compose.

Line-oriented on purpose: the files are small, the rules are few, and a parse
failure must never hide a finding. Each rule cites the line and the clause of
the organisation's standard it enforces.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ..findings import make_finding
from ..index import RepoIndex
from ..models import EvidenceItem, Finding

WILDCARD_ACTION = re.compile(r"""(?i)\b(actions?)\s*[=:]\s*\[?\s*["']\*["']""")
WILDCARD_RESOURCE = re.compile(r"""(?i)\b(resources?)\s*[=:]\s*\[?\s*["']\*["']""")
OPEN_CIDR = re.compile(r"""0\.0\.0\.0/0|::/0""")


def scan_iac(index: RepoIndex, files: set[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for info in index.files.values():
        if files is not None and info.rel not in files:
            continue
        if info.language == "terraform":
            out.extend(_terraform(index, info.rel, info.text))
        elif info.language == "dockerfile":
            out.extend(_dockerfile(index, info.rel, info.text))
        elif info.language == "compose":
            out.extend(_compose(index, info.rel, info.text))
    return out


def _terraform(index: RepoIndex, rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if WILDCARD_ACTION.search(line):
            window = "\n".join(lines[i - 1:i + 3])
            if WILDCARD_RESOURCE.search(window) or WILDCARD_RESOURCE.search("\n".join(lines[max(i - 3, 0):i])):
                resource = next((ln for ln in reversed(lines[:i]) if ln.strip().startswith("resource ")), "")
                f = make_finding(
                    family="iac_wildcard_policy", rule_id="RIPPLE-TF-WILDCARD", file=rel, start=i, end=min(i + 1, len(lines)),
                    symbol=resource.strip().rstrip("{").strip() or None, snippet="\n".join(lines[i - 2:i + 1]),
                    message="Access policy allows every action on every resource ('*' / '*')",
                    evidence=[EvidenceItem(kind="iac", file=rel, line=i, detail="Statement grants action '*' on resource '*'", code=line.strip())],
                    sink_api="iam-policy",
                )
                if '"local_file"' in resource:
                    f.evidence.append(EvidenceItem(kind="iac", file=rel, detail=f"{resource.strip()}: the policy is written to a local file and not applied to a provider here"))
                    f.actionability.verdict = "needs_context"
                    f.disposition = "needs_context"
                    f.actionability.confirmation_question = "Who consumes the generated policy document? If any pipeline applies it, scope the actions and resources now."
                    f.actionability.assumptions.append("generated_policy_not_applied")
                out.append(f)
        if OPEN_CIDR.search(line) and ("cidr" in line.lower() or "ingress" in "\n".join(lines[max(i - 5, 0):i]).lower()):
            out.append(make_finding(
                family="iac_open_ingress", rule_id="RIPPLE-TF-OPEN-INGRESS", file=rel, start=i, symbol=None, snippet=line.strip(),
                message="Ingress rule open to the whole internet", sink_api="network-ingress",
                evidence=[EvidenceItem(kind="iac", file=rel, line=i, detail="CIDR 0.0.0.0/0 in an ingress rule", code=line.strip())],
            ))
    return out


def _dockerfile(index: RepoIndex, rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    instructions = [(i, ln.strip()) for i, ln in enumerate(lines, 1) if ln.strip() and not ln.strip().startswith("#")]
    users = [(i, ln) for i, ln in instructions if ln.upper().startswith("USER ")]
    if not users or users[-1][1].split()[1] in {"root", "0"}:
        line = instructions[-1][0] if instructions else 1
        out.append(make_finding(
            family="container_root", rule_id="RIPPLE-DOCKER-ROOT", file=rel, start=line, symbol="image", snippet=lines[line - 1].strip(),
            message="The image runs its process as root (no non-root USER)", sink_api="container-user",
            evidence=[EvidenceItem(kind="iac", file=rel, line=line, detail="No USER instruction: the container process runs as root")],
        ))
    if not any(ln.upper().startswith("HEALTHCHECK") for _, ln in instructions):
        line = instructions[-1][0] if instructions else 1
        out.append(make_finding(
            family="container_no_healthcheck", rule_id="RIPPLE-DOCKER-HEALTHCHECK", file=rel, start=line, symbol="image",
            snippet=lines[line - 1].strip(), message="The image declares no HEALTHCHECK", sink_api="container-health",
            evidence=[EvidenceItem(kind="iac", file=rel, line=line, detail="No HEALTHCHECK instruction")],
        ))
    base = PurePosixPath(rel).parent
    for i, ln in instructions:
        if ln.upper().startswith("COPY ") and "--from" not in ln:
            parts = ln.split()[1:]
            for src in parts[:-1]:
                if src.startswith("--") or "*" in src:
                    continue
                candidate = (base / src).as_posix().lstrip("./") or "."
                exists = candidate == "." or any(f == candidate or f.startswith(candidate.rstrip("/") + "/") for f in index.files)
                if not exists:
                    f = make_finding(
                        family="container_build_break", rule_id="RIPPLE-DOCKER-COPY-MISSING", file=rel, start=i, symbol="image",
                        snippet=ln, message=f"COPY source `{src}` is not in the repository: the image build will fail", sink_api="build",
                        evidence=[EvidenceItem(kind="iac", file=rel, line=i, detail=f"`{src}` not found in the repository tree", code=ln)],
                        discriminator=src,
                    )
                    f.actionability.verdict = "likely_non_actionable"
                    f.actionability.reasons.append("Build observation, not a security vulnerability.")
                    f.disposition = "non_actionable"
                    out.append(f)
    return out


def _compose(index: RepoIndex, rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    in_ports = False
    for i, ln in enumerate(lines, 1):
        stripped = ln.strip()
        if stripped.startswith("ports:"):
            in_ports = True
            continue
        if in_ports and stripped.startswith("-"):
            value = stripped.lstrip("- ").strip("\"'")
            parts = value.split(":")
            if len(parts) == 2 or (len(parts) == 3 and parts[0] in {"0.0.0.0", ""}):
                out.append(make_finding(
                    family="compose_all_interfaces", rule_id="RIPPLE-COMPOSE-PORT", file=rel, start=i, symbol="ports", snippet=stripped,
                    message=f"Port mapping `{value}` publishes the service on every host interface", sink_api="port-publish",
                    discriminator=value,
                    evidence=[EvidenceItem(kind="iac", file=rel, line=i, detail="No host IP in the mapping, so Docker binds 0.0.0.0", code=stripped)],
                ))
        elif in_ports and stripped and not stripped.startswith("-"):
            in_ports = False
        if re.match(r"privileged:\s*true", stripped):
            out.append(make_finding(
                family="container_root", rule_id="RIPPLE-COMPOSE-PRIVILEGED", file=rel, start=i, symbol="privileged", snippet=stripped,
                message="Service runs privileged", sink_api="container-privileged",
                evidence=[EvidenceItem(kind="iac", file=rel, line=i, detail="privileged: true")],
            ))
    return out
