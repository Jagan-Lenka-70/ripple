"""Dependency checks outside PyPI: Maven, Gradle, npm, and a system package pinned in a build file."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ripple.engine import ScanOptions, diff_scan, full_scan

POM = """<project>
  <properties><log4j.version>{version}</log4j.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${{log4j.version}}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
    </dependency>
  </dependencies>
</project>
"""
JAVA = "package bank;\n\nimport org.apache.logging.log4j.LogManager;\n\npublic class Audit {\n    void record(String who) { LogManager.getLogger().info(who); }\n}\n"


def _deps(repo: Path) -> dict[str, object]:
    return {f.location.symbol: f for f in full_scan(repo, ScanOptions(use_bandit=False)).findings if f.rule_family == "vulnerable_dependency"}


@pytest.fixture()
def java_repo(tmp_path: Path) -> Path:
    (tmp_path / "pom.xml").write_text(POM.format(version="2.14.1"), encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Audit.java").write_text(JAVA, encoding="utf-8")
    return tmp_path


def test_log4shell_in_a_pom_is_critical_and_cites_its_use(java_repo: Path) -> None:
    result = full_scan(java_repo, ScanOptions(use_bandit=False))
    found = {f.location.symbol: f for f in result.findings if f.rule_family == "vulnerable_dependency"}
    log4j = found["org.apache.logging.log4j:log4j-core"]
    assert log4j.rule_id == "RIPPLE-SCA-CVE-2021-44228" and log4j.severity.level == "critical" and log4j.actionability.verdict == "actionable"
    assert any("Vulnerable symbol used: org.apache.logging.log4j in src/Audit.java" in e.detail for e in log4j.evidence)
    assert "2.17.1" in log4j.remediation.summary
    text4shell = found["org.apache.commons:commons-text"]                       # test scope: kept, not actionable
    assert text4shell.actionability.verdict == "likely_non_actionable"
    assert any("1 dependency with the version managed elsewhere" in s for s in result.coverage.skipped_files)
    assert result.coverage.not_analysed == {}                                    # the manifest and the Java source are both read


@pytest.mark.parametrize("version", ["2.17.1", "2.15.0", "2.12.2", "1.2.17"])
def test_fixed_backported_and_older_lines_are_not_reported(tmp_path: Path, version: str) -> None:
    (tmp_path / "pom.xml").write_text(POM.format(version=version), encoding="utf-8")
    assert "org.apache.logging.log4j:log4j-core" not in _deps(tmp_path)


def test_gradle_dependencies(tmp_path: Path) -> None:
    (tmp_path / "build.gradle").write_text(
        "dependencies {\n    implementation 'org.apache.commons:commons-text:1.9'\n    testImplementation(\"org.apache.logging.log4j:log4j-core:2.14.0\")\n}\n", encoding="utf-8")
    found = _deps(tmp_path)
    assert found["org.apache.commons:commons-text"].actionability.verdict == "actionable"
    assert found["org.apache.logging.log4j:log4j-core"].actionability.verdict == "likely_non_actionable"
    (tmp_path / "build.gradle").write_text("dependencies {\n    implementation 'org.apache.commons:commons-text:1.4'\n}\n", encoding="utf-8")
    assert not _deps(tmp_path)                                                   # 1.4 is older than the affected range


def test_npm_lock_file_is_the_inventory_and_a_bare_range_needs_context(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4.17.20"}, "devDependencies": {"minimist": "1.2.5"}}), encoding="utf-8")
    declared = _deps(tmp_path)
    assert declared["lodash"].actionability.verdict == "needs_context" and "lock file" in declared["lodash"].actionability.confirmation_question
    assert declared["minimist"].actionability.verdict == "likely_non_actionable"
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.20"}, "node_modules/minimist": {"version": "1.2.8", "dev": True}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    resolved = _deps(tmp_path)
    assert set(resolved) == {"lodash"} and resolved["lodash"].actionability.verdict == "actionable"
    assert resolved["lodash"].location.file == "package-lock.json"
    lock["packages"]["node_modules/lodash"]["version"] = "4.17.21"
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    assert not _deps(tmp_path)


def test_backdoored_xz_pinned_in_a_dockerfile(tmp_path: Path) -> None:
    docker = tmp_path / "Dockerfile"
    docker.write_text("FROM debian:sid\nRUN apt-get install -y xz-utils=5.6.1-1\nUSER app\nHEALTHCHECK CMD true\n", encoding="utf-8")
    xz = _deps(tmp_path)["xz"]
    assert xz.rule_id == "RIPPLE-SCA-CVE-2024-3094" and xz.severity.level == "critical" and xz.location.start_line == 2
    for safe in ("xz-utils=5.4.5-0.3", "liblzma5=5.6.1+really5.4.5-1", "xz-utils=5.6.2-1"):
        docker.write_text(f"FROM debian:sid\nRUN apt-get install -y {safe}\nUSER app\nHEALTHCHECK CMD true\n", encoding="utf-8")
        assert "xz" not in _deps(tmp_path), safe


def test_a_change_that_adds_log4shell_is_blocked(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(POM.format(version="2.17.1"), encoding="utf-8")
    patch = ("--- a/pom.xml\n+++ b/pom.xml\n@@ -1,5 +1,5 @@\n <project>\n-  <properties><log4j.version>2.17.1</log4j.version></properties>\n"
             "+  <properties><log4j.version>2.14.1</log4j.version></properties>\n   <dependencies>\n     <dependency>\n"
             "       <groupId>org.apache.logging.log4j</groupId>\n")
    result = diff_scan(tmp_path, patch_text=patch, opts=ScanOptions(use_bandit=False), patch_name="downgrade.patch")
    finding = next(f for f in result.findings if f.rule_id == "RIPPLE-SCA-CVE-2021-44228")
    assert finding.change_status.value in {"newly_introduced", "modified"} and result.gate.verdict == "BLOCK"
