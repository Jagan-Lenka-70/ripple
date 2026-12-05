"""Diff inputs: unified-diff parsing, patch application, git revisions.

All three accepted inputs normalise to (base tree, head tree, changed lines):
a repository + ``.patch``/PR diff text, or a git repository + ``base..head``.
The scanned repository is never modified: head trees are temporary copies.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path

from .index import SKIP_DIRS

HUNK_RX = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
MAX_PATCH_BYTES = 2_000_000


@dataclass
class Hunk:
    id: str
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    lines: list[tuple[str, str]] = field(default_factory=list)  # (" "|"+"|"-", text)

    def added_lines(self) -> list[int]:
        out, n = [], self.new_start
        for tag, _ in self.lines:
            if tag == "+":
                out.append(n)
            if tag in {" ", "+"}:
                n += 1
        return out

    def removed_lines(self) -> list[int]:
        out, n = [], self.old_start
        for tag, _ in self.lines:
            if tag == "-":
                out.append(n)
            if tag in {" ", "-"}:
                n += 1
        return out

    def text(self, tag: str) -> list[str]:
        return [t for g, t in self.lines if g == tag]


@dataclass
class FilePatch:
    old_path: str | None
    new_path: str | None
    hunks: list[Hunk] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""

    @property
    def is_new(self) -> bool:
        return self.old_path is None

    @property
    def is_deleted(self) -> bool:
        return self.new_path is None


@dataclass
class Diff:
    files: list[FilePatch]

    def added(self) -> dict[str, set[int]]:
        return {f.new_path: {ln for h in f.hunks for ln in h.added_lines()} for f in self.files if f.new_path}

    def removed(self) -> dict[str, set[int]]:
        return {f.old_path: {ln for h in f.hunks for ln in h.removed_lines()} for f in self.files if f.old_path}

    def hunk_at(self, path: str, line: int) -> Hunk | None:
        for f in self.files:
            if f.new_path == path:
                for h in f.hunks:
                    if line in h.added_lines() or h.new_start <= line < h.new_start + max(h.new_len, 1):
                        return h
        return None

    @property
    def changed_files(self) -> list[str]:
        return [f.path for f in self.files]


def _strip(path: str) -> str | None:
    path = path.strip().split("\t")[0]
    if path == "/dev/null":
        return None
    return path[2:] if path[:2] in {"a/", "b/"} else path


def parse_diff(text: str) -> Diff:
    """Parse a unified diff (git or plain). Raises ValueError on malformed input."""
    if len(text.encode()) > MAX_PATCH_BYTES:
        raise ValueError(f"patch larger than {MAX_PATCH_BYTES} bytes")
    files: list[FilePatch] = []
    current: FilePatch | None = None
    hunk: Hunk | None = None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            current = FilePatch(old_path=_strip(line[4:]), new_path=_strip(lines[i + 1][4:]))
            files.append(current)
            hunk = None
            i += 2
            continue
        m = HUNK_RX.match(line)
        if m and current is not None:
            hunk = Hunk(
                id=f"{current.path}#h{len(current.hunks) + 1}", old_start=int(m.group(1)), old_len=int(m.group(2) or 1),
                new_start=int(m.group(3)), new_len=int(m.group(4) or 1),
            )
            current.hunks.append(hunk)
        elif hunk is not None and line[:1] in {" ", "+", "-"} and not line.startswith(("+++ ", "--- ")):
            hunk.lines.append((line[0], line[1:]))
        elif hunk is not None and line == "":
            hunk.lines.append((" ", ""))
        i += 1
    if not files:
        raise ValueError("no file changes found in the diff")
    return Diff(files=files)


def copy_tree(src: Path, dest: Path) -> None:
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS), dirs_exist_ok=True)


def apply_diff(base: Path, diff: Diff, dest: Path) -> None:
    """Create the head tree in ``dest`` = ``base`` + ``diff`` (``base`` untouched)."""
    copy_tree(base, dest)
    for fp in diff.files:
        target = dest / fp.path
        if not target.resolve().is_relative_to(dest.resolve()):
            raise ValueError(f"patch path escapes the repository: {fp.path}")
        if fp.is_deleted:
            (dest / fp.old_path).unlink(missing_ok=True)  # type: ignore[operator]
            continue
        original = [] if fp.is_new else (dest / fp.old_path).read_text(encoding="utf-8").splitlines()  # type: ignore[operator]
        result = list(original)
        offset = 0
        for h in fp.hunks:
            old_block = [t for g, t in h.lines if g in {" ", "-"}]
            new_block = [t for g, t in h.lines if g in {" ", "+"}]
            start = h.old_start - 1 + offset if h.old_len else h.old_start + offset
            if old_block and result[start:start + len(old_block)] != old_block:
                start = _find(result, old_block)
                if start < 0:
                    raise ValueError(f"hunk {h.id} does not apply to {fp.path}")
            result[start:start + len(old_block)] = new_block
            offset += len(new_block) - len(old_block)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(result) + "\n", encoding="utf-8")


def _find(haystack: list[str], needle: list[str]) -> int:
    for i in range(len(haystack) - len(needle) + 1):
        if haystack[i:i + len(needle)] == needle:
            return i
    return -1


def materialize_git(repo: Path, rev: str, dest: Path) -> None:
    """Export ``rev`` of a git repository into ``dest`` (no checkout of the user's tree)."""
    if not re.fullmatch(r"[\w./^~@{}-]+", rev):
        raise ValueError(f"unsafe git revision: {rev!r}")
    data = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", rev], capture_output=True, check=True, timeout=120).stdout
    with tarfile.open(fileobj=BytesIO(data)) as tar:
        tar.extractall(dest, filter="data")


def git_diff(repo: Path, base: str, head: str) -> str:
    for rev in (base, head):
        if not re.fullmatch(r"[\w./^~@{}-]+", rev):
            raise ValueError(f"unsafe git revision: {rev!r}")
    return subprocess.run(["git", "-C", str(repo), "diff", "--no-color", base, head], capture_output=True, text=True, check=True, timeout=120).stdout


def workdir() -> Path:
    return Path(tempfile.mkdtemp(prefix="ripple-"))
