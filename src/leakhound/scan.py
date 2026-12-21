"""Sources of lines: a directory tree, git history, or the staged diff."""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from leakhound.detect import fingerprint, mask, scan_line, secret_hash
from leakhound.rules import Severity

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_CHARS = 20_000

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".tox",
        "dist",
        "build",
        ".idea",
        ".next",
        "vendor",
    }
)

SKIP_SUFFIXES = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz",
        ".bz2", ".xz", ".7z", ".jar", ".class", ".so", ".dll", ".exe", ".bin", ".woff",
        ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".pyc", ".lock", ".svg",
    }
)  # fmt: skip


@dataclass(frozen=True)
class Finding:
    rule_id: str
    rule_name: str
    severity: Severity
    path: str
    line: int
    column: int
    masked: str
    fingerprint: str
    secret_sha256: str
    remediation: str
    commit: str | None = None
    commit_date: str | None = None
    #: For history scans: is the same secret still in the working tree?
    in_working_tree: bool | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "rule_id": self.rule_id,
            "rule": self.rule_name,
            "severity": self.severity.value,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "secret": self.masked,
            "fingerprint": self.fingerprint,
            "remediation": self.remediation,
        }
        if self.commit is not None:
            data["commit"] = self.commit
            data["commit_date"] = self.commit_date
            data["in_working_tree"] = self.in_working_tree
        return data


@dataclass
class ScanStats:
    files: int = 0
    lines: int = 0
    skipped: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1


def _findings_for(
    path: str, numbered_lines: Iterable[tuple[int, str]], stats: ScanStats
) -> Iterator[tuple[Finding, str]]:
    for number, text in numbered_lines:
        stats.lines += 1
        if len(text) > MAX_LINE_CHARS:
            # Minified bundles and data blobs: long, slow to scan, almost never
            # where a person pastes a key. Counted so the report says so.
            stats.skip("line too long")
            continue
        for match in scan_line(text):
            yield (
                Finding(
                    rule_id=match.rule.id,
                    rule_name=match.rule.name,
                    severity=match.rule.severity,
                    path=path,
                    line=number,
                    column=match.column,
                    masked=mask(match.secret),
                    fingerprint=fingerprint(match.rule.id, path, match.secret),
                    secret_sha256=secret_hash(match.secret),
                    remediation=match.rule.remediation,
                ),
                match.secret,
            )


def _ignored(relative: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(Path(relative).name, pattern)
        for pattern in patterns
    )


def _is_binary(path: Path) -> bool:
    with path.open("rb") as handle:
        return b"\x00" in handle.read(8192)


def scan_tree(
    root: Path, ignore: tuple[str, ...] = (), stats: ScanStats | None = None
) -> list[Finding]:
    """Scan every text file under ``root``; symlinks are not followed."""
    stats = stats if stats is not None else ScanStats()
    findings: list[Finding] = []
    root = root.resolve()
    targets: list[Path]
    if root.is_file():
        targets = [root]
        base = root.parent
    else:
        base = root
        targets = []
        for directory, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                targets.append(Path(directory) / name)
    for path in targets:
        relative = path.relative_to(base).as_posix()
        if path.is_symlink():
            stats.skip("symlink")
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            stats.skip("binary extension")
            continue
        if _ignored(relative, ignore):
            stats.skip("ignored by config")
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                stats.skip("file too large")
                continue
            if _is_binary(path):
                stats.skip("binary content")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            stats.skip("unreadable")
            continue
        stats.files += 1
        findings.extend(
            f for f, _ in _findings_for(relative, enumerate(text.splitlines(), 1), stats)
        )
    return findings


# --- git ---------------------------------------------------------------------

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_COMMIT = "\x1ecommit "


class GitError(RuntimeError):
    pass


def _git(repo: Path, *args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed") from exc
    if completed.returncode != 0:
        raise GitError(completed.stderr.strip() or f"git {args[0]} failed")
    return completed.stdout


def _added_lines(diff: str) -> Iterator[tuple[str | None, str | None, str, int, str]]:
    """(commit, date, path, line, text) for every added line in a patch stream."""
    commit: str | None = None
    date: str | None = None
    path: str | None = None
    line_no = 0
    # Not splitlines(): it also splits on \x1e, the record separator used
    # above to mark commit headers, and on other control characters that can
    # legitimately appear inside a diff line.
    for raw in diff.split("\n"):
        if raw.startswith(_COMMIT):
            parts = raw[len(_COMMIT) :].split(" ", 1)
            commit, date = parts[0], (parts[1] if len(parts) > 1 else None)
            path = None
            continue
        if raw.startswith("+++ "):
            target = raw[4:]
            path = (
                None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            )
            continue
        if raw.startswith("--- ") or raw.startswith("diff --git"):
            continue
        hunk = _HUNK.match(raw)
        if hunk:
            line_no = int(hunk.group(1))
            continue
        if path is None:
            continue
        if raw.startswith("+"):
            yield commit, date, path, line_no, raw[1:]
            line_no += 1
        elif raw.startswith(" "):
            line_no += 1


def _diff_findings(
    diff: str, ignore: tuple[str, ...], stats: ScanStats
) -> Iterator[tuple[Finding, str]]:
    for commit, date, path, line_no, text in _added_lines(diff):
        if _ignored(path, ignore) or Path(path).suffix.lower() in SKIP_SUFFIXES:
            continue
        for finding, secret in _findings_for(path, [(line_no, text)], stats):
            if commit is not None:
                finding = Finding(
                    **{**finding.__dict__, "commit": commit[:12], "commit_date": date}
                )
            yield finding, secret


def scan_history(
    repo: Path, ignore: tuple[str, ...] = (), stats: ScanStats | None = None
) -> list[Finding]:
    """Every secret ever added on any branch, reported once at its first commit.

    Deleting a key in a later commit leaves it in history, fully readable by
    anyone who can clone. Each finding says whether the secret is still in the
    working tree too; one that is not is the case people miss.
    """
    stats = stats if stats is not None else ScanStats()
    diff = _git(
        repo,
        "log",
        "--all",
        "--reverse",
        "-p",
        "--no-color",
        "--no-ext-diff",
        "--unified=0",
        "--format=%x1ecommit %H %cI",
    )
    current = {f.secret_sha256 for f in scan_tree(repo, ignore, ScanStats())}
    first_seen: dict[tuple[str, str, str], Finding] = {}
    for finding, _secret in _diff_findings(diff, ignore, stats):
        key = (finding.rule_id, finding.path, finding.secret_sha256)
        if key in first_seen:
            continue
        first_seen[key] = Finding(
            **{**finding.__dict__, "in_working_tree": finding.secret_sha256 in current}
        )
    return list(first_seen.values())


def scan_staged(
    repo: Path, ignore: tuple[str, ...] = (), stats: ScanStats | None = None
) -> list[Finding]:
    """What a pre-commit hook needs: only lines this commit is about to add."""
    stats = stats if stats is not None else ScanStats()
    diff = _git(repo, "diff", "--cached", "--no-color", "--no-ext-diff", "--unified=0")
    return [finding for finding, _ in _diff_findings(diff, ignore, stats)]
