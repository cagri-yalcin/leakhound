from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from leakhound.cli import main
from leakhound.scan import MAX_FILE_BYTES, ScanStats, scan_history, scan_staged, scan_tree
from tests.fakes import fake_secrets

FAKES = fake_secrets(1)
GH_LINE, GH = FAKES["LH004"]
HOOK_LINE, HOOK = FAKES["LH007"]
PG_LINE, PG_PW = FAKES["LH014"]


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        },
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    return tmp_path


def commit(repo: Path, files: dict[str, str], message: str) -> None:
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)


# --- tree ---------------------------------------------------------------------


def test_tree_reports_path_and_line(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "settings.py").write_text(f"DEBUG = False\n{GH_LINE}\n")
    (findings,) = scan_tree(tmp_path)
    assert (findings.path, findings.line, findings.rule_id) == ("app/settings.py", 2, "LH004")


def test_tree_skips_vendor_dirs_binaries_and_large_files(tmp_path: Path) -> None:
    for d in ("node_modules", ".git", ".venv"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "x.js").write_text(GH_LINE)
    (tmp_path / "blob.dat").write_bytes(b"\x00\x01" + GH_LINE.encode())
    (tmp_path / "image.png").write_text(GH_LINE)
    (tmp_path / "huge.txt").write_text(GH_LINE + "\n" + "a" * MAX_FILE_BYTES)
    stats = ScanStats()
    assert scan_tree(tmp_path, stats=stats) == []
    assert stats.skipped == {"binary content": 1, "binary extension": 1, "file too large": 1}


def test_tree_does_not_follow_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text(GH_LINE)
    root = tmp_path / "root"
    root.mkdir()
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
        (root / "file").symlink_to(outside / "secret.txt")
    except OSError:
        pytest.skip("symlinks not permitted here")
    assert scan_tree(root) == []


def test_ignore_globs_from_config(tmp_path: Path) -> None:
    (tmp_path / "tests" / "fixtures").mkdir(parents=True)
    (tmp_path / "tests" / "fixtures" / "keys.txt").write_text(GH_LINE)
    (tmp_path / "src.py").write_text(GH_LINE)
    findings = scan_tree(tmp_path, ignore=("tests/fixtures/*",))
    assert [f.path for f in findings] == ["src.py"]


def test_overlong_lines_are_counted_not_scanned(tmp_path: Path) -> None:
    (tmp_path / "bundle.min.js").write_text("x" * 30_000 + GH)
    stats = ScanStats()
    assert scan_tree(tmp_path, stats=stats) == []
    assert stats.skipped == {"line too long": 1}


def test_single_file_target(tmp_path: Path) -> None:
    target = tmp_path / ".env"
    target.write_text(PG_LINE)
    (finding,) = scan_tree(target)
    assert finding.path == ".env" and finding.rule_id == "LH014"


# --- history ------------------------------------------------------------------


def test_secret_deleted_from_code_is_still_found_in_history(repo: Path) -> None:
    commit(repo, {"config.py": f"{HOOK_LINE}\n"}, "add webhook")
    commit(repo, {"config.py": "WEBHOOK = os.environ['WEBHOOK']\n"}, "move to env")
    assert scan_tree(repo) == []
    (finding,) = scan_history(repo)
    assert finding.rule_id == "LH007"
    assert finding.in_working_tree is False
    assert finding.commit is not None and len(finding.commit) == 12


def test_history_reports_each_secret_once_at_its_first_commit(repo: Path) -> None:
    commit(repo, {"a.py": f"{GH_LINE}\n"}, "first")
    commit(repo, {"a.py": f"# moved\n{GH_LINE}\n"}, "second")
    commit(repo, {"b.py": "x = 1\n"}, "third")
    (finding,) = scan_history(repo)
    assert finding.line == 1
    assert finding.in_working_tree is True


def test_history_covers_other_branches(repo: Path) -> None:
    commit(repo, {"readme.md": "hi\n"}, "init")
    git(repo, "checkout", "-q", "-b", "feature")
    commit(repo, {"deploy.sh": f"export {PG_LINE}\n"}, "wip")
    git(repo, "checkout", "-q", "main")
    (finding,) = scan_history(repo)
    assert finding.path == "deploy.sh"


def test_history_line_numbers_follow_hunks(repo: Path) -> None:
    commit(repo, {"a.py": "".join(f"line{i}\n" for i in range(1, 11))}, "init")
    lines = [f"line{i}\n" for i in range(1, 11)]
    lines.insert(6, GH_LINE + "\n")
    commit(repo, {"a.py": "".join(lines)}, "insert")
    (finding,) = scan_history(repo)
    assert finding.line == 7


def test_history_outside_a_repo_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["scan", str(tmp_path), "--history"]) == 2
    assert "leakhound: error" in capsys.readouterr().err


# --- staged -------------------------------------------------------------------


def test_staged_sees_only_what_is_about_to_be_committed(repo: Path) -> None:
    commit(repo, {"old.py": f"{GH_LINE}\n"}, "old leak, already committed")
    (repo / "new.py").write_text(f"{HOOK_LINE}\n")
    (repo / "unstaged.py").write_text(f"{PG_LINE}\n")
    git(repo, "add", "new.py")
    findings = scan_staged(repo)
    assert [(f.path, f.rule_id) for f in findings] == [("new.py", "LH007")]


# --- CLI, output, baseline ------------------------------------------------------


def test_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert main(["scan", str(tmp_path)]) == 0
    (tmp_path / "bad.py").write_text(GH_LINE)
    assert main(["scan", str(tmp_path)]) == 1
    assert main(["scan", str(tmp_path / "missing")]) == 2
    capsys.readouterr()


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_no_output_format_contains_a_secret(
    tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    for i, (line, _) in enumerate(FAKES.values()):
        (tmp_path / f"f{i}.txt").write_text(line + "\n")
    assert main(["scan", str(tmp_path), "-f", fmt]) == 1
    out = capsys.readouterr().out
    assert out.count("LH0") >= len(FAKES) - 1
    for rule_id, (_, secret) in FAKES.items():
        if rule_id == "LH001":
            continue  # the PEM header is the match; it is not itself secret
        assert secret not in out, rule_id


def test_sarif_is_well_formed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.py").write_text(f"x = 1\n{GH_LINE}\n")
    main(["scan", str(tmp_path), "-f", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    (result,) = run["results"]
    assert rules[result["ruleIndex"]]["id"] == result["ruleId"] == "LH004"
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 2
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a.py"
    assert "leakhound/v1" in result["partialFingerprints"]
    assert all("security-severity" in r["properties"] for r in rules)


def test_json_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.py").write_text(f"{GH_LINE}\n{HOOK_LINE}\n")
    main(["scan", str(tmp_path), "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["findings"] == 2
    assert data["summary"]["by_severity"] == {"critical": 1, "high": 1, "medium": 0}
    assert data["findings"][0]["severity"] == "critical"


def test_min_severity_filter(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.txt").write_text(FAKES["LH015"][0])
    assert main(["scan", str(tmp_path), "--min-severity", "high"]) == 0
    capsys.readouterr()


def test_baseline_suppresses_accepted_findings_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "a.py").write_text(GH_LINE)
    baseline = tmp_path / "baseline.json"
    assert main(["baseline", str(tmp_path), "-o", str(baseline)]) == 0
    content = baseline.read_text()
    assert GH not in content
    assert main(["scan", str(tmp_path), "--baseline", str(baseline)]) == 0
    (tmp_path / "b.py").write_text(HOOK_LINE)
    assert main(["scan", str(tmp_path), "--baseline", str(baseline)]) == 1
    out = capsys.readouterr().out
    assert "1 suppressed by baseline" in out and "LH007" in out


def test_config_file_ignore_and_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "k.txt").write_text(GH_LINE)
    (tmp_path / ".leakhound.json").write_text(json.dumps({"ignore": ["fixtures/*"]}))
    assert main(["scan", str(tmp_path)]) == 0
    capsys.readouterr()


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", json.dumps({"ignore": "x"}), json.dumps({"typo": []})],
)
def test_bad_config_is_an_error_not_silently_ignored(
    tmp_path: Path, content: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".leakhound.json").write_text(content)
    assert main(["scan", str(tmp_path)]) == 2
    capsys.readouterr()


def test_history_mode_from_cli(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    commit(repo, {"c.py": f"{HOOK_LINE}\n"}, "leak")
    commit(repo, {"c.py": "\n"}, "remove")
    assert main(["scan", str(repo), "--history"]) == 1
    out = capsys.readouterr().out
    assert "deleted from the code, still in history" in out
