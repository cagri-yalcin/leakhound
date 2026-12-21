"""Command line: ``leakhound scan``, ``leakhound baseline``, ``leakhound rules``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from leakhound import __version__
from leakhound.report import render_json, render_sarif, render_text
from leakhound.rules import RULES, Severity
from leakhound.scan import Finding, GitError, ScanStats, scan_history, scan_staged, scan_tree

CONFIG_NAME = ".leakhound.json"
EXIT_CLEAN, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


class ConfigError(ValueError):
    pass


def load_config(root: Path) -> dict[str, object]:
    base = root if root.is_dir() else root.parent
    path = base / CONFIG_NAME
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a JSON object")
    unknown = set(data) - {"ignore", "baseline"}
    if unknown:
        raise ConfigError(f"{path}: unknown key(s) {sorted(unknown)}")
    ignore = data.get("ignore", [])
    if not isinstance(ignore, list) or not all(isinstance(p, str) for p in ignore):
        raise ConfigError(f"{path}: 'ignore' must be a list of glob strings")
    return data


def load_baseline(path: Path) -> set[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"baseline {path}: {exc}") from exc
    prints = data.get("fingerprints") if isinstance(data, dict) else None
    if not isinstance(prints, list):
        raise ConfigError(f'baseline {path}: expected {{"fingerprints": [...]}}')
    return {str(p) for p in prints}


def _run_scan(args: argparse.Namespace) -> tuple[list[Finding], ScanStats, str, Path]:
    root = Path(args.path)
    if not root.exists():
        raise ConfigError(f"{root} does not exist")
    config = load_config(root)
    raw_ignore = config.get("ignore", [])
    ignore: tuple[str, ...] = tuple(raw_ignore) if isinstance(raw_ignore, list) else ()
    stats = ScanStats()
    if args.history:
        mode, findings = "history", scan_history(root, ignore, stats)
    elif args.staged:
        mode, findings = "staged", scan_staged(root, ignore, stats)
    else:
        mode, findings = "tree", scan_tree(root, ignore, stats)
    floor = Severity(args.min_severity).rank
    findings = [f for f in findings if f.severity.rank >= floor]
    base = root if root.is_dir() else root.parent
    baseline_arg = getattr(args, "baseline", None) or config.get("baseline")
    return findings, stats, mode, (base / str(baseline_arg)) if baseline_arg else Path()


def cmd_scan(args: argparse.Namespace) -> int:
    findings, stats, mode, baseline_path = _run_scan(args)
    suppressed = 0
    if baseline_path != Path():
        known = load_baseline(baseline_path)
        kept = [f for f in findings if f.fingerprint not in known]
        suppressed = len(findings) - len(kept)
        findings = kept
    if args.format == "json":
        output = render_json(findings, stats, suppressed=suppressed, mode=mode)
    elif args.format == "sarif":
        output = render_sarif(findings)
    else:
        colour = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        output = render_text(findings, stats, colour=colour, suppressed=suppressed, mode=mode)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return EXIT_FOUND if findings else EXIT_CLEAN


def cmd_baseline(args: argparse.Namespace) -> int:
    args.baseline = None
    findings, _stats, _mode, _ = _run_scan(args)
    payload = {
        "version": 1,
        "note": (
            "Fingerprints of accepted findings. Contains no secrets; "
            "regenerate with `leakhound baseline`."
        ),
        "fingerprints": sorted({f.fingerprint for f in findings}),
    }
    text = json.dumps(payload, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return EXIT_CLEAN


def cmd_rules(_args: argparse.Namespace) -> int:
    for rule in RULES:
        print(f"{rule.id}  {rule.severity.value:<8}  {rule.name}")
    return EXIT_CLEAN


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakhound",
        description="Find leaked credentials in a directory, its git history or a staged commit.",
    )
    parser.add_argument("--version", action="version", version=f"leakhound {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("path", nargs="?", default=".", help="directory, file or git repository")
        where = p.add_mutually_exclusive_group()
        where.add_argument(
            "--history", action="store_true", help="scan every commit on every branch"
        )
        where.add_argument(
            "--staged", action="store_true", help="scan only staged changes (pre-commit)"
        )
        p.add_argument("--min-severity", choices=[s.value for s in Severity], default="medium")
        p.add_argument("-o", "--output", help="write to a file instead of stdout")

    scan = sub.add_parser("scan", help="scan and report; exit code 1 if anything is found")
    common(scan)
    scan.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--baseline", help="JSON file of accepted fingerprints to suppress")
    scan.set_defaults(func=cmd_scan)

    baseline = sub.add_parser("baseline", help="write current findings as an accepted baseline")
    common(baseline)
    baseline.set_defaults(func=cmd_baseline)

    rules = sub.add_parser("rules", help="list detection rules")
    rules.set_defaults(func=cmd_rules)
    return parser


def main(argv: list[str] | None = None) -> int:
    # A Windows console may use a legacy code page; an unencodable character in
    # a file path must not turn a finding into a crash.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ConfigError, GitError) as exc:
        print(f"leakhound: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
