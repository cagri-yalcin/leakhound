"""Output: human text, JSON and SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json
from collections import Counter

from leakhound import __version__
from leakhound.rules import RULES, Severity
from leakhound.scan import Finding, ScanStats

_COLOURS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
}
_RESET = "\033[0m"
_DIM = "\033[2m"

_SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning"}
_SARIF_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.0"}


def sort_key(finding: Finding) -> tuple[int, str, int]:
    return (-finding.severity.rank, finding.path, finding.line)


def render_text(
    findings: list[Finding], stats: ScanStats, *, colour: bool, suppressed: int, mode: str
) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if colour else text

    out: list[str] = []
    for f in sorted(findings, key=sort_key):
        where = f"{f.path}:{f.line}:{f.column}"
        out.append(
            f"{paint(_COLOURS[f.severity], f'{f.severity.value:<8}')} {f.rule_id}  {f.rule_name}"
        )
        out.append(f"         {where}  {f.masked}")
        if f.commit is not None:
            state = (
                "still in the working tree"
                if f.in_working_tree
                else "deleted from the code, still in history"
            )
            out.append(f"         first added in {f.commit} ({f.commit_date}) - {state}")
        out.append(paint(_DIM, f"         fix: {f.remediation}"))
        out.append("")
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s.value}" for s in Severity if counts[s]) or "no secrets"
    scope = {
        "tree": f"{stats.files} files, {stats.lines} lines",
        "history": f"{stats.lines} added lines across git history",
        "staged": f"{stats.lines} staged lines",
    }[mode]
    tail = f"{len(findings)} finding(s): {summary} - scanned {scope}"
    if suppressed:
        tail += f", {suppressed} suppressed by baseline"
    if stats.skipped:
        tail += " - skipped " + ", ".join(f"{n} {why}" for why, n in sorted(stats.skipped.items()))
    out.append(tail)
    return "\n".join(out) + "\n"


def render_json(findings: list[Finding], stats: ScanStats, *, suppressed: int, mode: str) -> str:
    return (
        json.dumps(
            {
                "tool": "leakhound",
                "version": __version__,
                "mode": mode,
                "summary": {
                    "findings": len(findings),
                    "by_severity": {
                        s.value: sum(1 for f in findings if f.severity is s) for s in Severity
                    },
                    "suppressed_by_baseline": suppressed,
                    "files": stats.files,
                    "lines": stats.lines,
                    "skipped": stats.skipped,
                },
                "findings": [f.to_dict() for f in sorted(findings, key=sort_key)],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )


def render_sarif(findings: list[Finding]) -> str:
    rules = [
        {
            "id": rule.id,
            "name": rule.name.title().replace(" ", ""),
            "shortDescription": {"text": rule.name},
            "help": {"text": rule.remediation},
            "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
            "properties": {
                "security-severity": _SARIF_SCORE[rule.severity],
                "tags": ["security", "secret"],
            },
        }
        for rule in RULES
    ]
    index = {rule.id: i for i, rule in enumerate(RULES)}
    results = []
    for f in sorted(findings, key=sort_key):
        message = f"{f.rule_name}: {f.masked}"
        if f.commit is not None:
            message += f" (first added in {f.commit})"
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": index[f.rule_id],
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": f.line, "startColumn": f.column},
                        }
                    }
                ],
                "partialFingerprints": {"leakhound/v1": f.fingerprint},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LeakHound",
                        "version": __version__,
                        "informationUri": "https://github.com/cagri-yalcin/leakhound",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"
