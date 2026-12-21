"""Precision and recall on a labelled synthetic corpus.

Positives: every rule's fake secret, embedded in a realistic line, for many
random seeds. Negatives: lines that trip naive scanners in real code (hashes,
UUIDs, lockfile integrity strings, env lookups, templates, resource names, test
keys) plus the decoy list. Nothing here is a real credential.

    python scripts/benchmark.py            # table
    python scripts/benchmark.py --json     # machine-readable
"""

from __future__ import annotations

import argparse
import json
import random
import string
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from leakhound.detect import scan_line
from tests.fakes import DECOYS, fake_secrets

HEX = "0123456789abcdef"


def _negatives(rng: random.Random) -> list[str]:
    hexs = "".join(rng.choice(HEX) for _ in range(40))
    sha256 = "".join(rng.choice(HEX) for _ in range(64))
    b64 = "".join(rng.choice(string.ascii_letters + string.digits + "+/") for _ in range(86))
    uuid = "-".join("".join(rng.choice(HEX) for _ in range(n)) for n in (8, 4, 4, 4, 12))
    return [
        f'"integrity": "sha512-{b64}=="',
        f'commit = "{hexs}"',
        f"checksum: {sha256}",
        f'request_id = "{uuid}"',
        "session_token_ttl = 3600",
        "PASSWORD_MIN_LENGTH = 12",
        "csrf_token = generate_csrf_token()",
        "token = jwt.encode(payload, key)",
        'api_key = request.headers.get("X-Api-Key")',
        'secret_name = "prod/db/credentials"',
        'password_env = "DB_PASSWORD"',
        'access_key_header = "x-access-key"',
        f'<img src="data:image/png;base64,{b64}">',
        "export API_TOKEN=$(vault kv get -field=token secret/app)",
        'stripe_test = "sk_test_'
        + "".join(rng.choice(string.ascii_letters) for _ in range(24))
        + '"',
        "if password == confirm_password:",
        "def rotate_secret(secret_id: str) -> None:",
        f"# see https://example.com/docs/{hexs}",
    ]


def run(seeds: int = 200) -> dict[str, object]:
    tp: dict[str, int] = defaultdict(int)
    fn: dict[str, int] = defaultdict(int)
    fp_lines: list[str] = []
    negatives_total = 0
    for seed in range(seeds):
        for rule_id, (line, secret) in fake_secrets(seed).items():
            hits = [m for m in scan_line(line) if m.secret == secret and m.rule.id == rule_id]
            (tp if hits else fn)[rule_id] += 1
        rng = random.Random(10_000 + seed)
        for line in [*_negatives(rng), *DECOYS]:
            negatives_total += 1
            if list(scan_line(line)):
                fp_lines.append(line)
    true_pos = sum(tp.values())
    false_neg = sum(fn.values())
    false_pos = len(fp_lines)
    precision = true_pos / (true_pos + false_pos) if true_pos + false_pos else 1.0
    recall = true_pos / (true_pos + false_neg) if true_pos + false_neg else 1.0
    return {
        "positives": true_pos + false_neg,
        "negatives": negatives_total,
        "true_positives": true_pos,
        "false_negatives": false_neg,
        "false_positives": false_pos,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "missed_by_rule": dict(fn),
        "false_positive_examples": sorted(set(fp_lines))[:10],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=200)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = run(args.seeds)
    if args.json:
        print(json.dumps(result, indent=2))
        return
    print(f"positives {result['positives']}, negatives {result['negatives']}")
    print(
        f"precision {result['precision']:.4f}  recall {result['recall']:.4f}  "
        f"(false positives {result['false_positives']}, "
        f"false negatives {result['false_negatives']})"
    )
    for example in result["false_positive_examples"]:  # type: ignore[union-attr]
        print(f"  FP: {example}")


if __name__ == "__main__":
    main()
