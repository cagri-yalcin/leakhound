"""Regression guard for scripts/benchmark.py.

The corpus is synthetic and written by the same hands as the rules, so a perfect
score is the ceiling of this corpus, not a claim about real repositories. What
the test protects is that a change to a rule never makes it worse.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from benchmark import run


def test_no_false_positives_and_no_misses_on_the_corpus() -> None:
    result = run(seeds=150)
    assert result["false_positives"] == 0, result["false_positive_examples"]
    assert result["false_negatives"] == 0, result["missed_by_rule"]
