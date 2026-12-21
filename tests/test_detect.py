from __future__ import annotations

import pytest

from leakhound.detect import (
    ALLOW_MARKER,
    entropy_floor,
    looks_like_placeholder,
    mask,
    scan_line,
    shannon_entropy,
)
from leakhound.rules import RULES, RULES_BY_ID
from tests.fakes import DECOYS, fake_secrets

FAKES = fake_secrets()


def test_every_rule_has_a_fake() -> None:
    assert set(FAKES) == set(RULES_BY_ID)


@pytest.mark.parametrize("rule_id", sorted(FAKES))
def test_each_rule_finds_its_secret(rule_id: str) -> None:
    line, secret = FAKES[rule_id]
    matches = list(scan_line(line))
    assert [m.rule.id for m in matches] == [rule_id], matches
    assert matches[0].secret == secret
    assert line[matches[0].column - 1 :].startswith(secret)


@pytest.mark.parametrize("seed", range(25))
def test_detection_holds_across_random_secrets(seed: int) -> None:
    for rule_id, (line, _secret) in fake_secrets(seed).items():
        assert [m.rule.id for m in scan_line(line)] == [rule_id], (seed, rule_id)


@pytest.mark.parametrize("line", DECOYS)
def test_decoys_are_not_findings(line: str) -> None:
    assert list(scan_line(line)) == []


def test_allow_marker_suppresses_the_line() -> None:
    line, _ = FAKES["LH004"]
    assert list(scan_line(f"{line}  # {ALLOW_MARKER}")) == []


def test_a_provider_match_is_not_reported_again_by_the_generic_rule() -> None:
    _, gh = FAKES["LH004"]
    matches = list(scan_line(f'api_token = "{gh}"'))
    assert [m.rule.id for m in matches] == ["LH004"]


def test_two_secrets_on_one_line_are_both_found() -> None:
    _, aws_id = FAKES["LH002"]
    _, google = FAKES["LH009"]
    ids = sorted(m.rule.id for m in scan_line(f"{aws_id} {google}"))
    assert ids == ["LH002", "LH009"]


def test_rule_ids_are_unique() -> None:
    assert len({r.id for r in RULES}) == len(RULES)


def test_entropy_of_random_text_is_high_and_of_words_low() -> None:
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("correcthorse") < 3.5
    _, secret = FAKES["LH099"]
    assert shannon_entropy(secret) > 4.0


def test_entropy_floor_scales_down_for_short_values() -> None:
    assert entropy_floor("x" * 12, 4.0) < 4.0
    assert entropy_floor("x" * 64, 4.0) == 4.0


@pytest.mark.parametrize(
    "value,expected",
    [
        ("changeme", True),
        ("${DB_PASSWORD}", True),
        ("settings.API_KEY", True),
        ("get_secret()", True),
        ("zzzzzzzzzzzz", True),
        ("Tr0ub4dor&3xQ", False),
        ("DKDsflRGVqoLQsOWBvFYVcaU", True),
        ("s3cr3t_v4lue_8812", False),
    ],
)
def test_placeholder_filter(value: str, expected: bool) -> None:
    assert looks_like_placeholder(value) is expected


def test_letters_only_value_counts_when_quoted_but_not_as_bare_code() -> None:
    value = "DKDsflRGVqoLQsOWBvFYVcaU"  # found by scripts/benchmark.py, seed 492
    assert looks_like_placeholder(value) is True
    assert looks_like_placeholder(value, quoted=True) is False
    assert [m.rule.id for m in scan_line(f'db_password = "{value}"')] == ["LH099"]


@pytest.mark.parametrize("rule_id", sorted(FAKES))
def test_mask_never_reveals_the_secret(rule_id: str) -> None:
    _, secret = FAKES[rule_id]
    masked = mask(secret)
    assert secret not in masked
    assert f"({len(secret)} chars)" in masked
    shown = masked.split("…")[0]
    assert len(shown) <= 4 or shown.endswith(".com/")
