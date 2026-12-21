"""Detection rules.

Each rule is a regular expression with one capture group: the secret itself.
Provider rules match a format the provider documents or visibly uses (a fixed
prefix plus a fixed alphabet and length), so they need no entropy check. The
generic rule matches ``name = value`` assignments and has to earn every finding
with entropy and a placeholder filter, because most such assignments in real
code are not secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"

    @property
    def rank(self) -> int:
        return {"critical": 3, "high": 2, "medium": 1}[self.value]


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: Severity
    pattern: re.Pattern[str]
    #: Cheap substring test run before the regex; ``None`` means always run.
    keywords: tuple[str, ...] | None
    #: Minimum Shannon entropy of the captured value, or ``None`` for no check.
    min_entropy: float | None = None
    #: Whether the value must pass the placeholder filter.
    check_placeholder: bool = False
    #: Whether the captured value can be a code expression (``x = get_key()``).
    #: A password inside a URL is always literal, so identifier-shaped
    #: heuristics must not apply to it.
    value_is_code: bool = True
    remediation: str = "Rotate the credential, then remove it from the code and its history."


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


_ROTATE = (
    "Revoke the key in the provider console first; deleting it from the code does not un-leak it."
)

RULES: tuple[Rule, ...] = (
    Rule(
        "LH001",
        "Private key",
        Severity.CRITICAL,
        _r(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"),
        ("PRIVATE KEY",),
        remediation="Treat the key as compromised: generate a new key pair and remove the old public key everywhere it is trusted.",
    ),
    Rule(
        "LH002",
        "AWS access key ID",
        Severity.HIGH,
        _r(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b"),
        ("AKIA", "ASIA", "ABIA", "ACCA"),
        remediation=_ROTATE,
    ),
    Rule(
        "LH003",
        "AWS secret access key",
        Severity.CRITICAL,
        _r(
            r"(?i)aws[\w.-]{0,20}(?:secret|sk)[\w.-]{0,20}['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        ("aws", "AWS"),
        min_entropy=4.0,
        remediation=_ROTATE,
    ),
    Rule(
        "LH004",
        "GitHub token",
        Severity.CRITICAL,
        _r(r"\b((?:gh[pousr]_[A-Za-z0-9]{36,255})|(?:github_pat_[A-Za-z0-9_]{60,255}))\b"),
        ("gh", "github_pat_"),
        remediation=_ROTATE,
    ),
    Rule(
        "LH005",
        "GitLab personal access token",
        Severity.CRITICAL,
        _r(r"\b(glpat-[A-Za-z0-9_\-]{20,})(?![A-Za-z0-9_\-])"),
        ("glpat-",),
        remediation=_ROTATE,
    ),
    Rule(
        "LH006",
        "Slack token",
        Severity.HIGH,
        _r(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9-])"),
        ("xox",),
        remediation=_ROTATE,
    ),
    Rule(
        "LH007",
        "Slack incoming webhook",
        Severity.HIGH,
        _r(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})"),
        ("hooks.slack.com",),
        remediation="Delete the webhook in Slack and create a new one; anyone with the URL can post to the channel.",
    ),
    Rule(
        "LH008",
        "Stripe live secret key",
        Severity.CRITICAL,
        _r(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
        ("_live_",),
        remediation=_ROTATE,
    ),
    Rule(
        "LH009",
        "Google API key",
        Severity.HIGH,
        _r(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"),
        ("AIza",),
        remediation=_ROTATE,
    ),
    Rule(
        "LH010",
        "OpenAI API key",
        Severity.CRITICAL,
        _r(
            r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})(?![A-Za-z0-9_\-])"
        ),
        ("T3BlbkFJ",),
        remediation=_ROTATE,
    ),
    Rule(
        "LH011",
        "Anthropic API key",
        Severity.CRITICAL,
        _r(r"\b(sk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_\-]{80,})(?![A-Za-z0-9_\-])"),
        ("sk-ant-",),
        remediation=_ROTATE,
    ),
    Rule(
        "LH012",
        "Telegram bot token",
        Severity.HIGH,
        _r(r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])"),
        (":AA",),
        remediation="Revoke the token with @BotFather (/revoke); whoever holds it controls the bot.",
    ),
    Rule(
        "LH013",
        "Discord webhook",
        Severity.HIGH,
        _r(
            r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,})"
        ),
        ("discord",),
        remediation="Delete the webhook in the channel settings and create a new one.",
    ),
    Rule(
        "LH014",
        "Password in connection URL",
        Severity.HIGH,
        _r(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://[^:\s/@'\"]+:([^@\s/'\"]{3,})@"
        ),
        ("://",),
        check_placeholder=True,
        value_is_code=False,
        remediation="Change the database password and read the URL from the environment or a secret store.",
    ),
    Rule(
        "LH015",
        "JSON Web Token",
        Severity.MEDIUM,
        _r(
            r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})(?![A-Za-z0-9_\-])"
        ),
        ("eyJ",),
        remediation="If the token is still valid, revoke the session or rotate the signing key.",
    ),
    Rule(
        "LH099",
        "Generic secret assignment",
        Severity.MEDIUM,
        _r(
            r"(?i)\b[\w.-]*(?:secret|passw(?:or)?d|passwd|pwd|token|api[_-]?key|access[_-]?key|auth[_-]?key|private[_-]?key|client[_-]?secret)[\w.-]*"
            r"['\"]?\s*(?::=|=>|[:=])\s*(?:\"([^\"\n]{8,200})\"|'([^'\n]{8,200})'|([^\s'\"#;,()\[\]{}]{12,200}))"
        ),
        None,
        min_entropy=3.0,
        check_placeholder=True,
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}
