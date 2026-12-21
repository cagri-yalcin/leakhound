"""Line-level detection: rules, entropy and the placeholder filter."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from leakhound.rules import RULES, Rule

#: Comment marker that suppresses findings on its line.
ALLOW_MARKER = "leakhound:allow"

_GENERIC_HINTS = ("secret", "pass", "pwd", "token", "key")

_PLACEHOLDER_WORDS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "your_",
    "your-",
    "yourpass",
    "insert",
    "replace",
    "redacted",
    "notreal",
    "not_real",
    "fake",
    "xxxx",
    "****",
    "todo",
    "secret123",
    "<",
    "${",
    "{{",
    "%(",
    "process.env",
    "os.environ",
    "getenv",
    "env(",
    "env[",
    "config.",
    "settings.",
    "vault:",
)

_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*(?:\(\))?$")
#: Lowercase words joined by separators: resource names and paths
#: ("prod/db/credentials", "user-cache.key"), not secrets.
_LOWER_NAME = re.compile(r"[a-z._/:-]+")
#: Interpolation slots: f-strings and str.format ``{db_pw}``, shell ``$DB_PW``,
#: printf ``%s``. Found by running LeakHound on its own test helpers.
_INTERPOLATION = re.compile(r"\{[^{}\s]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[sdr]")
#: Environment variable names: ``password_env = "DB_PASSWORD"``.
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")


def shannon_entropy(value: str) -> float:
    """Bits per character. Random base64 is ~6, English words are ~3 or less."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(n / length * math.log2(n / length) for n in counts.values())


def entropy_floor(value: str, configured: float) -> float:
    """Short strings cannot reach high entropy, so the bar scales with length.

    A 12-character string can carry at most log2(12) = 3.58 bits per character,
    so a fixed bar of 4.0 would silently exempt every short password.
    """
    return min(configured, 0.85 * math.log2(max(len(value), 2)))


#: Values people type into examples and local setups. Inside a connection URL
#: these are almost always documentation (``postgres://user:password@localhost``).
_DUMMY_VALUES = frozenset(
    {"password", "pass", "passwd", "secret", "admin", "root", "test", "postgres", "mysql",
     "user", "guest", "default", "demo", "local", "dev"}
)  # fmt: skip


def looks_like_placeholder(value: str, *, value_is_code: bool = True, quoted: bool = False) -> bool:
    """True for values that are clearly not a literal secret.

    Templates and references (``${X}``, ``os.environ[...]``), well-known filler
    (``changeme``), one-character runs, paths and URLs, and bare identifiers
    such as ``settings.API_KEY`` all fall here.
    """
    lowered = value.lower()
    if value.startswith(("/", "./", "../", "~/", "http://", "https://")):
        return True
    if any(word in lowered for word in _PLACEHOLDER_WORDS):
        return True
    if len(set(value)) <= 3:
        return True
    if _INTERPOLATION.fullmatch(value):
        return True
    if not value_is_code:
        return lowered in _DUMMY_VALUES
    if _LOWER_NAME.fullmatch(value) or _ENV_NAME.fullmatch(value):
        return True
    if quoted:
        # A string literal is never a code expression, so a letters-only random
        # value inside quotes stays a candidate.
        return False
    # `password = get_password()` or `token = settings.API_TOKEN`: code, not a value.
    return bool(_IDENTIFIER.match(value)) and not any(ch.isdigit() for ch in value)


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    """Stable id for baselines and SARIF. Never contains the secret itself."""
    digest = hashlib.sha256(f"{rule_id}\x00{path}\x00{secret}".encode()).hexdigest()
    return digest[:32]


def secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def mask(secret: str) -> str:
    """Enough to recognise the credential, never enough to use it."""
    if secret.startswith(("https://", "http://")):
        # For webhook URLs the host is what identifies the service; the path is
        # the credential.
        host_end = secret.find("/", secret.find("//") + 2)
        if host_end != -1:
            return f"{secret[: host_end + 1]}…({len(secret)} chars)"
    visible = 4 if len(secret) >= 16 else 2
    return f"{secret[:visible]}…({len(secret)} chars)"


@dataclass(frozen=True)
class Match:
    rule: Rule
    secret: str
    column: int


def scan_line(line: str) -> Iterator[Match]:
    """Every rule match on one line that survives the filters."""
    if ALLOW_MARKER in line:
        return
    lowered = line.lower()
    seen: set[str] = set()
    for rule in RULES:
        if rule.keywords is None:
            if not any(hint in lowered for hint in _GENERIC_HINTS):
                continue
        elif not any(keyword in line for keyword in rule.keywords):
            continue
        for found in rule.pattern.finditer(line):
            group = next((i for i, g in enumerate(found.groups(), start=1) if g), None)
            if group is None:
                continue
            secret = found.group(group)
            if secret in seen:
                # A provider rule already claimed this value; the generic rule
                # matching the same token would only be noise.
                continue
            start = found.start(group)
            quoted = start > 0 and line[start - 1] in "'\""
            if rule.check_placeholder and looks_like_placeholder(
                secret, value_is_code=rule.value_is_code, quoted=quoted
            ):
                continue
            if rule.min_entropy is not None and shannon_entropy(secret) < entropy_floor(
                secret, rule.min_entropy
            ):
                continue
            seen.add(secret)
            yield Match(rule, secret, found.start(group) + 1)
