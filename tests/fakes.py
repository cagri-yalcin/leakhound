"""Fake credentials, built at runtime.

The repository contains no string that looks like a real credential: every
token below is assembled from a prefix and random characters when the tests
run. That keeps GitHub push protection and other scanners quiet, and it means
nothing here was ever a working key.
"""

from __future__ import annotations

import random
import string

UPPER32 = string.ascii_uppercase + "234567"
ALNUM = string.ascii_letters + string.digits
URLSAFE = ALNUM + "-_"
B64 = ALNUM + "/+"


def _pick(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def fake_secrets(seed: int = 0) -> dict[str, tuple[str, str]]:
    """rule id -> (line of code containing the secret, the secret itself)."""
    rng = random.Random(seed)
    pk_header = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    aws_id = "AK" + "IA" + _pick(rng, UPPER32, 16)
    aws_secret = _pick(rng, B64, 40)
    gh = "gh" + "p_" + _pick(rng, ALNUM, 36)
    gl = "gl" + "pat-" + _pick(rng, URLSAFE, 20)
    slack = "xo" + "xb-" + _pick(rng, string.digits, 12) + "-" + _pick(rng, ALNUM, 24)
    hook = (
        "https://hooks." + "slack.com/services/T"
        + _pick(rng, UPPER32, 9) + "/B" + _pick(rng, UPPER32, 9) + "/" + _pick(rng, ALNUM, 24)
    )  # fmt: skip
    stripe = "sk" + "_live_" + _pick(rng, ALNUM, 24)
    google = "AI" + "za" + _pick(rng, URLSAFE, 35)
    openai = "sk-" + "proj-" + _pick(rng, URLSAFE, 24) + "T3Blbk" + "FJ" + _pick(rng, URLSAFE, 24)
    anthropic = "sk-" + "ant-api03-" + _pick(rng, URLSAFE, 93)
    telegram = _pick(rng, string.digits, 10) + ":" + "AA" + _pick(rng, URLSAFE, 33)
    discord = (
        "https://discord" + ".com/api/webhooks/"
        + _pick(rng, string.digits, 18) + "/" + _pick(rng, URLSAFE, 68)
    )  # fmt: skip
    db_pw = _pick(rng, ALNUM, 14)
    jwt = (
        "ey"
        + "J"
        + _pick(rng, URLSAFE, 30)
        + ".ey"
        + "J"
        + _pick(rng, URLSAFE, 40)
        + "."
        + _pick(rng, URLSAFE, 43)
    )
    generic = _pick(rng, ALNUM + "!@#%^&*", 24)
    return {
        "LH001": (pk_header, pk_header),
        "LH002": (f'AWS_ACCESS_KEY_ID = "{aws_id}"', aws_id),
        "LH003": (f"aws_secret_access_key = {aws_secret}", aws_secret),
        "LH004": (f'token: "{gh}"', gh),
        "LH005": (f"GITLAB={gl}", gl),
        "LH006": (f"slack_client = WebClient('{slack}')", slack),
        "LH007": (f"WEBHOOK = '{hook}'", hook),
        "LH008": (f"stripe.api_key = '{stripe}'", stripe),
        "LH009": (f'const maps = "{google}";', google),
        "LH010": (f"client = OpenAI(api_key='{openai}')", openai),
        "LH011": (f"ANTHROPIC = '{anthropic}'", anthropic),
        "LH012": (f"bot = Bot('{telegram}')", telegram),
        "LH013": (f"url = '{discord}'", discord),
        "LH014": (f"DATABASE_URL=postgres://app:{db_pw}@db.internal:5432/app", db_pw),
        "LH015": (f"Authorization: Bearer {jwt}", jwt),
        "LH099": (f'db_password = "{generic}"', generic),
    }


#: Lines that look like secrets to a naive scanner and are not.
DECOYS: tuple[str, ...] = (
    'password = "changeme"',
    'API_KEY = "your-api-key-here"',
    "token = os.environ['GITHUB_TOKEN']",
    "password = get_password_from_vault()",
    'secret_key = "${SECRET_KEY}"',
    "api_key: {{ .Values.apiKey }}",
    'password: "<your password>"',
    "DATABASE_URL=postgres://user:password@localhost/db",
    "DATABASE_URL=postgres://user:${DB_PASSWORD}@localhost/db",
    'client_secret = "xxxxxxxxxxxxxxxxxxxx"',
    "access_key = settings.ACCESS_KEY",
    'token_type = "bearer_refresh"',
    "password_reset_url = '/accounts/password/reset/'",
    'sha = "3f786850e387550fdab836ed7e6dc881de23001b"',
    'id = "123e4567-e89b-12d3-a456-426614174000"',
    'AWS_ACCESS_KEY_ID = "AKIA-EXAMPLE"',
    "github token is read from GH_TOKEN",
    'stripe_key = "sk_test_1234"',
    "secret = None",
    "password = ''",
    'auth_key = "aaaaaaaaaaaaaaaaaaaaaaaa"',
    "pwd = request.form['password']",
    'line = f"aws_secret_access_key = {aws_secret}"',
    'url = f"postgres://app:{db_pw}@db/app"',
    "PGURL=postgres://app:$PGPASS@db/app",
    'token = "%s"',
)
