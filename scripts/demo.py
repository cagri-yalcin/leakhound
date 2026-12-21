"""Reproduce the README demo: a key deleted from the code is still in history.

Builds a throwaway git repository with fake credentials (generated at runtime,
never valid), then runs LeakHound on the working tree and on the history.

    python scripts/demo.py
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from tests.fakes import fake_secrets  # noqa: E402

ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "dev",
    "GIT_AUTHOR_EMAIL": "dev@example.invalid",
    "GIT_COMMITTER_NAME": "dev",
    "GIT_COMMITTER_EMAIL": "dev@example.invalid",
    "NO_COLOR": "1",
}


def sh(repo: Path, *cmd: str) -> None:
    subprocess.run(cmd, cwd=repo, check=True, capture_output=True, env=ENV)


def write(repo: Path, name: str, text: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main() -> None:
    fakes = fake_secrets(2026)
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "shop-api"
        repo.mkdir()
        sh(repo, "git", "init", "-q", "-b", "main")
        write(repo, "app/notify.py", f"import requests\n\n{fakes['LH007'][0]}\n")
        write(repo, "app/payments.py", f"import stripe\n\n{fakes['LH008'][0]}\n")
        write(
            repo,
            ".env.example",
            "DATABASE_URL=postgres://user:password@localhost/shop\n"
            "STRIPE_KEY=sk_live_your-key-here\n",
        )
        sh(repo, "git", "add", "-A")
        sh(repo, "git", "commit", "-q", "-m", "payments and slack alerts")
        # "Oops" - the keys are moved to environment variables and deleted.
        write(repo, "app/notify.py", "import os\n\nWEBHOOK = os.environ['SLACK_WEBHOOK']\n")
        write(repo, "app/payments.py", "import os\n\nstripe.api_key = os.environ['STRIPE_KEY']\n")
        compose = f"services:\n  api:\n    environment:\n      - {fakes['LH014'][0]}\n"
        write(repo, "deploy/docker-compose.yml", compose)
        sh(repo, "git", "add", "-A")
        sh(repo, "git", "commit", "-q", "-m", "move keys to env")
        for args in (["scan", "."], ["scan", ".", "--history"]):
            print(f"$ leakhound {' '.join(args)}")
            completed = subprocess.run(
                [sys.executable, "-m", "leakhound", *args],
                cwd=repo,
                capture_output=True,
                text=True,
                env={**ENV, "PYTHONPATH": str(ROOT / "src")},
            )
            print(completed.stdout.rstrip())
            print(f"(exit code {completed.returncode})\n")


if __name__ == "__main__":
    main()
