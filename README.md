<h1 align="center">🐾 LeakHound</h1>

<p align="center">
  <b>Find leaked credentials in your code, your git history and your next commit.</b><br>
  Masked output, SARIF for GitHub code scanning, a pre-commit hook. Zero dependencies.
</p>

<p align="center">
  <a href="https://github.com/cagri-yalcin/leakhound/actions/workflows/tests.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/leakhound/tests.yml?branch=main&label=tests&logo=github"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-success">
  <img alt="Output" src="https://img.shields.io/badge/output-text%20%7C%20JSON%20%7C%20SARIF-informational">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
</p>

<p align="center"><img src="docs/demo.png" alt="leakhound scan --history finding a Stripe key and a Slack webhook that were deleted from the code but are still in git history" width="860"></p>

---

A developer commits a Stripe key and a Slack webhook. A day later they notice, move both to environment variables and
delete them. The code is clean now:

```text
$ leakhound scan .
high     LH014  Password in connection URL
         deploy/docker-compose.yml:4:37  vg…(14 chars)
         fix: Change the database password and read the URL from the environment or a secret store.

1 finding(s): 1 high - scanned 4 files, 12 lines
```

The history is not:

```text
$ leakhound scan . --history
critical LH008  Stripe live secret key
         app/payments.py:3:19  sk_l…(32 chars)
         first added in 96b59861277e (2026-12-21T15:12:27+03:00) - deleted from the code, still in history
         fix: Revoke the key in the provider console first; deleting it from the code does not un-leak it.

high     LH007  Slack incoming webhook
         app/notify.py:3:12  https://hooks.slack.com/…(79 chars)
         first added in 96b59861277e (2026-12-21T15:12:27+03:00) - deleted from the code, still in history
         fix: Delete the webhook in Slack and create a new one; anyone with the URL can post to the channel.

high     LH014  Password in connection URL
         deploy/docker-compose.yml:4:37  vg…(14 chars)
         first added in cf393d7bb41e (2026-12-21T15:12:27+03:00) - still in the working tree
         fix: Change the database password and read the URL from the environment or a secret store.

3 finding(s): 1 critical, 2 high - scanned 16 added lines across git history
```

Anyone who can clone the repository can read both deleted keys. That is the case LeakHound is built around: every
history finding says whether the secret is **still in the code** or **only in history**, and the fix always starts
with revoking the key, because deleting it un-leaks nothing. The same repository's `.env.example`
(`postgres://user:password@localhost`, `sk_live_your-key-here`) produced no findings.

Reproduce it: `python scripts/demo.py` (the credentials are generated at runtime and were never valid).

## Why

| | |
|---|---|
| 🕰️ **History, not just HEAD** | `--history` reads every commit on every branch, reports each secret once at the commit that introduced it, and checks whether it is still in the working tree |
| 🙈 **Never prints a secret** | Output shows the first 4 characters and the length (for webhooks: the host). JSON, SARIF and baselines carry a SHA-256 fingerprint, never the value. A test asserts this for every rule and every format |
| 🛡️ **Pre-commit hook** | `--staged` scans only the lines the commit is about to add, so an old leak elsewhere does not block every commit |
| 📊 **GitHub code scanning** | `--format sarif` with `security-severity`, rule help and stable fingerprints; findings appear in the repository's Security tab |
| 🎯 **Few false positives by design** | Templates (`${X}`, `{{ x }}`, f-string slots), env lookups, identifiers, resource names, dummy values and low-entropy strings are filtered; provider rules match documented formats |
| 📦 **Zero dependencies** | Standard library only; `git` is needed for `--history` and `--staged` |

## Quick start

```bash
pip install git+https://github.com/cagri-yalcin/leakhound
leakhound scan .                       # working tree
leakhound scan . --history             # every commit on every branch
leakhound scan . --staged              # what you are about to commit
leakhound scan . -f sarif -o out.sarif # for GitHub code scanning
leakhound rules                        # list the rules
```

| Option | |
|---|---|
| `-f text\|json\|sarif` | output format (default `text`; colour only on a terminal, `NO_COLOR` respected) |
| `-o FILE` | write to a file |
| `--min-severity medium\|high\|critical` | hide lower severities |
| `--baseline FILE` | suppress findings you have accepted |

**Exit codes:** `0` nothing found, `1` findings, `2` error (bad config, not a git repository, missing path). A typo in
the config is an error, not a silently ignored key.

## Use it in your workflow

**pre-commit** (`.pre-commit-config.yaml`):

```yaml
repos:
  - repo: https://github.com/cagri-yalcin/leakhound
    rev: v0.1.0
    hooks:
      - id: leakhound
```

**GitHub Actions**, with results in the Security tab:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0            # full history
  - id: leakhound
    uses: cagri-yalcin/leakhound@v0.1.0
    with:
      history: "true"
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ${{ steps.leakhound.outputs.sarif-file }}
```

This repository runs exactly that on itself on every push (`dogfood` job) and fails if its own history ever contains
a finding.

**Existing project with known findings:** accept them once, then only new ones fail the build.

```bash
leakhound baseline . -o .leakhound-baseline.json
echo '{"baseline": ".leakhound-baseline.json", "ignore": ["tests/fixtures/*"]}' > .leakhound.json
```

A single line can be accepted with a `leakhound:allow` comment.

## Rules

| ID | Detects | Severity |
|---|---|---|
| LH001 | Private key (RSA, EC, DSA, OpenSSH, PGP) | critical |
| LH002 | AWS access key ID | high |
| LH003 | AWS secret access key (with entropy check) | critical |
| LH004 | GitHub token (classic and fine-grained) | critical |
| LH005 | GitLab personal access token | critical |
| LH006 | Slack token | high |
| LH007 | Slack incoming webhook | high |
| LH008 | Stripe live secret / restricted key (test keys are ignored) | critical |
| LH009 | Google API key | high |
| LH010 | OpenAI API key | critical |
| LH011 | Anthropic API key | critical |
| LH012 | Telegram bot token | high |
| LH013 | Discord webhook | high |
| LH014 | Password in a database / broker URL | high |
| LH015 | JSON Web Token | medium |
| LH099 | Generic `secret = "..."` assignment, entropy-gated | medium |

Each finding carries a remediation line specific to the credential type.

## Measured, honestly

`scripts/benchmark.py` builds a labelled corpus: every rule's fake secret embedded in a realistic line, for 1,000
random seeds (16,000 positives), against 40,000 negatives that trip naive scanners – commit hashes, SHA-256 checksums,
UUIDs, lockfile `integrity` strings, base64 images, Stripe *test* keys, env lookups, templates, resource names.

```text
$ python scripts/benchmark.py --seeds 1000
positives 16000, negatives 40000
precision 1.0000  recall 1.0000  (false positives 0, false negatives 0)
```

**Read this as a ceiling, not a claim about your repository.** The corpus and the rules were written by the same
author; real code contains shapes neither anticipated. What the benchmark is good for is catching regressions – and it
has already earned its place. Its first run found real bugs, each fixed and pinned by a test:

| Found by | Bug |
|---|---|
| benchmark | GitLab and Slack tokens ending in `-` were missed: a trailing `\b` needs a word character |
| benchmark | Database passwords made only of letters were dropped by the "looks like an identifier" filter, which must not apply inside a URL |
| benchmark | A quoted, letters-only random password was treated as code. A string literal is never a code expression |
| running LeakHound on itself | f-string slots such as `{db_pw}` were reported as secrets |
| a history test | Commit headers were lost: `str.splitlines()` also splits on `\x1e`, the record separator used to mark them |

Speed: the full history of a 16-commit, 27,000-added-line Python project scans in 0.7 s; its working tree in 0.25 s.

## How it works

```mermaid
flowchart LR
    T[working tree] --> L[line]
    H["git log -p --all"] -->|added lines + commit| L
    S["git diff --cached"] -->|added lines| L
    L --> K{keyword prefilter} --> R[rule regex] --> F{"placeholder,<br/>entropy,<br/>allow marker"} --> M[masked finding]
    M --> O[text / JSON / SARIF]
```

- **Keyword prefilter** before any regex, so most lines cost one substring test.
- **Entropy floor scales with length.** A 12-character string can carry at most log2(12) ≈ 3.6 bits per character, so
  a fixed bar of 4.0 would silently exempt every short password.
- **History mode** reads `git log -p --unified=0` once, tracks hunk headers for line numbers and keeps the first
  commit per (rule, file, secret).
- Skipped: `.git`, `node_modules`, virtualenvs, build output, binary files (NUL byte or extension), files over 2 MB,
  lines over 20,000 characters, symlinks (never followed). Every skip is counted in the summary.

## Limitations

- Pattern-based: a secret in a format no rule knows, with low entropy or without a telling variable name, is missed.
  The generic rule deliberately ignores letters-only lowercase values (`prod/db/credentials` is a name, not a secret),
  so a password like `correcthorsebattery` in a bare assignment is not reported.
- No live verification: LeakHound never sends a found key to its provider to test it. That would mean using a leaked
  credential, which is not this tool's call to make.
- `--history` sees what git sees: rewritten or garbage-collected commits, forks and CI logs are out of reach.

## Development

```bash
pip install -e ".[dev]"
pytest                       # 126 tests, 94 % line coverage
mypy && ruff check src tests scripts
python scripts/benchmark.py
python scripts/demo.py
```

CI runs the suite on Ubuntu, Windows and macOS with Python 3.10 and 3.13, plus types, lint, the benchmark and the
dogfood scan of this repository's own history.

The test suite contains no credential-shaped string: every fake key is assembled at runtime from a prefix and random
characters (`tests/fakes.py`), so the repository passes GitHub push protection and its own scan.

Built with an AI coding agent; every claim above is backed by a test or a command you can run.

## License

MIT
