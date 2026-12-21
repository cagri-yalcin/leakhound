# Changelog

## [0.1.0] - 2026-12-21

First release.

- 16 rules: private keys, AWS, GitHub, GitLab, Slack (token and webhook), Stripe live keys, Google, OpenAI,
  Anthropic, Telegram, Discord, passwords in connection URLs, JWTs, and an entropy-gated generic assignment rule
- Three modes: working tree, full git history (`--history`, first commit per secret, still-in-tree flag) and
  staged changes (`--staged`, for pre-commit)
- Text, JSON and SARIF 2.1.0 output; secrets are always masked, fingerprints are SHA-256
- Baselines, `.leakhound.json` config (strictly validated), `leakhound:allow` inline marker
- pre-commit hook and a composite GitHub Action
- Labelled synthetic benchmark (`scripts/benchmark.py`) and a reproducible demo (`scripts/demo.py`)
