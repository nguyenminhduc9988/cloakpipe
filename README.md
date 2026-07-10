# cloakpipe

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)

**Redact secrets & PII from text before it reaches an LLM API — and restore them in the response.**

Every prompt you send to a hosted LLM is text leaving your machine. Logs, stack traces, config snippets, and pasted code routinely carry AWS keys, tokens, emails, connection strings, and card numbers. cloakpipe swaps them for stable placeholders on the way out and swaps them back on the way in, so the provider never sees the real values but your workflow doesn't break.

```
"rotate AKIAIOSFODNN7EXAMPLE"  ──cloak──▶  "rotate ⟦AWS_KEY_1⟧"  ──▶  LLM
"⟦AWS_KEY_1⟧ has been rotated" ◀──────────  LLM reply
"AKIAIOSFODNN7EXAMPLE has been rotated"  ◀──uncloak──
```

- **Round-trip safe** — placeholders are restored even when the LLM repeats them in its answer.
- **Referentially consistent** — the same secret always maps to the same placeholder, so the model can still reason about it.
- **Zero dependencies** — one stdlib-only module, Python 3.9+.
- **16 built-in detectors** — AWS/GitHub/OpenAI/Slack/Google/Stripe keys, JWTs, private-key blocks, password assignments, URL credentials, emails, IPv4, phone numbers, Luhn-validated card numbers, high-entropy strings.
- **Low false-positive design** — Luhn check for cards, entropy threshold for random strings, loopback/doc IPs and bare git hashes skipped.

## Install

```bash
pip install cloakpipe
# or just vendor the single file:
curl -O https://raw.githubusercontent.com/nguyenminhduc9988/cloakpipe/main/cloakpipe.py
```

## Usage — library

```python
from cloakpipe import cloak, uncloak

text = "Deploy failed. Key AKIAIOSFODNN7EXAMPLE, contact ops@corp.io, db 10.0.3.7"

safe, mapping = cloak(text)
# safe    -> "Deploy failed. Key ⟦AWS_KEY_1⟧, contact ⟦EMAIL_1⟧, db ⟦IPV4_1⟧"
# mapping -> {"⟦AWS_KEY_1⟧": "AKIAIOSFODNN7EXAMPLE", ...}

reply = call_your_llm(safe)          # provider never sees the real values
print(uncloak(reply, mapping))       # placeholders restored in the answer
```

Add project-specific patterns per call:

```python
safe, mapping = cloak(text, extra_patterns={"TICKET": r"JIRA-\d+"})
```

Or scan without rewriting:

```python
from cloakpipe import scan
scan("password = 'hunter22x'")
# [{"kind": "PASSWORD_ASSIGNMENT", "value": "hunter22x", "start": 12, "end": 21}]
```

## Usage — CLI

```bash
# redact stdin, mapping saved next to you
cat incident.log | cloakpipe redact -m incident.map.json > incident.safe.log

# ... paste incident.safe.log into any LLM, save the reply ...

cat reply.txt | cloakpipe restore -m incident.map.json

# or just audit what would leak
cat prompt.txt | cloakpipe scan
```

## Detectors

| Kind | Example |
|---|---|
| `PRIVATE_KEY` | `-----BEGIN RSA PRIVATE KEY-----…` |
| `JWT` | `eyJhbGci…` (3-part) |
| `AWS_KEY` | `AKIA…` / `ASIA…` |
| `GITHUB_TOKEN` | `ghp_…`, `gho_…`, `ghs_…` |
| `OPENAI_KEY` | `sk-…`, `sk-proj-…` |
| `SLACK_TOKEN` | `xoxb-…` |
| `GOOGLE_KEY` | `AIza…` |
| `STRIPE_KEY` | `sk_live_…`, `rk_test_…` |
| `PASSWORD_ASSIGNMENT` | `password = '…'`, `api_key: …` (value only) |
| `URL_CREDENTIALS` | `postgres://user:pass@host` (user:pass only) |
| `EMAIL` | `a@b.io` |
| `CREDIT_CARD` | Luhn-validated 13–19 digits |
| `IPV4` | non-loopback, non-doc-range |
| `PHONE` | `+84 90 123 4567` |
| `HIGH_ENTROPY` | 32+ char random-looking strings |

Detection is regex + heuristics, not magic: it will not catch a secret that looks like prose, and no redactor should be your only control. Treat it as a seatbelt for prompts, not a DLP replacement.

## Tests

```bash
python -m unittest discover tests -v
```

## License

[MIT](LICENSE)
