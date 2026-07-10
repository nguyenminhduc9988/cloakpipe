"""cloakpipe — redact secrets & PII before text reaches an LLM, restore them after.

Zero dependencies, stdlib only.

    from cloakpipe import cloak, uncloak

    safe_text, mapping = cloak("email admin@corp.com, key sk-abc123...")
    reply = call_llm(safe_text)          # provider never sees the real values
    final = uncloak(reply, mapping)      # placeholders swapped back
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys

__version__ = "0.1.0"
__all__ = ["cloak", "uncloak", "scan", "DETECTORS", "__version__"]

# Ordered: most specific first so e.g. a JWT is not half-eaten by the
# generic token rule, and a private key block wins over everything inside it.
DETECTORS: list[tuple[str, re.Pattern]] = [
    ("PRIVATE_KEY", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.DOTALL)),
    ("JWT", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("STRIPE_KEY", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{20,}\b")),
    ("PASSWORD_ASSIGNMENT", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|auth[_-]?token|access[_-]?token)"
        r"\s*[:=]\s*['\"]?(?P<val>[^\s'\"]{6,})['\"]?")),
    ("URL_CREDENTIALS", re.compile(
        r"(?<=://)(?P<val>[^\s:/@]+:[^\s@/]+)(?=@)")),
    ("EMAIL", re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("IPV4", re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")),
    ("PHONE", re.compile(r"(?<![\d.\w])\+\d{1,3}[ -]?\d{2,4}(?:[ -]?\d{2,4}){2,3}\b")),
    ("HIGH_ENTROPY", re.compile(r"\b[A-Za-z0-9+/_=-]{32,}\b")),
]

_PLACEHOLDER = re.compile(r"⟦[A-Z0-9_]+_\d+⟧")


def _luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _entropy(s: str) -> float:
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())


def _accept(kind: str, value: str) -> bool:
    """Filter out matches that are almost certainly not sensitive."""
    if kind == "CREDIT_CARD":
        digits = re.sub(r"[ -]", "", value)
        return 13 <= len(digits) <= 19 and _luhn_ok(digits)
    if kind == "IPV4":
        return value not in {"0.0.0.0", "127.0.0.1", "255.255.255.255"} \
            and not value.startswith("192.0.2.")  # RFC 5737 doc range
    if kind == "HIGH_ENTROPY":
        # long random-looking strings only; skip hex hashes of prose words etc.
        return _entropy(value) >= 4.0 and not value.isdigit() \
            and not re.fullmatch(r"[a-f0-9]{32,40}", value)  # bare md5/sha1 hashes
    if kind == "PASSWORD_ASSIGNMENT":
        return value.lower() not in {"none", "null", "false", "true", "changeme"}
    return True


def scan(text: str, detectors: list[tuple[str, re.Pattern]] | None = None
         ) -> list[dict]:
    """Return findings without altering the text.

    Each finding: {"kind", "value", "start", "end"}. Overlapping matches are
    resolved in detector order (most specific rule wins).
    """
    taken: list[tuple[int, int]] = []
    findings: list[dict] = []
    for kind, pattern in (detectors if detectors is not None else DETECTORS):
        for m in pattern.finditer(text):
            start, end = m.span()
            value = m.group("val") if "val" in pattern.groupindex else m.group(0)
            if "val" in pattern.groupindex:
                start, end = m.span("val")
            if any(s < end and start < e for s, e in taken):
                continue
            if not _accept(kind, value):
                continue
            taken.append((start, end))
            findings.append({"kind": kind, "value": value,
                             "start": start, "end": end})
    findings.sort(key=lambda f: f["start"])
    return findings


def cloak(text: str, extra_patterns: dict[str, str] | None = None
          ) -> tuple[str, dict[str, str]]:
    """Replace every detected secret with a stable placeholder.

    Returns (redacted_text, mapping). Identical values share one placeholder,
    so the LLM still sees referential consistency. `extra_patterns` adds
    {KIND: regex} custom detectors for this call.
    """
    detectors = DETECTORS
    if extra_patterns:
        detectors = [(k, re.compile(p)) for k, p in extra_patterns.items()] + DETECTORS
    findings = scan(text, detectors)

    mapping: dict[str, str] = {}
    by_value: dict[str, str] = {}
    counters: dict[str, int] = {}
    out: list[str] = []
    cursor = 0
    for f in findings:
        placeholder = by_value.get(f["value"])
        if placeholder is None:
            counters[f["kind"]] = counters.get(f["kind"], 0) + 1
            placeholder = f"⟦{f['kind']}_{counters[f['kind']]}⟧"
            by_value[f["value"]] = placeholder
            mapping[placeholder] = f["value"]
        out.append(text[cursor:f["start"]])
        out.append(placeholder)
        cursor = f["end"]
    out.append(text[cursor:])
    return "".join(out), mapping


def uncloak(text: str, mapping: dict[str, str]) -> str:
    """Swap placeholders back to their original values."""
    return _PLACEHOLDER.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cloakpipe",
        description="Redact secrets/PII from stdin; restore them later.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_redact = sub.add_parser("redact", help="stdin -> redacted stdout")
    p_redact.add_argument("-m", "--mapping", default="cloakpipe.map.json",
                          help="where to write the placeholder mapping")

    p_restore = sub.add_parser("restore", help="redacted stdin -> original stdout")
    p_restore.add_argument("-m", "--mapping", default="cloakpipe.map.json")

    p_scan = sub.add_parser("scan", help="report findings as JSON, no rewrite")

    args = parser.parse_args(argv)
    text = sys.stdin.read()

    if args.cmd == "redact":
        redacted, mapping = cloak(text)
        with open(args.mapping, "w", encoding="utf-8") as fh:
            json.dump(mapping, fh, ensure_ascii=False, indent=2)
        sys.stdout.write(redacted)
    elif args.cmd == "restore":
        with open(args.mapping, encoding="utf-8") as fh:
            mapping = json.load(fh)
        sys.stdout.write(uncloak(text, mapping))
    else:
        json.dump(scan(text), sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
