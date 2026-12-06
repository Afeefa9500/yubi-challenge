"""PII detection and redaction. Overlaps are resolved by pattern priority."""
from __future__ import annotations
import re

# (kind, regex, group)  -- order = priority
_PATTERNS = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), 0),
    ("card", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), 0),
    ("aadhaar", re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b|\b\d{12}\b"), 0),
    ("pan", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), 0),
    ("account", re.compile(r"\baccount(?:\s+(?:number|no\.?))?\D{0,12}(\d{9,11})\b", re.I), 1),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), 0),
]


def find_pii(text: str) -> list[tuple[int, int, str]]:
    found: list[tuple[int, int, str]] = []
    for kind, rx, g in _PATTERNS:
        for m in rx.finditer(text):
            s, e = m.start(g), m.end(g)
            if any(s < fe and fs < e for fs, fe, _ in found):
                continue
            found.append((s, e, kind))
    return sorted(found)


def redact(text: str) -> str:
    out, last = [], 0
    for s, e, kind in find_pii(text):
        out.append(text[last:s])
        out.append(f"[REDACTED:{kind}]")
        last = e
    out.append(text[last:])
    return "".join(out)
