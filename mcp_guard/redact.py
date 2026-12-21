"""Mask personal data in tool results before the model sees them (OWASP MCP10:2025)."""

from __future__ import annotations

import re

PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ssn": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "card": re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
    "phone": re.compile(r"(?<!\d)(?:\+1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"),
}


def _luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return 13 <= len(digits) <= 19 and total % 10 == 0


def redact_text(text: str, kinds: tuple[str, ...]) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}

    def replace(kind: str):
        def inner(match: re.Match[str]) -> str:
            if kind == "card" and not _luhn_ok(match.group(0)):
                return match.group(0)  # long ids that are not card numbers stay as they are
            counts[kind] = counts.get(kind, 0) + 1
            return f"[REDACTED:{kind}]"

        return inner

    # Cards first: a card number must not be half-eaten by the phone pattern.
    for kind in ("email", "card", "ssn", "phone"):
        if kind in kinds:
            text = PATTERNS[kind].sub(replace(kind), text)
    return text, counts


def redact_value(value: object, kinds: tuple[str, ...], counts: dict[str, int]) -> object:
    """Redact every string in a JSON value. Keys are left alone."""
    if not kinds:
        return value
    if isinstance(value, int) and not isinstance(value, bool) and "card" in kinds and _luhn_ok(str(abs(value))):
        counts["card"] = counts.get("card", 0) + 1   # a card number sent as a JSON number
        return "[REDACTED:card]"
    if isinstance(value, str):
        text, found = redact_text(value, kinds)
        for kind, n in found.items():
            counts[kind] = counts.get(kind, 0) + n
        return text
    if isinstance(value, list):
        return [redact_value(item, kinds, counts) for item in value]
    if isinstance(value, dict):
        return {key: redact_value(item, kinds, counts) for key, item in value.items()}
    return value
