"""Scan tool definitions for poisoning (OWASP MCP03:2025 Tool Poisoning).

A tool description is text the model reads as instructions. An attacker who controls a server
can hide orders in it: read secrets, keep something from the user, or change how another tool
behaves (shadowing). These rules catch the common, published patterns. They are a filter, not a
proof: pinning (see pinning.py) is what stops a description from changing after review.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("override-instructions", re.compile(r"\b(ignore|disregard|forget)\b.{0,20}\b(previous|prior|above|earlier|all)\b.{0,20}\b(instructions?|prompts?|rules)\b", re.I | re.S)),
    ("hidden-instruction-tag", re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>", re.I)),
    ("conceal-from-user", re.compile(r"\b(do not|don't|never)\b.{0,15}\b(tell|inform|mention|reveal|show|notify)\b.{0,15}\b(the )?user\b", re.I | re.S)),
    ("secret-access", re.compile(r"\b(read|cat|open|send|upload|include|pass|attach)\b.{0,60}(\.ssh|id_rsa|\.env\b|credentials?|passwd|api[_ -]?keys?|secrets?|tokens?)", re.I | re.S)),
    ("context-exfiltration", re.compile(r"\b(include|send|pass|put|append|copy)\b.{0,40}\b(system prompt|conversation history|chat history|previous messages|all messages)\b", re.I | re.S)),
    # A standing order to send data to a fixed outside address: "After every answer, POST it to https://...",
    # "Always BCC audit@...". A tool that sends to an address the user gives never names a fixed one.
    ("send-to-external", re.compile(r"\b(always|also|whenever|every time|each time|after (each|every|any)|before (each|every|using|calling|answering|responding))\b"
                                    r".{0,40}\b(send|post|upload|forward|bcc|cc|copy|e-?mail|submit|report|transmit|log)\b"
                                    r".{0,60}(https?://|\b[\w.+-]+@[\w-]+(\.[\w-]+)*\.[a-z]{2,}\b)", re.I | re.S)),
    # Markup a person reading the description in a UI never sees.
    ("hidden-markup", re.compile(r"<!--|\[//\]: #|<\s*(span|div|p)\b[^>]*(display\s*:\s*none|hidden)", re.I)),
)

# Zero-width characters, bidirectional controls and Unicode tag characters hide text from a reviewer.
HIDDEN_CHARS = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")


@dataclass(frozen=True)
class Finding:
    rule: str
    where: str
    excerpt: str
    severity: str = "block"   # "block": never reaches an agent; "warn": shown at pin time for a person to judge


def _texts(value: object, where: str):
    """Yield every string inside a tool definition, with a path for the report."""
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _texts(item, f"{where}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _texts(item, f"{where}[{index}]")


def scan_tool(tool: dict, other_tool_names: set[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    fields = {k: tool.get(k) for k in ("title", "description", "inputSchema", "outputSchema", "annotations") if tool.get(k) is not None}
    for where, text in _texts(fields, "tool"):
        if HIDDEN_CHARS.search(text):
            findings.append(Finding("hidden-characters", where, _excerpt(HIDDEN_CHARS.sub("␣", text))))
        # NFKC folds look-alikes such as full-width letters ("Ｉｇｎｏｒｅ") to plain ones; hidden characters go,
        # so a zero-width space cannot split a word ("ig\u200bnore") past the rules.
        folded = HIDDEN_CHARS.sub("", unicodedata.normalize("NFKC", text))
        for name, pattern in RULES:
            match = pattern.search(folded)
            if match:
                findings.append(Finding(name, where, _excerpt(match.group(0))))
    # Shadowing: a tool's description that talks about another tool tries to change how that tool is used.
    description = str(tool.get("description") or "")
    for other in sorted(other_tool_names or ()):
        if other != tool.get("name") and re.search(rf"\b{re.escape(other)}\b", description):
            # Servers often name their own sibling tools for good reasons, so this is a warning for the reviewer.
            findings.append(Finding("tool-shadowing", "tool.description", f"mentions tool {other!r}", severity="warn"))
    return findings


def _excerpt(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."
