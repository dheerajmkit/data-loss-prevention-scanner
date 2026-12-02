"""Sensitive-data patterns with masking and validation."""

import re

PATTERNS = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "HIGH", None),
    ("credit_card",
     re.compile(r"\b(?:\d[ -]?){13,19}\b"), "HIGH", "luhn"),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "HIGH", None),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
     "MEDIUM", None),
    ("generic_secret",
     re.compile(r"(?i)\b(api[_-]?key|secret|password)\s*[:=]\s*['\"]?"
                r"\S{8,}"), "MEDIUM", None),
    ("email",
     re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     "LOW", None),
]


def luhn_valid(number):
    """Validate a digit string with the Luhn checksum."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def mask(value):
    """Mask a matched value, keeping only the last 4 characters."""
    value = str(value)
    if len(value) <= 4:
        return "*" * len(value)
    return "*" * (len(value) - 4) + value[-4:]


def find_matches(text):
    """Return matches in one text blob.

    Each match has pattern, severity, value (masked for display), line,
    and _raw (the unmasked value, for allowlist checks only — callers
    must strip it before reporting).
    """
    matches = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for name, regex, severity, validator in PATTERNS:
            for hit in regex.finditer(line):
                value = hit.group(0)
                if validator == "luhn" and not luhn_valid(value):
                    continue
                matches.append({
                    "pattern": name, "severity": severity,
                    "value": mask(value), "line": line_no, "_raw": value,
                })
    return matches
