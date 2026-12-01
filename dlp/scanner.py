"""Recursive file scanning for sensitive-data patterns."""

import os

from .patterns import find_matches


def scan_file(path):
    """Scan one file; return findings with file/line context."""
    findings = []
    try:
        with open(path, encoding="utf-8", errors="strict") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        return findings  # Binary or unreadable files are skipped.
    for match in find_matches(text):
        findings.append({"file": path, **match})
    return findings


def scan_path(path):
    """Scan a file or walk a directory recursively."""
    findings = []
    if os.path.isfile(path):
        return scan_file(path)
    for root, _dirs, files in os.walk(path):
        for name in sorted(files):
            findings.extend(scan_file(os.path.join(root, name)))
    return findings
