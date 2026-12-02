"""Recursive file scanning for sensitive-data patterns."""

import os

from .patterns import find_matches
from .filters import is_allowed, ext_allowed


def scan_file(path, allowlist=None):
    """Scan one file; return findings with file/line context."""
    findings = []
    try:
        with open(path, encoding="utf-8", errors="strict") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        return findings  # Binary or unreadable files are skipped.
    for match in find_matches(text):
        if allowlist and is_allowed(match["_raw"], allowlist):
            continue
        match = {k: v for k, v in match.items() if k != "_raw"}
        findings.append({"file": path, **match})
    return findings


def scan_path(path, allowlist=None, include_exts=None, exclude_exts=None):
    """Scan a file or walk a directory recursively, honoring filters."""
    findings = []
    if os.path.isfile(path):
        if ext_allowed(path, include_exts, exclude_exts):
            return scan_file(path, allowlist)
        return findings
    for root, _dirs, files in os.walk(path):
        for name in sorted(files):
            full = os.path.join(root, name)
            if not ext_allowed(full, include_exts, exclude_exts):
                continue
            findings.extend(scan_file(full, allowlist))
    return findings
