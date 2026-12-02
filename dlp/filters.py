"""Allowlist and extension filters for DLP scans.

An allowlist file holds one regex per line (lines starting with '#'
are comments). A match whose raw value matches any allowlist pattern
is suppressed — useful for known test data and false positives.
"""

import re


def load_allowlist(path):
    """Load allowlist regexes from a file."""
    patterns = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(re.compile(line))
    return patterns


def is_allowed(value, allowlist):
    """True when a raw matched value matches any allowlist pattern."""
    return any(p.search(value) for p in allowlist)


def ext_allowed(path, include_exts, exclude_exts):
    """True when a file's extension passes the include/exclude filters."""
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    if include_exts and ext not in include_exts:
        return False
    if exclude_exts and ext in exclude_exts:
        return False
    return True
