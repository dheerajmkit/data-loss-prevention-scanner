#!/usr/bin/env python3
"""Scan files and directories for sensitive data patterns.

Usage:
    python3 run.py <path> [more ...] [--json]

Exit codes: 2 = usage error / unreadable path,
            1 = at least one high-severity match,
            0 = no high-severity matches.
"""

import argparse
import os
import sys

from dlp.scanner import scan_path
from dlp.filters import load_allowlist
from dlp.report import summarize, render_text, render_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="file(s) or directorie(s)")
    parser.add_argument("--json", action="store_true",
                        help="emit findings as JSON")
    parser.add_argument("--allowlist",
                        help="file of regexes for known-safe values")
    parser.add_argument("--include",
                        help="comma-separated extensions to scan, e.g. txt,md")
    parser.add_argument("--exclude",
                        help="comma-separated extensions to skip, e.g. log")
    args = parser.parse_args(argv)

    for path in args.paths:
        if not os.path.exists(path):
            print(f"error: no such path: {path}", file=sys.stderr)
            return 2

    allowlist = None
    if args.allowlist:
        try:
            allowlist = load_allowlist(args.allowlist)
        except OSError as exc:
            print(f"error: cannot read allowlist: {exc}", file=sys.stderr)
            return 2
    include_exts = {e.strip().lower() for e in args.include.split(",")} \
        if args.include else None
    exclude_exts = {e.strip().lower() for e in args.exclude.split(",")} \
        if args.exclude else None

    findings = []
    for path in args.paths:
        findings.extend(scan_path(path, allowlist, include_exts,
                                  exclude_exts))

    source = ", ".join(args.paths)
    if args.json:
        print(render_json(source, findings))
    else:
        print(render_text(source, findings))

    counts = summarize(findings)["severity"]
    return 1 if counts["HIGH"] or counts["CRITICAL"] else 0


if __name__ == "__main__":
    sys.exit(main())
