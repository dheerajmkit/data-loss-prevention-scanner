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
from dlp.report import summarize, render_text, render_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="file(s) or directorie(s)")
    parser.add_argument("--json", action="store_true",
                        help="emit findings as JSON")
    args = parser.parse_args(argv)

    for path in args.paths:
        if not os.path.exists(path):
            print(f"error: no such path: {path}", file=sys.stderr)
            return 2

    findings = []
    for path in args.paths:
        findings.extend(scan_path(path))

    source = ", ".join(args.paths)
    if args.json:
        print(render_json(source, findings))
    else:
        print(render_text(source, findings))

    counts = summarize(findings)["severity"]
    return 1 if counts["HIGH"] or counts["CRITICAL"] else 0


if __name__ == "__main__":
    sys.exit(main())
