"""Findings summaries and rendering."""

import json

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def summarize(findings):
    """Count findings by severity and by pattern."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_pattern = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        by_pattern[f["pattern"]] = by_pattern.get(f["pattern"], 0) + 1
    return {"severity": counts, "pattern": by_pattern}


def render_text(source, findings):
    """Render findings as plain text, most severe first."""
    lines = [f"scan: {source} — {len(findings)} finding(s)"]
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER[f["severity"]])
    for f in ordered:
        lines.append(
            f"[{f['severity']}] {f['pattern']} ({f['file']}:{f['line']}): "
            f"{f['value']}")
    return "\n".join(lines)


def render_json(source, findings):
    """Render findings as JSON."""
    return json.dumps({
        "scan": source,
        "counts": summarize(findings),
        "findings": findings,
    }, indent=2)
