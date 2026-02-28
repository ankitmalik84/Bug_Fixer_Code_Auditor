"""Query tools for the batch analysis findings JSON — lets the LLM read findings without loading everything into context."""

import json
import os
from typing import Any

from agent.tools.batch_analyzer import FINDINGS_FILENAME


def _load_findings(project_path: str) -> dict:
    """Load the findings JSON from disk."""
    path = os.path.join(project_path, FINDINGS_FILENAME)
    if not os.path.isfile(path):
        return {}
    with open(path, "r") as f:
        return json.load(f)


def get_findings_summary(project_path: str) -> str:
    """Return a high-level summary of the batch analysis results.

    Args:
        project_path: The project root directory that was analyzed.

    Returns:
        A text summary with severity counts, language breakdown, and top affected files.
    """
    data = _load_findings(project_path)
    if not data:
        return "No batch analysis findings found. Run batch analysis first."

    findings = data.get("findings", [])
    dep_issues = data.get("dependency_issues", [])
    imp_issues = data.get("import_issues", [])

    severity_counts: dict[str, int] = {}
    severity_files: dict[str, set] = {}
    for f in findings:
        sev = f.get("severity", "Info")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        severity_files.setdefault(sev, set()).add(f.get("file", "?"))

    file_finding_count: dict[str, dict] = {}
    for f in findings:
        fname = f.get("file", "?")
        entry = file_finding_count.setdefault(fname, {"total": 0, "Critical": 0, "High": 0})
        entry["total"] += 1
        if f["severity"] in ("Critical", "High"):
            entry[f["severity"]] += 1

    top_files = sorted(
        file_finding_count.items(),
        key=lambda kv: (-kv[1]["Critical"], -kv[1]["High"], -kv[1]["total"]),
    )[:15]

    lines = [
        f"Project: {data.get('project', 'N/A')}",
        f"Scanned at: {data.get('scanned_at', 'N/A')}",
        f"Total files: {data.get('total_files', 0)}, Total lines: {data.get('total_lines', 0)}",
        f"Languages: {data.get('languages', {})}",
        f"Total code findings: {len(findings)}",
        f"Dependency issues: {len(dep_issues)}",
        f"Import issues: {len(imp_issues)}",
        "",
        "Severity breakdown:",
    ]

    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        count = severity_counts.get(sev, 0)
        file_count = len(severity_files.get(sev, set()))
        if count > 0:
            lines.append(f"  {sev}: {count} findings in {file_count} files")

    if top_files:
        lines.append("")
        lines.append("Top affected files:")
        for fname, stats in top_files:
            parts = [f"{stats['total']} findings"]
            if stats["Critical"]:
                parts.append(f"{stats['Critical']} Critical")
            if stats["High"]:
                parts.append(f"{stats['High']} High")
            lines.append(f"  {fname} — {', '.join(parts)}")

    return "\n".join(lines)


def read_findings(
    project_path: str,
    severity: str | None = None,
    category: str | None = None,
    file: str | None = None,
) -> str:
    """Read findings filtered by severity, category, or file.

    Args:
        project_path: The project root directory.
        severity: Filter by severity level (Critical, High, Medium, Low, Info). Optional.
        category: Filter by category (security, bug, quality, performance, dependency). Optional.
        file: Filter by filename substring. Optional.

    Returns:
        Formatted text listing matching findings with line, severity, tool, message, and snippet.
    """
    data = _load_findings(project_path)
    if not data:
        return "No batch analysis findings found. Run batch analysis first."

    findings = data.get("findings", [])
    dep_issues = data.get("dependency_issues", [])
    imp_issues = data.get("import_issues", [])

    if severity:
        sev_lower = severity.lower()
        findings = [f for f in findings if f.get("severity", "").lower() == sev_lower]
        dep_issues = [d for d in dep_issues if d.get("severity", "").lower() == sev_lower]
    if category:
        cat_lower = category.lower()
        findings = [f for f in findings if f.get("category", "").lower() == cat_lower]
        dep_issues = [d for d in dep_issues if d.get("category", "").lower() == cat_lower]
        imp_issues = [d for d in imp_issues if d.get("category", "").lower() == cat_lower]
    if file:
        file_lower = file.lower()
        findings = [f for f in findings if file_lower in f.get("file", "").lower()]

    all_items = findings + dep_issues + imp_issues
    if not all_items:
        filters = []
        if severity:
            filters.append(f"severity={severity}")
        if category:
            filters.append(f"category={category}")
        if file:
            filters.append(f"file={file}")
        return f"No findings match filters: {', '.join(filters) or 'none'}"

    findings.sort(key=lambda f: (
        {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}.get(f.get("severity", "Info"), 5),
        f.get("line", 0),
    ))

    lines = [f"Findings ({len(all_items)} matching):"]
    lines.append("")

    for f in findings:
        lines.append(
            f"[{f.get('severity', 'Info')}] {f.get('file', '?')}:{f.get('line', '?')} "
            f"({f.get('tool', '?')}) — {f.get('name', '')}: {f.get('message', '')}"
        )
        snippet = f.get("snippet", "")
        if snippet:
            lines.append(f"  > {snippet}")
        lines.append("")

    for d in dep_issues + imp_issues:
        lines.append(f"[{d.get('severity', 'Info')}] ({d.get('tool', '?')}) {d.get('message', '')}")

    return "\n".join(lines)


def get_critical_files(project_path: str) -> str:
    """Return a ranked list of files with the most Critical and High findings, suitable for LLM deep review.

    Args:
        project_path: The project root directory.

    Returns:
        A ranked list of files with finding counts and category breakdown.
    """
    data = _load_findings(project_path)
    if not data:
        return "No batch analysis findings found. Run batch analysis first."

    findings = data.get("findings", [])

    file_stats: dict[str, dict[str, Any]] = {}
    for f in findings:
        fname = f.get("file", "?")
        entry = file_stats.setdefault(fname, {
            "total": 0, "Critical": 0, "High": 0, "Medium": 0, "Low": 0,
            "categories": set(),
        })
        entry["total"] += 1
        sev = f.get("severity", "Info")
        if sev in entry:
            entry[sev] += 1
        entry["categories"].add(f.get("category", "unknown"))

    ranked = sorted(
        file_stats.items(),
        key=lambda kv: (-kv[1]["Critical"], -kv[1]["High"], -kv[1]["total"]),
    )

    critical_and_high = [
        (fname, stats) for fname, stats in ranked
        if stats["Critical"] > 0 or stats["High"] > 0
    ]

    if not critical_and_high:
        critical_and_high = ranked[:10]

    lines = [f"Files ranked by severity ({len(critical_and_high)} files with Critical/High findings):"]
    lines.append("")

    for rank, (fname, stats) in enumerate(critical_and_high, 1):
        cats = ", ".join(sorted(stats["categories"]))
        lines.append(
            f"{rank}. {fname} — {stats['total']} findings "
            f"(Critical: {stats['Critical']}, High: {stats['High']}, "
            f"Medium: {stats['Medium']}, Low: {stats['Low']}) "
            f"[{cats}]"
        )

    return "\n".join(lines)
