"""Batch pre-analysis engine: scans every file without LLM, writes structured findings to JSON."""

import json
import os
import re
import ast as ast_module
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import config
from agent.tools.ast_analyzer import _BugVisitor
from agent.tools.pattern_scanner import PATTERNS
from agent.tools.lint_runner import scan_dependencies
from agent.tools.import_analyzer import analyze_imports
from agent.tools.repo_loader import _is_ignored, _is_source_file, _detect_language
from agent.tools.concurrency_analyzer import analyze_concurrency_structured

FINDINGS_FILENAME = "audit_findings.json"


def run_batch_analysis(
    project_path: str,
    progress_callback: Callable[[str, int, int], None] | None = None,
) -> str:
    """Scan every source file in a project with all applicable tools. No LLM involved.

    Writes structured findings to {project_path}/audit_findings.json and
    returns a human-readable summary for the LLM.

    Args:
        project_path: Absolute path to the project root directory.
        progress_callback: Optional fn(filename, current, total) called per file.

    Returns:
        A summary string describing what was found.
    """
    root = Path(project_path)
    if not root.is_dir():
        return f"Error: '{project_path}' is not a valid directory."

    source_files = _collect_source_files(root)
    total = len(source_files)

    all_findings: list[dict[str, Any]] = []
    files_with_findings: dict[str, list[dict]] = {}
    languages_seen: dict[str, int] = {}
    total_lines = 0

    for idx, fpath in enumerate(source_files, 1):
        rel = str(fpath.relative_to(root))
        lang = _detect_language(fpath)
        languages_seen[lang] = languages_seen.get(lang, 0) + 1

        if progress_callback:
            progress_callback(rel, idx, total)

        try:
            content = fpath.read_text(errors="ignore")
        except OSError:
            continue

        line_count = content.count("\n") + 1
        total_lines += line_count

        lang_hint = _lang_hint(fpath)

        findings = _scan_patterns_structured(content, rel, lang_hint)

        if lang_hint == "python":
            findings.extend(_analyze_ast_structured(content, rel))
            findings.extend(analyze_concurrency_structured(content, rel))

        for f in findings:
            f["file"] = rel
            all_findings.append(f)

        if findings:
            files_with_findings[rel] = findings

    dep_issues = _run_dependency_scan(project_path)
    import_issues = _run_import_scan(project_path, languages_seen)

    report = {
        "project": project_path,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "total_files": total,
        "total_lines": total_lines,
        "languages": languages_seen,
        "total_findings": len(all_findings),
        "findings": all_findings,
        "dependency_issues": dep_issues,
        "import_issues": import_issues,
    }

    findings_path = root / FINDINGS_FILENAME
    findings_path.write_text(json.dumps(report, indent=2, default=str))

    return _build_summary(report, files_with_findings, str(findings_path))


def _collect_source_files(root: Path) -> list[Path]:
    """Collect all scannable source files, sorted by likely importance."""
    files = []
    for fpath in sorted(root.rglob("*")):
        if not fpath.is_file():
            continue
        rel = fpath.relative_to(root)
        if _is_ignored(rel):
            continue
        if not _is_source_file(fpath):
            continue
        size_kb = fpath.stat().st_size / 1024
        if size_kb > config.MAX_FILE_SIZE_KB:
            continue
        files.append(fpath)
    return files


def _lang_hint(fpath: Path) -> str | None:
    """Map file extension to a language hint for pattern filtering."""
    ext_map = {
        ".py": "python", ".js": "javascript", ".ts": "typescript",
        ".jsx": "javascript", ".tsx": "typescript", ".java": "java",
        ".go": "go", ".rs": "rust", ".rb": "ruby", ".php": "php",
    }
    return ext_map.get(fpath.suffix.lower())


def _scan_patterns_structured(code: str, filename: str, language: str | None) -> list[dict]:
    """Run pattern scanner and return structured findings (not strings)."""
    lines = code.splitlines()
    findings: list[dict[str, Any]] = []
    lang_lower = language.lower() if language else None

    for pattern_def in PATTERNS:
        allowed_langs = pattern_def["languages"]
        if allowed_langs and lang_lower and lang_lower not in allowed_langs:
            continue
        try:
            regex = re.compile(pattern_def["pattern"], re.IGNORECASE)
        except re.error:
            continue

        for i, line in enumerate(lines, 1):
            if regex.search(line):
                findings.append({
                    "line": i,
                    "severity": pattern_def["severity"],
                    "category": pattern_def["category"],
                    "tool": "scan_patterns",
                    "name": pattern_def["name"],
                    "message": pattern_def["message"],
                    "snippet": line.strip()[:200],
                })

    seen = set()
    deduped = []
    for f in findings:
        key = (f["line"], f["name"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def _analyze_ast_structured(code: str, filename: str) -> list[dict]:
    """Run AST analysis and return structured findings (not strings)."""
    try:
        tree = ast_module.parse(code, filename=filename)
    except SyntaxError as e:
        return [{
            "line": e.lineno or 0,
            "severity": "High",
            "category": "bug",
            "tool": "analyze_ast",
            "name": "SyntaxError",
            "message": f"SyntaxError: {e.msg}",
            "snippet": "",
        }]

    lines = code.splitlines()
    visitor = _BugVisitor(lines)
    visitor.visit(tree)
    visitor.check_unused_imports()

    results = []
    for f in visitor.findings:
        results.append({
            "line": f["line"],
            "severity": f["severity"],
            "category": f["category"],
            "tool": "analyze_ast",
            "name": f["category"].title() + " Issue",
            "message": f["message"],
            "snippet": f.get("snippet", "")[:200],
        })
    return results


def _run_dependency_scan(project_path: str) -> list[dict]:
    """Run dependency scanner and parse the string output into structured list."""
    raw = scan_dependencies(project_path)
    if "No issues" in raw or "not available" in raw.lower():
        return []

    issues = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("Dependency scan"):
            continue

        severity = "Info"
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "MODERATE"]:
            if f"[{sev}]" in line.upper():
                severity = sev.capitalize()
                if severity == "Moderate":
                    severity = "Medium"
                break

        issues.append({
            "severity": severity,
            "category": "dependency",
            "tool": "scan_dependencies",
            "message": line,
        })
    return issues


def _run_import_scan(project_path: str, languages: dict) -> list[dict]:
    """Run import analysis if Python files exist."""
    if "Python" not in languages:
        return []

    raw = analyze_imports(project_path)
    if "No cross-file issues" in raw:
        return []

    issues = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("Import analysis") or line.startswith("Analyzed"):
            continue

        severity = "Info"
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            if f"[{sev}]" in line.upper():
                severity = sev.capitalize()
                break

        issues.append({
            "severity": severity,
            "category": "quality",
            "tool": "analyze_imports",
            "message": line,
        })
    return issues


def _build_summary(report: dict, files_with_findings: dict, findings_path: str) -> str:
    """Build a concise summary for the LLM."""
    severity_counts: dict[str, int] = {}
    severity_files: dict[str, set] = {}

    for f in report["findings"]:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        severity_files.setdefault(sev, set()).add(f.get("file", "?"))

    top_files = sorted(
        files_with_findings.items(),
        key=lambda kv: (
            -sum(1 for f in kv[1] if f["severity"] == "Critical"),
            -sum(1 for f in kv[1] if f["severity"] == "High"),
            -len(kv[1]),
        ),
    )[:10]

    lines = [
        f"Batch pre-analysis complete: {report['total_findings']} findings across {report['total_files']} files ({report['total_lines']} lines)",
        f"Languages: {report['languages']}",
        "",
    ]

    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        count = severity_counts.get(sev, 0)
        file_count = len(severity_files.get(sev, set()))
        if count > 0:
            lines.append(f"  - {sev}: {count} findings in {file_count} files")

    dep_count = len(report.get("dependency_issues", []))
    imp_count = len(report.get("import_issues", []))
    if dep_count:
        lines.append(f"  - Dependency issues: {dep_count}")
    if imp_count:
        lines.append(f"  - Import issues: {imp_count}")

    if top_files:
        lines.append("")
        lines.append("Top affected files:")
        for rel, findings in top_files:
            crit = sum(1 for f in findings if f["severity"] == "Critical")
            high = sum(1 for f in findings if f["severity"] == "High")
            parts = [f"{len(findings)} findings"]
            if crit:
                parts.append(f"{crit} Critical")
            if high:
                parts.append(f"{high} High")
            lines.append(f"  {rel} — {', '.join(parts)}")

    lines.append("")
    lines.append(f"Findings saved to: {findings_path}")
    lines.append("Use get_findings_summary(), read_findings(), and get_critical_files() to query results.")

    return "\n".join(lines)
