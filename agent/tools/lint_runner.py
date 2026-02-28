"""Lint runner tool: executes pylint/flake8/bandit on code and scans dependencies for known CVEs."""

import json
import subprocess
import tempfile
import os
from pathlib import Path


def run_linter(code: str, filename: str = "code.py", linter: str = "flake8") -> str:
    """Run a linter on Python source code and return the results.

    Args:
        code: The Python source code to lint.
        filename: Original filename for context.
        linter: Which linter to use: 'flake8' (default), 'pylint', or 'bandit'.

    Returns:
        Formatted linter output with issue descriptions.
    """
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".py", prefix="bugfixer_", delete=False
    ) as tmp:
        tmp.write(code)
        tmp_path = tmp.name

    try:
        if linter == "pylint":
            cmd = [
                "pylint",
                "--disable=C0114,C0115,C0116",
                "--output-format=text",
                "--score=no",
                tmp_path,
            ]
        elif linter == "bandit":
            cmd = [
                "bandit",
                "-f", "json",
                "-ll",
                tmp_path,
            ]
        else:
            cmd = [
                "flake8",
                "--max-line-length=120",
                "--statistics",
                tmp_path,
            ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
        )

        if linter == "bandit":
            return _format_bandit_output(result.stdout, filename)

        output = result.stdout.strip()
        if result.stderr.strip():
            output += "\n" + result.stderr.strip()

    except FileNotFoundError:
        return f"Error: '{linter}' is not installed. Install it with: pip install {linter}"
    except subprocess.TimeoutExpired:
        return f"Error: {linter} timed out after 30 seconds."
    finally:
        os.unlink(tmp_path)

    if not output:
        return f"Linter ({linter}) analysis of {filename}: No issues found. Code looks clean."

    cleaned = output.replace(tmp_path, filename)

    lines = cleaned.splitlines()
    report = [f"Linter ({linter}) analysis of {filename}: {len(lines)} issue(s)\n"]
    for line in lines:
        report.append(f"  {line}")

    return "\n".join(report)


def _format_bandit_output(raw_json: str, filename: str) -> str:
    """Parse bandit JSON output into a readable report."""
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return f"Bandit analysis of {filename}: Could not parse output."

    results = data.get("results", [])
    if not results:
        return f"Bandit security analysis of {filename}: No security issues found."

    severity_map = {"LOW": "Low", "MEDIUM": "Medium", "HIGH": "High"}
    confidence_map = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}

    report = [f"Bandit security analysis of {filename}: {len(results)} issue(s) found\n"]
    for r in results:
        sev = severity_map.get(r.get("issue_severity", ""), r.get("issue_severity", ""))
        conf = confidence_map.get(r.get("issue_confidence", ""), r.get("issue_confidence", ""))
        report.append(
            f"[{sev.upper()}] Line {r.get('line_number', '?')} - "
            f"{r.get('test_id', '')}: {r.get('issue_text', '')}"
        )
        report.append(f"  Confidence: {conf} | CWE: {r.get('issue_cwe', {}).get('id', 'N/A')}")
        code = r.get("code", "").strip()
        if code:
            first_line = code.splitlines()[0].strip()
            report.append(f"  > {first_line}")
        report.append("")

    metrics = data.get("metrics", {}).get("_totals", {})
    if metrics:
        report.append(
            f"Summary: {metrics.get('SEVERITY.HIGH', 0)} high, "
            f"{metrics.get('SEVERITY.MEDIUM', 0)} medium, "
            f"{metrics.get('SEVERITY.LOW', 0)} low"
        )

    return "\n".join(report)


def scan_dependencies(project_path: str) -> str:
    """Scan project dependencies for known vulnerabilities.

    Looks for requirements.txt, Pipfile.lock, poetry.lock, or package.json
    and reports outdated/vulnerable packages.

    Args:
        project_path: Path to the project root directory.

    Returns:
        A formatted report of dependency issues.
    """
    project = Path(project_path)
    findings: list[str] = []

    req_file = project / "requirements.txt"
    if req_file.exists():
        findings.extend(_check_requirements_txt(req_file))

    pipfile_lock = project / "Pipfile.lock"
    if pipfile_lock.exists():
        findings.extend(_check_pipfile_lock(pipfile_lock))

    pkg_json = project / "package.json"
    if pkg_json.exists():
        findings.extend(_check_package_json(pkg_json))

    pkg_lock = project / "package-lock.json"
    if pkg_lock.exists():
        findings.extend(_check_npm_audit(project))

    setup_cfg = project / "setup.cfg"
    setup_py = project / "setup.py"
    pyproject = project / "pyproject.toml"

    for dep_file in [setup_cfg, setup_py, pyproject]:
        if dep_file.exists():
            findings.append(f"[INFO] Found {dep_file.name} — review for pinned vs unpinned dependencies.")

    try:
        result = subprocess.run(
            ["pip-audit", "--format=json", "-r", str(req_file)] if req_file.exists() else ["pip-audit", "--format=json"],
            capture_output=True, text=True, timeout=60,
            cwd=str(project),
        )
        if result.returncode == 0 or result.stdout.strip():
            findings.extend(_parse_pip_audit(result.stdout))
    except (FileNotFoundError, subprocess.TimeoutExpired):
        findings.append("[INFO] pip-audit not available. Install with: pip install pip-audit")

    if not findings:
        return f"Dependency scan of {project_path}: No issues found."

    report = [f"Dependency scan of {project_path}: {len(findings)} finding(s)\n"]
    report.extend(findings)
    return "\n".join(report)


def _check_requirements_txt(path: Path) -> list[str]:
    """Check requirements.txt for unpinned or risky packages."""
    findings = []
    known_risky = {
        "pyyaml": "Ensure SafeLoader is used (yaml.safe_load)",
        "requests": "Verify SSL verification is not disabled",
        "flask": "Check debug mode is off in production",
        "django": "Check ALLOWED_HOSTS, DEBUG, SECRET_KEY settings",
        "jinja2": "Ensure autoescape is enabled",
        "cryptography": "Check for usage of deprecated algorithms",
        "paramiko": "Verify host key checking is enabled",
        "lxml": "Use defusedxml to prevent XXE attacks",
        "xmltodict": "Vulnerable to XML external entity attacks",
    }

    try:
        content = path.read_text()
    except OSError:
        return []

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue

        pkg_name = line.split("==")[0].split(">=")[0].split("<=")[0].split("~=")[0].split("!=")[0].strip().lower()

        if "==" not in line and ">=" not in line and "<=" not in line and "~=" not in line:
            findings.append(
                f"[MEDIUM] Unpinned dependency: {line}. "
                "Pin versions for reproducible builds."
            )

        if pkg_name in known_risky:
            findings.append(
                f"[INFO] {pkg_name}: {known_risky[pkg_name]}"
            )

    return findings


def _check_pipfile_lock(path: Path) -> list[str]:
    findings = []
    try:
        data = json.loads(path.read_text())
        for section in ["default", "develop"]:
            pkgs = data.get(section, {})
            for name, info in pkgs.items():
                if isinstance(info, dict) and not info.get("version", "").startswith("=="):
                    findings.append(f"[LOW] {name} in Pipfile.lock not pinned to exact version.")
    except (json.JSONDecodeError, OSError):
        findings.append("[INFO] Could not parse Pipfile.lock.")
    return findings


def _check_package_json(path: Path) -> list[str]:
    findings = []
    try:
        data = json.loads(path.read_text())
        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        for name, version in deps.items():
            if version.startswith("*") or version == "latest":
                findings.append(
                    f"[HIGH] {name}@{version} uses wildcard/latest version. Pin to a specific version."
                )
    except (json.JSONDecodeError, OSError):
        findings.append("[INFO] Could not parse package.json.")
    return findings


def _check_npm_audit(project: Path) -> list[str]:
    findings = []
    try:
        result = subprocess.run(
            ["npm", "audit", "--json"],
            capture_output=True, text=True, timeout=60,
            cwd=str(project),
        )
        data = json.loads(result.stdout)
        vulns = data.get("vulnerabilities", {})
        for name, info in vulns.items():
            sev = info.get("severity", "unknown").upper()
            via = info.get("via", [])
            desc = via[0] if isinstance(via, list) and via and isinstance(via[0], str) else name
            findings.append(f"[{sev}] npm: {name} — {desc}")
    except (FileNotFoundError, json.JSONDecodeError, subprocess.TimeoutExpired, OSError):
        pass
    return findings


def _parse_pip_audit(raw_json: str) -> list[str]:
    findings = []
    try:
        data = json.loads(raw_json)
        for vuln in data if isinstance(data, list) else data.get("dependencies", []):
            vulns = vuln.get("vulns", [])
            for v in vulns:
                findings.append(
                    f"[HIGH] {vuln.get('name', '?')}=={vuln.get('version', '?')}: "
                    f"{v.get('id', '')} — {v.get('description', 'Known vulnerability')[:200]}"
                )
    except (json.JSONDecodeError, TypeError):
        pass
    return findings
