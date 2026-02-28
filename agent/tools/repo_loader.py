"""Repo loader tool: clone GitHub repos, scan local folders, build file manifests."""

import os
import re
import shutil
import tempfile
from pathlib import Path

from git import Repo

import config


def clone_github_repo(url: str) -> str:
    """Clone a GitHub repo into the project's .clones/ directory and return the path.

    Args:
        url: GitHub repository URL.

    Returns:
        Absolute path to the cloned directory.

    Raises:
        RuntimeError: If cloning fails.
    """
    os.makedirs(config.CLONE_DIR, exist_ok=True)
    clone_dir = tempfile.mkdtemp(prefix="bugfixer_", dir=config.CLONE_DIR)

    clone_url = url.strip().rstrip("/")
    if not clone_url.endswith(".git"):
        clone_url += ".git"

    if config.GITHUB_TOKEN:
        clone_url = clone_url.replace("https://", f"https://{config.GITHUB_TOKEN}@")

    try:
        Repo.clone_from(clone_url, clone_dir, depth=1)
    except Exception as e:
        shutil.rmtree(clone_dir, ignore_errors=True)
        raise RuntimeError(f"Failed to clone {url}: {e}") from e

    return clone_dir


def remove_clone(clone_dir: str):
    """Safely remove a cloned repo directory after audit completes.

    Args:
        clone_dir: Path to the cloned directory to delete.
    """
    if clone_dir and os.path.isdir(clone_dir) and "bugfixer_" in os.path.basename(clone_dir):
        shutil.rmtree(clone_dir, ignore_errors=True)


def _is_ignored(path: Path) -> bool:
    for part in path.parts:
        if part in config.IGNORED_DIRS:
            return True
        for pattern in config.IGNORED_DIRS:
            if "*" in pattern and re.match(pattern.replace("*", ".*"), part):
                return True
    return path.suffix.lower() in config.IGNORED_EXTENSIONS


def _is_source_file(fpath: Path) -> bool:
    """Check if a file should be included in scanning."""
    if fpath.suffix.lower() in config.SOURCE_EXTENSIONS:
        return True
    if fpath.name in config.EXTENSIONLESS_FILES:
        return True
    if fpath.name in config.DEPENDENCY_MANIFESTS:
        return True
    if fpath.name in config.SECRET_FILE_PATTERNS:
        return True
    return False


def _detect_language(fpath: Path) -> str:
    lang_map = {
        ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
        ".jsx": "React JSX", ".tsx": "React TSX", ".java": "Java",
        ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP",
        ".c": "C", ".cpp": "C++", ".h": "C/C++ Header", ".hpp": "C++ Header",
        ".cs": "C#", ".swift": "Swift", ".kt": "Kotlin", ".scala": "Scala",
        ".sh": "Shell", ".bash": "Bash", ".sql": "SQL",
        ".html": "HTML", ".css": "CSS", ".yml": "YAML", ".yaml": "YAML",
        ".json": "JSON", ".toml": "TOML", ".xml": "XML", ".md": "Markdown",
        ".dockerfile": "Dockerfile", ".tf": "Terraform", ".hcl": "HCL",
        ".env": "Environment Config", ".cfg": "Config", ".ini": "Config",
        ".conf": "Config", ".properties": "Properties",
        ".gradle": "Gradle", ".cmake": "CMake",
    }

    name_map = {
        "Dockerfile": "Dockerfile", "Makefile": "Makefile",
        "Procfile": "Procfile", "Vagrantfile": "Ruby",
        "Gemfile": "Ruby", "Rakefile": "Ruby",
        "Jenkinsfile": "Groovy", "Brewfile": "Ruby",
        ".gitignore": "Git Config", ".dockerignore": "Docker Config",
        ".eslintrc": "ESLint Config", ".prettierrc": "Prettier Config",
        ".babelrc": "Babel Config", ".editorconfig": "Editor Config",
    }

    if fpath.name in name_map:
        return name_map[fpath.name]
    return lang_map.get(fpath.suffix.lower(), "Unknown")


def _scan_env_for_secrets(fpath: Path) -> list[dict]:
    """Scan .env files for potential leaked secrets."""
    findings = []
    try:
        content = fpath.read_text(errors="ignore")
    except OSError:
        return findings

    secret_keywords = {
        "password", "secret", "api_key", "apikey", "token", "auth",
        "credential", "private_key", "access_key", "client_secret",
        "db_pass", "database_password", "jwt_secret", "encryption_key",
    }

    for i, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if "=" not in stripped:
            continue

        key, _, value = stripped.partition("=")
        key = key.strip().lower()
        value = value.strip().strip("'\"")

        if not value or value.startswith("${") or value in ("", "your-", "changeme", "xxx"):
            continue

        for keyword in secret_keywords:
            if keyword in key and len(value) >= 8:
                findings.append({
                    "line": i,
                    "file": str(fpath),
                    "key": key,
                    "message": f"Potential secret in .env: {key.upper()} has a non-placeholder value. "
                               "Ensure .env is in .gitignore and not committed.",
                })
                break

    return findings


def load_repo(source: str) -> str:
    """Scan a local project directory and return a structured manifest.

    Args:
        source: Local filesystem path to scan (absolute or relative to agent root).

    Returns:
        A structured manifest with file tree, languages detected, line counts,
        priority files, dependency manifests, and warnings.
    """
    source = source.strip()

    if source.startswith("http://") or source.startswith("https://"):
        return (
            "Error: GitHub URLs are handled automatically before the audit starts. "
            "The repo has already been cloned. Use load_repo with '.' or a subdirectory "
            "path to scan the project files."
        )

    if not os.path.isdir(source):
        return f"Error: '{source}' is not a valid directory path."

    root_path = Path(source)
    files = []
    languages = {}
    total_lines = 0
    skipped_large = []
    dependency_files = []
    secret_files = []
    env_findings = []

    for fpath in sorted(root_path.rglob("*")):
        if not fpath.is_file():
            continue
        rel = fpath.relative_to(root_path)
        if _is_ignored(rel):
            continue
        if not _is_source_file(fpath):
            continue

        size_kb = fpath.stat().st_size / 1024
        if size_kb > config.MAX_FILE_SIZE_KB:
            skipped_large.append(f"  SKIPPED (too large): {rel} ({size_kb:.0f} KB)")
            continue

        try:
            line_count = sum(1 for _ in fpath.open("r", errors="ignore"))
        except Exception:
            line_count = 0

        lang = _detect_language(fpath)
        languages[lang] = languages.get(lang, 0) + 1
        total_lines += line_count

        is_manifest = fpath.name in config.DEPENDENCY_MANIFESTS
        is_secret = fpath.name in config.SECRET_FILE_PATTERNS

        if is_manifest:
            dependency_files.append(str(rel))

        if is_secret:
            secret_files.append(str(rel))
            env_findings.extend(_scan_env_for_secrets(fpath))

        files.append({
            "path": str(rel),
            "size_kb": round(size_kb, 1),
            "lines": line_count,
            "language": lang,
            "priority": is_manifest or is_secret,
        })

    priority_files = [f for f in files if f["priority"]]
    regular_files = [f for f in files if not f["priority"]]

    summary_lines = [
        f"Project scanned: {root_path.resolve()}",
        f"Total files: {len(files)}",
        f"Total lines: {total_lines}",
        f"Languages: {languages}",
        "",
    ]

    if dependency_files:
        summary_lines.append("=== DEPENDENCY MANIFESTS (audit these for CVEs) ===")
        for df in dependency_files:
            summary_lines.append(f"  ★ {df}")
        summary_lines.append("")

    if secret_files:
        summary_lines.append("=== SECRET/ENV FILES (check for leaked credentials) ===")
        for sf in secret_files:
            summary_lines.append(f"  ⚠ {sf}")
        summary_lines.append("")

    if env_findings:
        summary_lines.append("=== .env SECRET SCAN RESULTS ===")
        for ef in env_findings:
            summary_lines.append(
                f"  [WARNING] {ef['file']}:{ef['line']} — {ef['message']}"
            )
        summary_lines.append("")

    if skipped_large:
        summary_lines.append("=== SKIPPED FILES (exceed size limit) ===")
        summary_lines.extend(skipped_large)
        summary_lines.append("")

    if priority_files:
        summary_lines.append("=== PRIORITY FILES ===")
        for f in priority_files:
            summary_lines.append(f"  ★ {f['path']} ({f['language']}, {f['lines']} lines)")
        summary_lines.append("")

    summary_lines.append("=== FILE TREE ===")
    for f in regular_files:
        summary_lines.append(f"  {f['path']} ({f['language']}, {f['lines']} lines)")

    return "\n".join(summary_lines)


def read_source_file(file_path: str) -> str:
    """Read a source file and return its contents with line numbers.

    Args:
        file_path: Path to the file to read (absolute or relative to cwd).

    Returns:
        File contents with line numbers, or an error message.
    """
    if not os.path.isfile(file_path):
        return f"Error: File not found: {file_path}"

    size_kb = os.path.getsize(file_path) / 1024
    if size_kb > config.MAX_FILE_SIZE_KB:
        return f"Error: File too large ({size_kb:.0f} KB). Max is {config.MAX_FILE_SIZE_KB} KB."

    try:
        with open(file_path, "r", errors="ignore") as f:
            lines = f.readlines()
    except Exception as e:
        return f"Error reading file: {e}"

    if not lines:
        return f"File {file_path} is empty."

    numbered = []
    for i, line in enumerate(lines, 1):
        numbered.append(f"{i:>4}| {line.rstrip()}")

    return f"File: {file_path} ({len(lines)} lines)\n\n" + "\n".join(numbered)
