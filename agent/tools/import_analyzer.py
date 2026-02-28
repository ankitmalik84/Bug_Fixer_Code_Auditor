"""Cross-file import and dependency analyzer for Python projects."""

import ast
import os
from pathlib import Path
from typing import Any

import config


def analyze_imports(project_path: str) -> str:
    """Analyze Python import graph across a project for circular deps, missing modules, and shadowing.

    Args:
        project_path: Path to the project root directory.

    Returns:
        A formatted report of cross-file import issues.
    """
    project = Path(project_path)
    if not project.is_dir():
        return f"Error: '{project_path}' is not a valid directory."

    modules: dict[str, _ModuleInfo] = {}
    py_files = []

    for fpath in sorted(project.rglob("*.py")):
        rel = fpath.relative_to(project)
        if any(part in config.IGNORED_DIRS for part in rel.parts):
            continue
        py_files.append(fpath)
        module_name = _path_to_module(rel)
        modules[module_name] = _ModuleInfo(
            path=str(rel),
            module_name=module_name,
        )

    for fpath in py_files:
        rel = fpath.relative_to(project)
        module_name = _path_to_module(rel)
        try:
            source = fpath.read_text(errors="ignore")
            tree = ast.parse(source)
        except (SyntaxError, OSError):
            continue

        info = modules[module_name]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    info.imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    info.imports.append(node.module)

            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                info.defined_names.add(node.name)
            elif isinstance(node, ast.ClassDef):
                info.defined_names.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        info.defined_names.add(target.id)

    findings: list[dict[str, Any]] = []

    graph: dict[str, set[str]] = {}
    for mod_name, info in modules.items():
        graph[mod_name] = set()
        for imp in info.imports:
            resolved = _resolve_import(imp, modules)
            if resolved:
                graph[mod_name].add(resolved)

    cycles = _find_cycles(graph)
    for cycle in cycles:
        cycle_str = " -> ".join(cycle)
        findings.append({
            "severity": "Medium",
            "category": "quality",
            "message": f"Circular import detected: {cycle_str}",
            "files": [modules[m].path for m in cycle if m in modules],
        })

    stdlib_modules = _get_stdlib_modules()
    for mod_name, info in modules.items():
        for imp in info.imports:
            parts = imp.split(".")
            top_level = parts[0]

            if top_level in stdlib_modules:
                continue
            if _resolve_import(imp, modules):
                continue

            third_party = _is_likely_third_party(top_level)
            if not third_party:
                findings.append({
                    "severity": "Low",
                    "category": "bug",
                    "message": f"Possibly missing module '{imp}' imported in {info.path}. "
                               "Verify it exists or is installed.",
                    "files": [info.path],
                })

    builtin_names = {"list", "dict", "set", "str", "int", "float", "bool", "type",
                     "object", "print", "len", "range", "map", "filter", "zip",
                     "open", "input", "id", "hash", "format", "dir", "vars"}

    for mod_name, info in modules.items():
        for name in info.defined_names:
            if name in builtin_names:
                findings.append({
                    "severity": "Medium",
                    "category": "bug",
                    "message": f"Name '{name}' in {info.path} shadows a Python builtin. "
                               "This can cause subtle bugs.",
                    "files": [info.path],
                })

    if not findings:
        return (
            f"Import analysis of {project_path}: No cross-file issues found.\n"
            f"Analyzed {len(modules)} Python modules."
        )

    findings.sort(key=lambda f: (
        {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}.get(f["severity"], 5),
    ))

    report = [
        f"Import analysis of {project_path}: {len(findings)} issue(s) found",
        f"Analyzed {len(modules)} Python modules\n",
    ]
    for f in findings:
        files = ", ".join(f.get("files", []))
        report.append(f"[{f['severity'].upper()}] ({f['category']}): {f['message']}")
        if files:
            report.append(f"  Files: {files}")
        report.append("")

    return "\n".join(report)


class _ModuleInfo:
    def __init__(self, path: str, module_name: str):
        self.path = path
        self.module_name = module_name
        self.imports: list[str] = []
        self.defined_names: set[str] = set()


def _path_to_module(rel: Path) -> str:
    parts = list(rel.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    elif parts[-1].endswith(".py"):
        parts[-1] = parts[-1][:-3]
    return ".".join(parts)


def _resolve_import(imp: str, modules: dict[str, _ModuleInfo]) -> str | None:
    if imp in modules:
        return imp
    parts = imp.split(".")
    for i in range(len(parts), 0, -1):
        candidate = ".".join(parts[:i])
        if candidate in modules:
            return candidate
    return None


def _find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    cycles = []
    visited: set[str] = set()
    path: list[str] = []
    on_stack: set[str] = set()

    def dfs(node: str):
        if len(cycles) >= 10:
            return
        visited.add(node)
        on_stack.add(node)
        path.append(node)

        for neighbor in graph.get(node, set()):
            if neighbor in on_stack:
                idx = path.index(neighbor)
                cycle = path[idx:] + [neighbor]
                normalized = _normalize_cycle(cycle)
                if normalized not in seen_cycles:
                    seen_cycles.add(normalized)
                    cycles.append(cycle)
            elif neighbor not in visited:
                dfs(neighbor)

        path.pop()
        on_stack.discard(node)

    seen_cycles: set[tuple[str, ...]] = set()
    for node in graph:
        if node not in visited:
            dfs(node)

    return cycles


def _normalize_cycle(cycle: list[str]) -> tuple[str, ...]:
    if len(cycle) <= 1:
        return tuple(cycle)
    core = cycle[:-1]
    min_idx = core.index(min(core))
    rotated = core[min_idx:] + core[:min_idx]
    return tuple(rotated)


def _get_stdlib_modules() -> set[str]:
    return {
        "abc", "aifc", "argparse", "ast", "asyncio", "atexit", "base64",
        "bisect", "builtins", "calendar", "cgi", "cmd", "codecs",
        "collections", "colorsys", "compileall", "concurrent", "configparser",
        "contextlib", "copy", "copyreg", "cProfile", "csv", "ctypes",
        "dataclasses", "datetime", "decimal", "difflib", "dis", "distutils",
        "doctest", "email", "enum", "errno", "faulthandler", "fcntl",
        "filecmp", "fileinput", "fnmatch", "fractions", "ftplib", "functools",
        "gc", "getopt", "getpass", "gettext", "glob", "grp", "gzip",
        "hashlib", "heapq", "hmac", "html", "http", "idlelib", "imaplib",
        "importlib", "inspect", "io", "ipaddress", "itertools", "json",
        "keyword", "lib2to3", "linecache", "locale", "logging", "lzma",
        "mailbox", "math", "mimetypes", "mmap", "modulefinder", "multiprocessing",
        "netrc", "numbers", "operator", "optparse", "os", "pathlib",
        "pdb", "pickle", "pickletools", "pipes", "pkgutil", "platform",
        "plistlib", "poplib", "posixpath", "pprint", "profile", "pstats",
        "pty", "pwd", "py_compile", "pyclbr", "pydoc", "queue", "quopri",
        "random", "re", "readline", "reprlib", "resource", "rlcompleter",
        "runpy", "sched", "secrets", "select", "selectors", "shelve",
        "shlex", "shutil", "signal", "site", "smtpd", "smtplib", "sndhdr",
        "socket", "socketserver", "sqlite3", "ssl", "stat", "statistics",
        "string", "stringprep", "struct", "subprocess", "sunau", "symtable",
        "sys", "sysconfig", "syslog", "tabnanny", "tarfile", "tempfile",
        "termios", "test", "textwrap", "threading", "time", "timeit",
        "tkinter", "token", "tokenize", "tomllib", "trace", "traceback",
        "tracemalloc", "tty", "turtle", "turtledemo", "types", "typing",
        "unicodedata", "unittest", "urllib", "uuid", "venv", "warnings",
        "wave", "weakref", "webbrowser", "winreg", "winsound", "wsgiref",
        "xdrlib", "xml", "xmlrpc", "zipapp", "zipfile", "zipimport", "zlib",
        "_thread", "__future__", "typing_extensions",
    }


def _is_likely_third_party(name: str) -> bool:
    known_third_party = {
        "flask", "django", "fastapi", "requests", "httpx", "aiohttp",
        "sqlalchemy", "pydantic", "celery", "redis", "boto3", "botocore",
        "numpy", "pandas", "scipy", "matplotlib", "sklearn", "torch",
        "tensorflow", "keras", "transformers", "langchain", "langgraph",
        "deepagents", "openai", "anthropic", "google", "groq",
        "click", "typer", "rich", "uvicorn", "gunicorn", "starlette",
        "jinja2", "mako", "pytest", "unittest", "mock", "faker",
        "yaml", "toml", "dotenv", "cryptography", "jwt", "bcrypt",
        "PIL", "cv2", "lxml", "bs4", "scrapy", "playwright", "selenium",
        "git", "github", "gitlab", "docker",
        "alembic", "marshmallow", "wtforms", "flask_login",
        "sentry_sdk", "loguru", "structlog",
    }
    return name in known_third_party
