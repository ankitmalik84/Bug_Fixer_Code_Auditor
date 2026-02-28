"""AST-based concurrency and production readiness analysis for Python code."""

import ast
from typing import Any

BLOCKING_CALLS = {
    "time.sleep", "sleep",
    "requests.get", "requests.post", "requests.put", "requests.delete",
    "requests.patch", "requests.head", "requests.options", "requests.request",
    "urllib.request.urlopen", "urlopen",
    "subprocess.run", "subprocess.call", "subprocess.check_output",
    "subprocess.check_call", "subprocess.Popen",
    "os.system", "os.popen",
    "input",
}

BLOCKING_MODULES = {"requests", "urllib", "subprocess", "os"}

CONNECTION_CREATORS = {
    "connect", "create_engine", "create_connection", "create_pool",
    "MongoClient", "Redis", "StrictRedis",
    "psycopg2.connect", "mysql.connector.connect", "sqlite3.connect",
    "pymongo.MongoClient",
}

CLOSEABLE_RESOURCES = {
    "Session", "Connection", "Pool", "Engine",
    "MongoClient", "Redis", "StrictRedis",
    "socket", "SSLSocket",
}


class _ConcurrencyVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]):
        self.findings: list[dict[str, Any]] = []
        self.source_lines = source_lines
        self._in_async_func: list[bool] = [False]
        self._in_thread_target = False
        self._locks_acquired: list[str] = []
        self._globals_modified: set[str] = set()
        self._thread_targets: set[str] = set()
        self._connections_opened: dict[str, int] = {}
        self._connections_closed: set[str] = set()
        self._resources_in_with: set[int] = set()
        self._has_signal_handler = False
        self._has_atexit = False
        self._is_main_module = False
        self._thread_creations: list[dict] = []
        self._pool_creations: list[dict] = []
        self._lock_vars: dict[str, int] = {}

    def _add(self, line: int, severity: str, message: str, name: str = "Concurrency Issue"):
        self.findings.append({
            "line": line,
            "severity": severity,
            "category": "production",
            "name": name,
            "message": message,
            "snippet": self.source_lines[line - 1].rstrip() if line <= len(self.source_lines) else "",
        })

    # ── Async functions ──

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._in_async_func.append(True)
        self.generic_visit(node)
        self._in_async_func.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._in_async_func.append(False)

        if node.name in self._thread_targets:
            self._in_thread_target = True

        self.generic_visit(node)

        self._in_thread_target = False
        self._in_async_func.pop()

    def visit_Call(self, node: ast.Call):
        func_name = self._get_call_name(node)

        if self._in_async_func and self._in_async_func[-1]:
            self._check_blocking_in_async(node, func_name)

        self._check_thread_creation(node, func_name)
        self._check_pool_creation(node, func_name)
        self._check_lock_usage(node, func_name)
        self._check_gather_without_return_exceptions(node, func_name)
        self._check_connection_creation(node, func_name)
        self._check_signal_handler(node, func_name)
        self._check_atexit(node, func_name)
        self._check_subprocess_without_timeout(node, func_name)
        self._check_requests_without_timeout(node, func_name)
        self._check_socket_without_timeout(node, func_name)

        self.generic_visit(node)

    # ── Blocking calls inside async ──

    def _check_blocking_in_async(self, node: ast.Call, func_name: str):
        if not func_name:
            return
        for blocked in BLOCKING_CALLS:
            if func_name == blocked or func_name.endswith("." + blocked):
                self._add(
                    node.lineno, "High",
                    f"Blocking call '{func_name}' inside async function. "
                    "This blocks the event loop and degrades concurrency. "
                    "Use an async equivalent or run in executor.",
                    "Blocking Call in Async",
                )
                return

        if func_name == "open" or func_name.endswith(".open"):
            self._add(
                node.lineno, "Medium",
                "Synchronous file I/O in async function. "
                "Use aiofiles or run_in_executor for non-blocking file access.",
                "Sync I/O in Async",
            )

    # ── Thread creation ──

    def _check_thread_creation(self, node: ast.Call, func_name: str):
        if func_name not in ("threading.Thread", "Thread"):
            return

        has_target = False
        has_daemon = False
        target_name = None

        for kw in node.keywords:
            if kw.arg == "target":
                has_target = True
                if isinstance(kw.value, ast.Name):
                    target_name = kw.value.id
                    self._thread_targets.add(target_name)
            if kw.arg == "daemon":
                has_daemon = True

        if not has_daemon:
            self._add(
                node.lineno, "Medium",
                "Thread created without daemon=True. Non-daemon threads prevent "
                "clean process exit and can cause hangs on shutdown.",
                "Thread Without Daemon",
            )

        self._thread_creations.append({
            "line": node.lineno,
            "target": target_name,
        })

    # ── Pool creation ──

    def _check_pool_creation(self, node: ast.Call, func_name: str):
        pool_types = (
            "ThreadPoolExecutor", "ProcessPoolExecutor",
            "concurrent.futures.ThreadPoolExecutor",
            "concurrent.futures.ProcessPoolExecutor",
            "multiprocessing.Pool", "Pool",
        )
        if func_name not in pool_types:
            return

        has_max_workers = any(
            kw.arg in ("max_workers", "processes", "maxtasksperchild")
            for kw in node.keywords
        )
        has_positional_limit = len(node.args) > 0

        if not has_max_workers and not has_positional_limit:
            self._add(
                node.lineno, "Medium",
                f"'{func_name}' created without explicit worker limit. "
                "Defaults may spawn too many threads/processes under load, "
                "causing resource exhaustion.",
                "Unbounded Pool",
            )

        self._pool_creations.append({"line": node.lineno, "name": func_name})

    # ── Lock usage ──

    def _check_lock_usage(self, node: ast.Call, func_name: str):
        if func_name in ("Lock", "threading.Lock", "RLock", "threading.RLock"):
            if isinstance(node, ast.Call):
                parent = getattr(node, "_parent_assign", None)
                if parent and isinstance(parent, str):
                    self._lock_vars[parent] = node.lineno

        if func_name and func_name.endswith(".acquire"):
            lock_name = func_name.rsplit(".acquire", 1)[0]
            if self._locks_acquired and lock_name not in self._locks_acquired:
                self._add(
                    node.lineno, "High",
                    f"Nested lock acquisition: already holding {self._locks_acquired}, "
                    f"now acquiring '{lock_name}'. This can cause deadlocks if locks "
                    "are acquired in different orders elsewhere.",
                    "Deadlock Risk",
                )
            self._locks_acquired.append(lock_name)

        if func_name and func_name.endswith(".release"):
            lock_name = func_name.rsplit(".release", 1)[0]
            if lock_name in self._locks_acquired:
                self._locks_acquired.remove(lock_name)

    # ── asyncio.gather ──

    def _check_gather_without_return_exceptions(self, node: ast.Call, func_name: str):
        if func_name not in ("asyncio.gather", "gather"):
            return
        has_return_exceptions = any(
            kw.arg == "return_exceptions" for kw in node.keywords
        )
        if not has_return_exceptions:
            self._add(
                node.lineno, "Medium",
                "asyncio.gather() without return_exceptions=True. "
                "If one task raises, all other tasks are cancelled silently. "
                "Use return_exceptions=True to handle individual failures.",
                "Gather Without Error Handling",
            )

    # ── Connection creation ──

    def _check_connection_creation(self, node: ast.Call, func_name: str):
        if not func_name:
            return
        short_name = func_name.rsplit(".", 1)[-1] if "." in func_name else func_name
        if short_name in CONNECTION_CREATORS or func_name in CONNECTION_CREATORS:
            var_name = self._get_assignment_target(node)
            if var_name:
                self._connections_opened[var_name] = node.lineno

    # ── Signal handlers ──

    def _check_signal_handler(self, node: ast.Call, func_name: str):
        if func_name in ("signal.signal", "signal"):
            self._has_signal_handler = True

    def _check_atexit(self, node: ast.Call, func_name: str):
        if func_name in ("atexit.register",):
            self._has_atexit = True

    # ── Missing timeouts ──

    def _check_subprocess_without_timeout(self, node: ast.Call, func_name: str):
        subprocess_calls = (
            "subprocess.run", "subprocess.call",
            "subprocess.check_output", "subprocess.check_call",
        )
        if func_name not in subprocess_calls:
            return
        has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
        if not has_timeout:
            self._add(
                node.lineno, "Medium",
                f"'{func_name}' called without timeout parameter. "
                "A hung subprocess will block indefinitely. Always set timeout.",
                "Subprocess Without Timeout",
            )

    def _check_requests_without_timeout(self, node: ast.Call, func_name: str):
        requests_calls = (
            "requests.get", "requests.post", "requests.put",
            "requests.delete", "requests.patch", "requests.head",
            "requests.options", "requests.request",
        )
        if func_name not in requests_calls:
            return
        has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
        if not has_timeout:
            self._add(
                node.lineno, "High",
                f"'{func_name}' called without timeout. "
                "HTTP requests without timeout can hang forever in production. "
                "Always pass timeout=(connect_timeout, read_timeout).",
                "HTTP Request Without Timeout",
            )

    def _check_socket_without_timeout(self, node: ast.Call, func_name: str):
        if func_name not in ("socket.socket", "socket"):
            return
        has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
        if not has_timeout:
            self._add(
                node.lineno, "Medium",
                "Socket created without timeout. "
                "Use socket.settimeout() or pass timeout to prevent indefinite blocking.",
                "Socket Without Timeout",
            )

    # ── With statement tracking ──

    def visit_With(self, node: ast.With):
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                var = item.optional_vars
                if var and isinstance(var, ast.Name):
                    self._resources_in_with.add(id(var))
                    self._connections_closed.add(var.id)
        self.generic_visit(node)

    def visit_AsyncWith(self, node: ast.AsyncWith):
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                var = item.optional_vars
                if var and isinstance(var, ast.Name):
                    self._resources_in_with.add(id(var))
                    self._connections_closed.add(var.id)
        self.generic_visit(node)

    # ── Global variable tracking ──

    def visit_Global(self, node: ast.Global):
        if self._in_thread_target:
            for name in node.names:
                self._add(
                    node.lineno, "High",
                    f"Global variable '{name}' modified in thread target function. "
                    "Concurrent access to shared mutable state without synchronization "
                    "causes race conditions. Use threading.Lock or queue.Queue.",
                    "Shared State in Thread",
                )
        self.generic_visit(node)

    # ── Main module detection ──

    def visit_If(self, node: ast.If):
        if (isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"):
            self._is_main_module = True
        self.generic_visit(node)

    # ── Attribute tracking for .close() ──

    def visit_Attribute(self, node: ast.Attribute):
        if node.attr == "close" and isinstance(node.value, ast.Name):
            self._connections_closed.add(node.value.id)
        self.generic_visit(node)

    # ── Post-visit checks ──

    def finalize(self):
        """Run after visiting the full tree."""
        for var, line in self._connections_opened.items():
            if var not in self._connections_closed:
                self._add(
                    line, "High",
                    f"Connection/resource '{var}' opened but never closed. "
                    "Use a context manager (with statement) or explicit .close() "
                    "to prevent connection leaks under load.",
                    "Connection Leak",
                )

    # ── Helpers ──

    def _get_call_name(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            parts = []
            current = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return ".".join(reversed(parts))
        return ""

    def _get_assignment_target(self, node: ast.Call) -> str | None:
        return getattr(node, "_parent_assign", None)


def analyze_concurrency(code: str, filename: str = "<input>") -> str:
    """Analyze Python code for concurrency, threading, and production readiness issues.

    Args:
        code: Python source code to analyze.
        filename: Optional filename for context in reports.

    Returns:
        A formatted report of concurrency findings.
    """
    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError:
        return f"Concurrency analysis of {filename}: Could not parse (SyntaxError)."

    lines = code.splitlines()
    visitor = _ConcurrencyVisitor(lines)

    _annotate_parents(tree)

    visitor.visit(tree)
    visitor.finalize()

    if not visitor.findings:
        return f"Concurrency analysis of {filename}: No issues found."

    visitor.findings.sort(key=lambda f: (
        {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}.get(f["severity"], 5),
        f["line"],
    ))

    report = [f"Concurrency analysis of {filename}: {len(visitor.findings)} issue(s) found\n"]
    for f in visitor.findings:
        report.append(
            f"[{f['severity'].upper()}] Line {f['line']} ({f['name']}): {f['message']}"
        )
        if f["snippet"]:
            report.append(f"  > {f['snippet']}")
        report.append("")

    return "\n".join(report)


def analyze_concurrency_structured(code: str, filename: str = "<input>") -> list[dict]:
    """Analyze Python code and return structured findings (for batch pipeline).

    Args:
        code: Python source code to analyze.
        filename: Optional filename for context in reports.

    Returns:
        List of structured finding dicts.
    """
    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError:
        return []

    lines = code.splitlines()
    visitor = _ConcurrencyVisitor(lines)

    _annotate_parents(tree)

    visitor.visit(tree)
    visitor.finalize()

    results = []
    for f in visitor.findings:
        results.append({
            "line": f["line"],
            "severity": f["severity"],
            "category": "production",
            "tool": "concurrency_analyzer",
            "name": f["name"],
            "message": f["message"],
            "snippet": f.get("snippet", "")[:200],
        })
    return results


def _annotate_parents(tree: ast.AST):
    """Walk the AST and set _parent on each node, plus _parent_assign for Calls in Assign."""
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            child._parent = node  # type: ignore[attr-defined]

        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Call):
                node.value._parent_assign = target.id  # type: ignore[attr-defined]
