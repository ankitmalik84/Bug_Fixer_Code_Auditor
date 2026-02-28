"""AST-based static analysis for Python code."""

import ast
from typing import Any


class _BugVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]):
        self.findings: list[dict[str, Any]] = []
        self.source_lines = source_lines
        self._scopes: list[dict[str, int]] = [{}]
        self._used_names: set[str] = set()
        self._imports: list[tuple[str, int]] = []
        self._function_returns: dict[str, list[bool]] = {}
        self._current_func: str | None = None
        self._after_terminal: list[bool] = [False]

    def _add(self, line: int, severity: str, category: str, message: str):
        self.findings.append({
            "line": line,
            "severity": severity,
            "category": category,
            "message": message,
            "snippet": self.source_lines[line - 1].rstrip() if line <= len(self.source_lines) else "",
        })

    # ── Functions ──

    def visit_FunctionDef(self, node: ast.FunctionDef):
        for default in node.args.defaults + node.args.kw_defaults:
            if default and isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self._add(
                    node.lineno, "High", "bug",
                    f"Mutable default argument in '{node.name}()'. "
                    "Use None and assign inside the function body.",
                )

        prev_func = self._current_func
        self._current_func = node.name
        self._function_returns[node.name] = []

        self._scopes.append({})
        for arg in node.args.args + node.args.posonlyargs + node.args.kwonlyargs:
            self._scopes[-1][arg.arg] = node.lineno
        if node.args.vararg:
            self._scopes[-1][node.args.vararg.arg] = node.lineno
        if node.args.kwarg:
            self._scopes[-1][node.args.kwarg.arg] = node.lineno

        self._check_body_for_unreachable(node.body)
        self.generic_visit(node)

        scope = self._scopes.pop()
        for name, lineno in scope.items():
            if name.startswith("_") or name in self._used_names:
                continue

        returns = self._function_returns.get(node.name, [])
        if returns and not all(returns) and any(returns):
            self._add(
                node.lineno, "Medium", "bug",
                f"Function '{node.name}()' has inconsistent return statements. "
                "Some paths return a value, others return None implicitly.",
            )

        if node.returns and isinstance(node.returns, ast.Attribute):
            if hasattr(node.returns, 'attr') and node.returns.attr == "Coroutine":
                pass

        self._current_func = prev_func

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Return(self, node: ast.Return):
        if self._current_func:
            self._function_returns.setdefault(self._current_func, []).append(
                node.value is not None
            )
        self.generic_visit(node)

    # ── Unreachable code detection ──

    def _check_body_for_unreachable(self, body: list[ast.stmt]):
        for i, stmt in enumerate(body):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                remaining = body[i + 1:]
                for r in remaining:
                    if not isinstance(r, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        self._add(
                            r.lineno, "Medium", "bug",
                            "Unreachable code after return/raise/break/continue.",
                        )
                        break
                break

    # ── Exception handling ──

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.type is None:
            self._add(
                node.lineno, "High", "bug",
                "Bare 'except:' catches all exceptions including SystemExit and "
                "KeyboardInterrupt. Use 'except Exception:' at minimum.",
            )

        if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            self._add(
                node.lineno, "Medium", "bug",
                "Silent exception swallowing (except + pass). "
                "At minimum, log the error.",
            )
        self.generic_visit(node)

    # ── Assertions ──

    def visit_Assert(self, node: ast.Assert):
        self._add(
            node.lineno, "Low", "quality",
            "Assert statements are stripped when Python runs with -O flag. "
            "Don't use assert for data validation or security checks.",
        )
        self.generic_visit(node)

    # ── Globals ──

    def visit_Global(self, node: ast.Global):
        for name in node.names:
            self._add(
                node.lineno, "Low", "quality",
                f"Global variable '{name}' usage. "
                "Prefer passing values as function arguments or using a class.",
            )
        self.generic_visit(node)

    # ── Calls ──

    def visit_Call(self, node: ast.Call):
        if isinstance(node.func, ast.Name):
            self._used_names.add(node.func.id)

            if node.func.id == "eval":
                self._add(
                    node.lineno, "Critical", "security",
                    "eval() can execute arbitrary code. "
                    "Use ast.literal_eval() for safe parsing or avoid entirely.",
                )
            elif node.func.id == "exec":
                self._add(
                    node.lineno, "Critical", "security",
                    "exec() can execute arbitrary code. This is almost always a vulnerability.",
                )
            elif node.func.id == "compile":
                self._add(
                    node.lineno, "High", "security",
                    "compile() with user input can lead to code execution. "
                    "Ensure input is trusted.",
                )
            elif node.func.id == "open":
                if not self._is_inside_with(node):
                    self._add(
                        node.lineno, "Medium", "bug",
                        "open() without 'with' statement risks file descriptor leaks. "
                        "Use 'with open(...) as f:' for automatic cleanup.",
                    )

        if isinstance(node.func, ast.Attribute):
            self._used_names.add(node.func.attr)

            if node.func.attr == "sleep" and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "time":
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, (int, float)):
                            if arg.value > 30:
                                self._add(
                                    node.lineno, "Medium", "performance",
                                    f"time.sleep({arg.value}) blocks for over 30 seconds. "
                                    "Consider async sleep or a background task.",
                                )

        self.generic_visit(node)

    def _is_inside_with(self, node: ast.AST) -> bool:
        """Check if this node's line is within a with-statement context."""
        line = getattr(node, 'lineno', 0)
        if line > 0 and line <= len(self.source_lines):
            for i in range(max(0, line - 5), line):
                stripped = self.source_lines[i].strip()
                if stripped.startswith("with ") and "open(" in stripped:
                    return True
        return False

    # ── Await detection ──

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._scopes[-1][target.id] = node.lineno
                self._used_names.discard(target.id)

        if isinstance(node.value, ast.Call):
            func = node.value.func
            func_name = ""
            if isinstance(func, ast.Attribute):
                func_name = func.attr
            elif isinstance(func, ast.Name):
                func_name = func.id

            if func_name.startswith("async_") or func_name.startswith("aio_"):
                if not isinstance(node.value, ast.Await):
                    self._add(
                        node.lineno, "High", "bug",
                        f"Calling '{func_name}()' without 'await'. "
                        "If this is a coroutine, you'll get a coroutine object instead of the result.",
                    )

        self.generic_visit(node)

    def visit_Expr(self, node: ast.Expr):
        if isinstance(node.value, ast.Call):
            func = node.value.func
            func_name = ""
            if isinstance(func, ast.Attribute):
                func_name = func.attr
            elif isinstance(func, ast.Name):
                func_name = func.id

            if func_name.startswith("async_") or func_name.startswith("aio_"):
                self._add(
                    node.lineno, "High", "bug",
                    f"Calling '{func_name}()' without 'await' and discarding result. "
                    "The coroutine will never execute.",
                )

        self.generic_visit(node)

    # ── Comparisons ──

    def visit_Compare(self, node: ast.Compare):
        for op, comparator in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq)):
                if isinstance(comparator, ast.Constant) and comparator.value is None:
                    self._add(
                        node.lineno, "Medium", "quality",
                        "Use 'is None' / 'is not None' instead of '== None' / '!= None'. "
                        "Identity check is correct and faster for None.",
                    )

            if isinstance(op, (ast.Is, ast.IsNot)):
                if isinstance(comparator, ast.Constant) and not isinstance(comparator.value, type(None)):
                    self._add(
                        node.lineno, "Medium", "bug",
                        f"Using 'is'/'is not' to compare with {repr(comparator.value)}. "
                        "Use '=='/'!=' for value comparison. 'is' checks identity, not equality.",
                    )
        self.generic_visit(node)

    # ── Loops ──

    def visit_For(self, node: ast.For):
        if (isinstance(node.iter, ast.Call)
                and isinstance(node.iter.func, ast.Name)
                and node.iter.func.id == "range"
                and len(node.iter.args) == 1
                and isinstance(node.iter.args[0], ast.Call)
                and isinstance(node.iter.args[0].func, ast.Name)
                and node.iter.args[0].func.id == "len"):
            self._add(
                node.lineno, "Low", "quality",
                "Use 'for item in collection' or 'enumerate()' instead of "
                "'for i in range(len(...))'.",
            )

        self._check_body_for_unreachable(node.body)
        self.generic_visit(node)

    def visit_While(self, node: ast.While):
        if isinstance(node.test, ast.Constant) and node.test.value is True:
            has_break = False
            for child in ast.walk(node):
                if isinstance(child, ast.Break):
                    has_break = True
                    break
            if not has_break:
                self._add(
                    node.lineno, "Medium", "bug",
                    "'while True' loop without a 'break' statement. "
                    "This will run forever unless interrupted by an exception.",
                )

        self._check_body_for_unreachable(node.body)
        self.generic_visit(node)

    # ── Imports ──

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            if alias.name == "*":
                self._add(
                    node.lineno, "Medium", "quality",
                    "Wildcard import 'import *' pollutes namespace. Import specific names.",
                )
            name = alias.asname or alias.name.split(".")[0]
            self._imports.append((name, node.lineno))
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            if alias.name == "*":
                self._add(
                    node.lineno, "Medium", "quality",
                    f"Wildcard import 'from {node.module} import *' pollutes namespace.",
                )
            else:
                name = alias.asname or alias.name
                self._imports.append((name, node.lineno))
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        self._used_names.add(node.id)
        self.generic_visit(node)

    # ── Division ──

    def visit_BinOp(self, node: ast.BinOp):
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            if isinstance(node.right, ast.Constant) and node.right.value == 0:
                self._add(
                    node.lineno, "Critical", "bug",
                    "Division by zero. This will raise ZeroDivisionError at runtime.",
                )
        self.generic_visit(node)

    # ── If statements ──

    def visit_If(self, node: ast.If):
        self._check_body_for_unreachable(node.body)
        if node.orelse:
            self._check_body_for_unreachable(node.orelse)
        self.generic_visit(node)

    def check_unused_imports(self):
        for name, lineno in self._imports:
            if name not in self._used_names and not name.startswith("_"):
                self._add(
                    lineno, "Low", "quality",
                    f"Unused import '{name}'. Remove it or use it.",
                )


def analyze_ast(code: str, filename: str = "<input>") -> str:
    """Analyze Python source code using AST for bugs, security issues, and quality problems.

    Args:
        code: The Python source code to analyze.
        filename: Optional filename for context in reports.

    Returns:
        A formatted report of findings with line numbers, severity, and descriptions.
    """
    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError as e:
        return f"SyntaxError at line {e.lineno}: {e.msg}"

    lines = code.splitlines()
    visitor = _BugVisitor(lines)
    visitor.visit(tree)
    visitor.check_unused_imports()

    if not visitor.findings:
        return f"AST analysis of {filename}: No issues found."

    visitor.findings.sort(key=lambda f: (
        {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}.get(f["severity"], 5),
        f["line"],
    ))

    report = [f"AST analysis of {filename}: {len(visitor.findings)} issue(s) found\n"]
    for f in visitor.findings:
        report.append(
            f"[{f['severity'].upper()}] Line {f['line']} ({f['category']}): {f['message']}"
        )
        if f["snippet"]:
            report.append(f"  > {f['snippet']}")
        report.append("")

    return "\n".join(report)
