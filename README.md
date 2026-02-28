# Bug Fixer & Code Auditor

A deep AI agent that audits codebases like a **senior software engineer with 15+ years of experience**. Powered by **Google Gemini 3.1 Pro** and the **LangChain Deep Agents SDK**.

## What It Does

- Accepts a **GitHub repo URL**, **local project folder**, or **pasted code snippet**
- **Phase 1 (Batch Pre-Analysis)**: Automatically scans **every file** with 120+ pattern rules, AST analysis, concurrency/production readiness analysis, dependency CVE checks, and import analysis — no LLM involved, findings saved to JSON on disk
- **Phase 2 (LLM Deep Review)**: The agent triages pre-analyzed findings, deep-reviews critical files for issues tools miss (logic errors, race conditions, architecture flaws), delegates to **5 specialized subagents** (including a System Architect for production readiness), and compiles a structured report
- Produces a severity-ranked JSON report with concrete fix suggestions
- Web dashboard with real-time SSE streaming — shows file-by-file scanning progress and LLM review steps
- CLI with rich terminal output

## Two-Phase Architecture

The key design: **separate automated scanning from LLM reasoning**.

| | Phase 1: Batch Pre-Analysis | Phase 2: LLM Deep Review |
|---|---|---|
| **Runs** | Before LLM starts | After batch is complete |
| **Engine** | Python tools directly (no API calls) | Gemini 3.1 Pro + 5 subagents |
| **Files covered** | All source files (100%) | Critical/High files only |
| **Output** | `audit_findings.json` on disk | Structured `AuditReport` |
| **Context cost** | Zero tokens | Summary + targeted queries |

### Why Two Phases?

- **100% file coverage** — batch scans every file, not just the ones the LLM picks
- **No context window waste** — tool outputs stay on disk, LLM sees only summaries
- **Findings persist** — JSON on disk survives context summarization
- **Faster** — scanning is I/O-bound, not API-bound; zero LLM calls for Phase 1
- **LLM focuses on what matters** — triaging findings, reading critical code, finding logic bugs that regex/AST can't catch

## Capabilities

### Batch Pre-Analysis Tools (Phase 1)

#### Pattern Scanning (`scan_patterns` — 120+ patterns)
- **Injection**: SQL, NoSQL, command, LDAP, XPath, SSTI (template injection), log injection
- **SSRF**: server-side request forgery via user-controlled URLs
- **Path Traversal**: file access with unsanitized user input, `os.path.join` attacks
- **XSS**: `innerHTML`, `document.write`, jQuery `.html()`, unescaped templates
- **Open Redirect**: redirect to user-controlled URLs
- **Auth/Session**: CORS wildcard, CSRF on state-changing endpoints, insecure cookies
- **JWT**: `none` algorithm, hardcoded secrets, disabled verification
- **Crypto**: weak hashing (MD5/SHA1), insecure random (`random` module, `Math.random`), ECB mode, hardcoded IV/nonce
- **Secrets**: hardcoded passwords, AWS keys, Google API keys, GitHub tokens, Slack tokens, connection strings with passwords, base64-encoded secrets
- **Deserialization**: pickle, unsafe YAML, marshal, node-serialize
- **Prototype Pollution**: `__proto__`, lodash deep merge with user input
- **ReDoS**: catastrophic regex backtracking, dynamic regex from user input
- **Docker**: running as root, `:latest` tag, COPY secrets into image
- **Config**: debug mode, 0.0.0.0 binding, exposed stack traces
- **Performance**: synchronous file I/O in async code, N+1 query patterns
- **Threading/Concurrency** (NEW): thread without join, lock without try/finally, shared globals in threads, goroutine leaks, nested synchronized blocks
- **Missing Timeouts** (NEW): `requests.*` without timeout, `fetch()` without AbortController, `subprocess.*` without timeout, socket without settimeout, DB connections without timeout, Go HTTP without client timeout, Axios without timeout
- **Connection Management** (NEW): SQLAlchemy without pool_size, Mongoose without poolSize, Redis without connection pool, new session per request, connection not closed, DB connection in loop
- **Reliability/Resilience** (NEW): network call in infinite loop, retry without backoff, silent exception in loop, no error logging in catch, missing circuit breaker
- **Graceful Shutdown** (NEW): missing SIGTERM handler (Python & Node.js), missing health endpoint, no cleanup on exit
- **Resource Exhaustion** (NEW): unbounded list growth, file handle in loop, thread/process creation in loop, unbounded goroutines/workers, memory cache without eviction, large file read into memory
- **Async Patterns** (NEW): asyncio.run in running loop, gather without return_exceptions, unclosed async generators, Promise without catch, unhandled async error

#### AST Bug Detection (`analyze_ast` — Python only)
- Mutable default arguments
- Bare `except:` and silent exception swallowing
- Missing `await` on coroutine calls
- `open()` without `with` (file descriptor leaks)
- `== None` instead of `is None`
- `is` comparison with non-None literals
- Unreachable code after `return`/`raise`/`break`/`continue`
- Inconsistent function returns
- `while True` without `break`
- Division by zero with literal 0
- `range(len(...))` anti-pattern
- Wildcard imports, unused imports
- `eval()`/`exec()`/`compile()` usage

#### Concurrency & Production Analysis (`analyze_concurrency` — Python only, NEW)
- **Thread safety**: thread creation without daemon flag, shared mutable globals in thread targets, missing lock protection
- **Deadlock detection**: nested lock acquisition, multiple locks acquired in different orders
- **Async hazards**: blocking calls (`time.sleep`, `requests.*`, `subprocess.*`, `open()`) inside `async def`, `asyncio.gather` without `return_exceptions`
- **Resource lifecycle**: DB connections / HTTP sessions opened but never closed (no `with` or `.close()`)
- **Missing timeouts**: `requests.*` without timeout, subprocess without timeout, socket without settimeout
- **Pool management**: `ThreadPoolExecutor`/`ProcessPoolExecutor` without explicit worker limit
- **Signal handling**: missing SIGTERM/atexit handlers in main modules

#### Dependency Scanning (`scan_dependencies`)
- Unpinned versions in `requirements.txt`, `package.json`, `Pipfile.lock`
- Known CVEs via `pip-audit` integration
- `npm audit` integration for Node.js projects
- Risky package warnings (PyYAML, lxml, Jinja2, etc.)

#### Cross-File Analysis (`analyze_imports` — Python only)
- Circular import detection
- Missing module detection
- Python builtin name shadowing

### LLM Deep Review Tools (Phase 2)

#### Findings Query Tools (new)
- `get_findings_summary` — overview of all pre-analyzed findings (severity counts, top files)
- `read_findings` — filtered query by severity, category, or file
- `get_critical_files` — ranked list of files with Critical/High findings

#### Source Review
- `read_source_file` — read files with line numbers for manual LLM review
- `load_repo` — scan project structure (usually not needed in Phase 2)

## Subagents

All subagents have access to the findings query tools — they can read pre-analyzed results instead of re-scanning.

| Subagent | Focus Area |
|----------|------------|
| **Bug Detector** | Logic errors, null refs, race conditions, missing await, circular imports, resource leaks |
| **Security Auditor** | OWASP Top 10, injection, SSRF, JWT, CORS, secrets, CVEs, Bandit analysis |
| **Performance Analyzer** | N+1 queries, memory leaks, blocking I/O, ReDoS, algorithmic complexity |
| **Style Checker** | Linting, complexity, naming, dead code, unused imports, module organization |
| **System Architect** (NEW) | Concurrency bugs, threading/deadlocks, async hazards, connection leaks, missing timeouts, retry/resilience, graceful shutdown, resource exhaustion |

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure your API key

```bash
cp .env.example .env
# Edit .env and set your GOOGLE_API_KEY
```

Get your API key from [Google AI Studio](https://aistudio.google.com/app/apikey).

### 3. Run the web dashboard

```bash
python run.py serve
```

Open http://localhost:8000 in your browser.

### 4. Or use the CLI

```bash
# Audit a GitHub repo
python run.py audit https://github.com/user/repo

# Audit a local project
python run.py audit /path/to/your/project

# Save report as JSON
python run.py audit /path/to/project -o report.json
```

## Architecture

```mermaid
flowchart TD
    A["Input Source"] -->|GitHub URL| B["Clone Repo → .clones/bugfixer_*"]
    A -->|Local Folder| C["Read Local Path"]
    A -->|Code Snippet| D["Inline Code — skip batch"]

    B --> BA["Phase 1: Batch Pre-Analysis"]
    C --> BA

    subgraph batch ["Phase 1 — No LLM, No API Calls"]
        BA --> BA1["Walk all source files"]
        BA1 --> BA2["scan_patterns — 120+ regex rules per file"]
        BA1 --> BA3["analyze_ast — Python AST per file"]
        BA1 --> BA6["analyze_concurrency — production readiness per Python file"]
        BA1 --> BA4["scan_dependencies — CVE + version check"]
        BA1 --> BA5["analyze_imports — circular deps"]
        BA2 --> BAJ["Write audit_findings.json"]
        BA3 --> BAJ
        BA6 --> BAJ
        BA4 --> BAJ
        BA5 --> BAJ
    end

    BAJ --> SUM["Summary → LLM"]
    D --> LLM

    subgraph llm_phase ["Phase 2 — LLM Deep Review"]
        SUM --> LLM["Deep Agent — Gemini 3.1 Pro"]
        LLM --> Q1["get_findings_summary"]
        LLM --> Q2["read_findings — filter by severity/category"]
        LLM --> Q3["get_critical_files — rank by severity"]
        LLM --> RF["read_source_file — deep review critical files"]
        LLM --> SUB["Delegate to Subagents"]
        SUB --> S1["Bug Detector"]
        SUB --> S2["Security Auditor"]
        SUB --> S3["Performance Analyzer"]
        SUB --> S4["Style Checker"]
        SUB --> S5["System Architect"]
    end

    LLM --> J["Deduplicate + Compile"]
    J --> K["Structured AuditReport — JSON"]
    K --> K1["summary: health, counts, languages"]
    K --> K2["findings: file, line, severity, category, fix"]
    K --> K3["top_recommendations: prioritized action items"]

    B -.->|"finally: cleanup"| L["Delete Clone Directory"]

    style A fill:#4a9eff,stroke:#2d7cd6,color:#fff
    style BA fill:#f59e0b,stroke:#d97706,color:#000
    style LLM fill:#7c3aed,stroke:#5b21b6,color:#fff
    style K fill:#059669,stroke:#047857,color:#fff
    style L fill:#ef4444,stroke:#dc2626,color:#fff
    style BAJ fill:#f59e0b,stroke:#d97706,color:#000
    style S1 fill:#f59e0b,stroke:#d97706,color:#000
    style S2 fill:#ef4444,stroke:#dc2626,color:#fff
    style S3 fill:#3b82f6,stroke:#2563eb,color:#fff
    style S4 fill:#8b5cf6,stroke:#7c3aed,color:#fff
    style S5 fill:#059669,stroke:#047857,color:#fff
    style BA6 fill:#f59e0b,stroke:#d97706,color:#000
```

### How It Flows

```
 User Input                    Server                           Engine
 ──────────                    ──────                           ──────
 GitHub URL ──┐
 Local Path ──┼──► FastAPI ──► Phase 1: Batch Pre-Analysis (no LLM)
 Code Paste ──┘    (SSE)           │
                     │             ├─► Walk all source files
                     │             ├─► scan_patterns on each file (120+ regex)
                     │             ├─► analyze_ast on Python files (15+ checks)
                     │             ├─► analyze_concurrency on Python files (production readiness)
                     │             ├─► scan_dependencies (CVEs + versions)
                     │             ├─► analyze_imports (circular deps)
                     │             └─► Write audit_findings.json
                     │
                streaming      Phase 2: LLM Deep Review (Gemini 3.1 Pro)
                progress           │
                     │             ├─► get_findings_summary → overview
                     │             ├─► read_findings(severity=Critical) → triage
                     │             ├─► get_critical_files → ranked file list
                     │             ├─► read_source_file → deep review
                     │             │
                     │             ├─► Bug Detector subagent
                     │             ├─► Security Auditor subagent
                     │             ├─► Performance Analyzer subagent
                     │             ├─► Style Checker subagent
                     │             ├─► System Architect subagent (production readiness)
                     │             │
                  streaming       └─► Deduplicate + Rank ──► AuditReport (JSON)
                  events ◄──────────────────────────────────────┘
```

## Tools Reference

| Tool | Phase | Purpose |
|------|-------|---------|
| `run_batch_analysis` | 1 | Orchestrates full batch scan — walks files, runs all tools, writes `audit_findings.json` |
| `scan_patterns` | 1 | 120+ regex patterns for security, production, and bug patterns across all languages |
| `analyze_ast` | 1 | AST-based Python analysis — 15+ bug patterns |
| `analyze_concurrency` | 1 | AST-based Python concurrency & production readiness analysis |
| `scan_dependencies` | 1 | Scan dependency manifests for CVEs, unpinned versions, risky packages |
| `analyze_imports` | 1 | Cross-file Python import graph analysis |
| `get_findings_summary` | 2 | Query overview of all pre-analyzed findings |
| `read_findings` | 2 | Filter findings by severity, category, or file |
| `get_critical_files` | 2 | Ranked list of files with Critical/High findings |
| `load_repo` | 2 | Scan project directory structure |
| `read_source_file` | 2 | Read source files with line numbers for deep LLM review |
| `run_linter` | 2 | Run flake8, pylint, or Bandit on Python code (supplemental) |

## Project Structure

```
Bug_Fixer_&_Code_Auditor/
├── run.py                          # Entry point (serve / audit)
├── config.py                       # Environment config and file detection rules
├── requirements.txt                # Python dependencies
├── .env.example                    # Environment variable template
├── .gitignore                      # Ignores .clones/, venv, __pycache__, etc.
├── agent/
│   ├── core.py                     # Deep agent creation, batch analysis orchestration, audit lifecycle
│   ├── system_prompt.py            # Senior engineer persona — Phase 2 workflow
│   ├── schemas.py                  # Pydantic models (AuditReport, Finding, AuditSummary)
│   ├── subagents.py                # 5 specialized subagents (incl. System Architect)
│   └── tools/
│       ├── batch_analyzer.py       # Phase 1: batch pre-analysis engine (scans all files, writes JSON)
│       ├── findings_store.py       # Phase 2: query tools for audit_findings.json
│       ├── repo_loader.py          # Clone repos, scan dirs, read files
│       ├── ast_analyzer.py         # Python AST bug detection (15+ patterns)
│       ├── concurrency_analyzer.py # Python AST concurrency & production readiness analysis
│       ├── pattern_scanner.py      # 120+ regex patterns (security, production, bugs)
│       ├── lint_runner.py          # flake8/pylint/bandit + dependency scanning
│       └── import_analyzer.py      # Cross-file import graph analysis
├── server/
│   ├── app.py                      # FastAPI endpoints, SSE streaming, batch progress events
│   └── static/
│       ├── index.html              # Web dashboard with batch tracker + plan tracker
│       ├── style.css               # Dark theme styles
│       └── app.js                  # Client-side logic (batch progress, plan tracker, activity log)
└── cli/
    └── main.py                     # Rich terminal CLI
```

## Web Dashboard

The dashboard shows two distinct progress sections:

1. **Phase 1: Batch Pre-Analysis** — file-by-file progress bar as each source file is scanned (no LLM)
2. **Phase 2: LLM Deep Review** — step-by-step plan tracker showing the agent's review progress

Plus:
- **Stats bar** — real-time API call count, tool call count, elapsed time
- **Activity log** — collapsible entries for tool calls, results, subagent messages
- **Report section** — severity cards, findings list with filters, executive summary, fix suggestions

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `GOOGLE_API_KEY` | Yes | Google AI API key for Gemini |
| `GEMINI_MODEL` | No | Model ID (default: `google_genai:gemini-3.1-pro-preview`). Examples: `google_genai:gemini-3.1-pro-preview`, `google_genai:gemini-2.5-pro` |
| `GITHUB_TOKEN` | No | GitHub token for cloning private repos |
| `HOST` | No | Server host (default: `0.0.0.0`) |
| `PORT` | No | Server port (default: `8000`) |

## Supported Languages

The scanner supports files in **40+ extensions** including Python, JavaScript, TypeScript, Java, Go, Rust, Ruby, PHP, C/C++, C#, Swift, Kotlin, Scala, Shell, SQL, HTML, CSS, YAML, JSON, TOML, Terraform, and more — plus extensionless files like Dockerfile, Makefile, and Jenkinsfile.

## GitHub Repo Lifecycle

When auditing a GitHub URL:
1. Repo is cloned to `.clones/bugfixer_<id>/` inside the project directory
2. **Phase 1**: Batch pre-analysis scans every file, writes `audit_findings.json` into the clone dir
3. **Phase 2**: Agent is created with `FilesystemBackend`, triages findings, deep-reviews critical files
4. Clone directory is deleted in a `finally` block — guaranteed cleanup even on errors

## Findings Persistence

All Phase 1 findings are written to `audit_findings.json` inside the project directory:

```json
{
  "project": "/path/to/project",
  "scanned_at": "2026-02-28T18:00:00Z",
  "total_files": 43,
  "total_lines": 9094,
  "languages": {"JavaScript": 38, "JSON": 2, "Markdown": 2},
  "total_findings": 127,
  "findings": [
    {
      "file": "controllers/Auth.js",
      "line": 45,
      "severity": "Critical",
      "category": "security",
      "tool": "scan_patterns",
      "name": "JWT None Algorithm",
      "message": "JWT 'none' algorithm allows token forgery...",
      "snippet": "jwt.sign(payload, secret, {algorithm: 'none'})"
    }
  ],
  "dependency_issues": [...],
  "import_issues": [...]
}
```

The LLM queries this file through `get_findings_summary()`, `read_findings()`, and `get_critical_files()` — never loading all findings into its context window at once.
