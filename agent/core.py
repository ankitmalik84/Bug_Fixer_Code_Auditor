"""Core deep agent setup: creates the Bug Fixer & Code Auditor agent with Gemini 3.1 Pro."""

import os
import config

os.environ.setdefault("GOOGLE_API_KEY", config.GOOGLE_API_KEY)

from deepagents import create_deep_agent
from deepagents.backends import FilesystemBackend
from langgraph.checkpoint.memory import MemorySaver

from agent.system_prompt import SYSTEM_PROMPT
from agent.schemas import AuditReport
from agent.subagents import ALL_SUBAGENTS
from agent.tools.repo_loader import (
    load_repo,
    read_source_file,
    clone_github_repo,
    remove_clone,
)
from agent.tools.ast_analyzer import analyze_ast
from agent.tools.pattern_scanner import scan_patterns
from agent.tools.lint_runner import run_linter, scan_dependencies
from agent.tools.import_analyzer import analyze_imports
from agent.tools.concurrency_analyzer import analyze_concurrency
from agent.tools.findings_store import (
    get_findings_summary,
    read_findings,
    get_critical_files,
)
from agent.tools.batch_analyzer import run_batch_analysis


def create_auditor_agent(project_root: str | None = None):
    """Create and return the Bug Fixer & Code Auditor deep agent.

    Args:
        project_root: Root directory for the FilesystemBackend.
                      The agent gets read access to this directory tree.
                      If None, uses ephemeral state backend (default).

    Returns:
        A compiled LangGraph agent ready to invoke.
    """
    tools = [
        load_repo,
        read_source_file,
        analyze_ast,
        analyze_concurrency,
        scan_patterns,
        run_linter,
        scan_dependencies,
        analyze_imports,
        get_findings_summary,
        read_findings,
        get_critical_files,
    ]

    kwargs = {
        "model": config.MODEL_NAME,
        "tools": tools,
        "system_prompt": SYSTEM_PROMPT,
        "subagents": ALL_SUBAGENTS,
        "response_format": AuditReport,
        "checkpointer": MemorySaver(),
    }

    if project_root and os.path.isdir(project_root):
        kwargs["backend"] = FilesystemBackend(
            root_dir=project_root,
            virtual_mode=True,
        )

    agent = create_deep_agent(**kwargs)
    return agent


def _resolve_source(
    source: str,
    progress_callback=None,
) -> tuple[str, str | None, str]:
    """Determine source type, run batch pre-analysis, and prepare the agent message.

    Returns:
        (project_root, clone_dir_to_cleanup, user_message)
        clone_dir_to_cleanup is set only for GitHub repos (needs removal after audit).
    """
    source = source.strip()
    is_url = source.startswith("http://") or source.startswith("https://")

    if is_url and "github.com" in source:
        clone_dir = clone_github_repo(source)
        batch_summary = run_batch_analysis(clone_dir, progress_callback=progress_callback)
        message = _build_agent_message(source, clone_dir, batch_summary)
        return clone_dir, clone_dir, message

    elif os.path.isdir(source):
        batch_summary = run_batch_analysis(source, progress_callback=progress_callback)
        message = _build_agent_message(source, source, batch_summary)
        return source, None, message

    else:
        message = (
            "Audit the following code snippet:\n\n"
            f"```\n{source}\n```\n\n"
            "Run analyze_ast, scan_patterns, and run_linter on this code. "
            "Produce a structured AuditReport with all findings prioritized by severity."
        )
        return None, None, message


def _build_agent_message(source: str, project_root: str, batch_summary: str) -> str:
    return (
        f"Audit of: {source}\n"
        f"Project root: {project_root}\n\n"
        f"--- BATCH PRE-ANALYSIS COMPLETE ---\n"
        f"{batch_summary}\n"
        f"--- END BATCH PRE-ANALYSIS ---\n\n"
        "Phase 1 (batch pre-analysis) is done. All files have been scanned by "
        "automated tools and findings are saved to audit_findings.json.\n\n"
        "Your job is Phase 2 — deep review and report:\n"
        "1. Create your audit plan with write_todos\n"
        "2. Use get_findings_summary() to review the overview\n"
        "3. Use read_findings(severity='Critical') and read_findings(severity='High') "
        "to review the most severe issues\n"
        "4. Use get_critical_files() to identify files needing deep LLM review\n"
        "5. Use read_source_file on the most affected files for manual review\n"
        "6. Delegate to subagents with specific file + finding context\n"
        "7. Filter false positives, add your own findings (logic errors, "
        "architecture issues), compile AuditReport"
    )


def run_audit(source: str, thread_id: str = "audit-1") -> dict:
    """Run a full audit on a source (GitHub URL, local path, or code snippet).

    Lifecycle for GitHub repos:
        1. Clone repo to .clones/bugfixer_<id>/
        2. Run batch pre-analysis (no LLM)
        3. Create agent with FilesystemBackend(root_dir=clone_dir)
        4. Agent triages pre-analyzed findings and compiles report
        5. Remove clone directory (always, even on error)

    Args:
        source: GitHub repo URL, local folder path, or raw code string.
        thread_id: Unique thread identifier for the agent session.

    Returns:
        The full agent result dict including structured_response.
    """
    project_root, clone_dir, message = _resolve_source(source)

    try:
        agent = create_auditor_agent(project_root=project_root)
        result = agent.invoke(
            {"messages": [{"role": "user", "content": message}]},
            config={"configurable": {"thread_id": thread_id}},
        )
        return result
    finally:
        if clone_dir:
            remove_clone(clone_dir)


def stream_audit(source: str, thread_id: str = "audit-1", progress_callback=None):
    """Stream audit events for real-time UI updates.

    Same lifecycle as run_audit but yields streaming events.
    Batch pre-analysis runs first (progress_callback fires per file),
    then the LLM agent streams events.

    Args:
        source: GitHub repo URL, local folder path, or raw code string.
        thread_id: Unique thread identifier for the agent session.
        progress_callback: Optional fn(filename, current, total) for batch progress.

    Yields:
        Event dicts from the agent's streaming execution.
    """
    project_root, clone_dir, message = _resolve_source(
        source, progress_callback=progress_callback,
    )

    try:
        agent = create_auditor_agent(project_root=project_root)
        for event in agent.stream(
            {"messages": [{"role": "user", "content": message}]},
            config={"configurable": {"thread_id": thread_id}},
            stream_mode="updates",
        ):
            yield event
    finally:
        if clone_dir:
            remove_clone(clone_dir)
