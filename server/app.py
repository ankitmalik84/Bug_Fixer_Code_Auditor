"""FastAPI server with SSE streaming for the Bug Fixer & Code Auditor agent."""

import asyncio
import os
import json
import logging
import threading
import uuid
import traceback
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from sse_starlette.sse import EventSourceResponse

import config
from agent.core import stream_audit, run_audit

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("audit-server")

app = FastAPI(title="Bug Fixer & Code Auditor", version="1.0.0")

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

REPORTS_DIR = Path(config.BASE_DIR) / "reports"
REPORTS_DIR.mkdir(exist_ok=True)
app.mount("/reports", StaticFiles(directory=str(REPORTS_DIR)), name="reports")


@app.get("/", response_class=HTMLResponse)
async def index():
    index_path = STATIC_DIR / "index.html"
    return HTMLResponse(content=index_path.read_text())


@app.post("/api/audit")
async def start_audit(request: Request):
    """Start a full audit (non-streaming). Returns the complete result."""
    body = await request.json()
    source = body.get("source", "").strip()

    if not source:
        return JSONResponse(
            status_code=400,
            content={"error": "No source provided. Send a GitHub URL, folder path, or code."},
        )

    thread_id = f"audit-{uuid.uuid4().hex[:8]}"
    logger.info("Starting non-streaming audit [%s] for: %s", thread_id, source[:100])

    try:
        result = run_audit(source, thread_id=thread_id)
        structured = result.get("structured_response")
        if structured:
            report = structured.model_dump() if hasattr(structured, "model_dump") else structured
        else:
            last_msg = result.get("messages", [{}])[-1]
            content = last_msg.content if hasattr(last_msg, "content") else str(last_msg)
            report = {"raw_response": content}

        logger.info("Audit [%s] completed successfully", thread_id)
        return JSONResponse(content={"thread_id": thread_id, "report": report})

    except Exception as e:
        logger.error("Audit [%s] failed: %s", thread_id, e, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"error": str(e), "traceback": traceback.format_exc()},
        )


@app.post("/api/audit/stream")
async def stream_audit_endpoint(request: Request):
    """Start a streaming audit via SSE. Sends real-time progress events."""
    body = await request.json()
    source = body.get("source", "").strip()

    if not source:
        return JSONResponse(
            status_code=400,
            content={"error": "No source provided."},
        )

    thread_id = f"audit-{uuid.uuid4().hex[:8]}"
    logger.info("Starting streaming audit [%s] for: %s", thread_id, source[:100])

    async def event_generator():
        yield {
            "event": "status",
            "data": json.dumps({"phase": "initializing", "message": "Cloning repository..."}),
        }

        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue()

        def _batch_progress(filename: str, current: int, total: int):
            """Called per-file during batch pre-analysis (runs in background thread)."""
            loop.call_soon_threadsafe(q.put_nowait, ("batch_progress", {
                "file": filename,
                "current": current,
                "total": total,
            }))

        def _blocking_stream():
            """Run batch pre-analysis + LLM agent stream in a background thread."""
            try:
                for event in stream_audit(
                    source,
                    thread_id=thread_id,
                    progress_callback=_batch_progress,
                ):
                    loop.call_soon_threadsafe(q.put_nowait, ("event", event))
                loop.call_soon_threadsafe(q.put_nowait, ("done", None))
            except Exception as e:
                loop.call_soon_threadsafe(q.put_nowait, ("error", e))

        thread = threading.Thread(target=_blocking_stream, daemon=True)
        thread.start()

        event_count = 0
        api_calls = 0
        tool_calls = 0
        start_time = asyncio.get_event_loop().time()

        batch_complete = False

        try:
            while True:
                msg_type, payload = await q.get()

                if msg_type == "done":
                    elapsed = round(asyncio.get_event_loop().time() - start_time, 1)
                    logger.info(
                        "Audit [%s] completed — %d events, %d API calls, %d tool calls, %.1fs",
                        thread_id, event_count, api_calls, tool_calls, elapsed,
                    )
                    yield {
                        "event": "complete",
                        "data": json.dumps({
                            "message": "Audit complete",
                            "total_events": event_count,
                            "api_calls": api_calls,
                            "tool_calls": tool_calls,
                            "elapsed_seconds": elapsed,
                        }),
                    }
                    break

                if msg_type == "error":
                    logger.error("Audit [%s] stream error: %s", thread_id, payload, exc_info=True)
                    yield {
                        "event": "error",
                        "data": json.dumps({
                            "error": str(payload),
                            "detail": traceback.format_exception(type(payload), payload, payload.__traceback__)[-1][:500] if payload else "",
                        }),
                    }
                    break

                if msg_type == "batch_progress":
                    yield {
                        "event": "batch_progress",
                        "data": json.dumps(payload),
                    }
                    if payload.get("current") == payload.get("total") and not batch_complete:
                        batch_complete = True
                        yield {
                            "event": "batch_complete",
                            "data": json.dumps({
                                "message": f"Batch pre-analysis complete — scanned {payload['total']} files",
                                "total_files": payload["total"],
                            }),
                        }
                        yield {
                            "event": "status",
                            "data": json.dumps({
                                "phase": "llm_review",
                                "message": "Starting LLM deep review...",
                            }),
                        }
                    continue

                event_count += 1

                if isinstance(payload, dict):
                    for node_name in payload:
                        if node_name == "model" or node_name.endswith(".model"):
                            api_calls += 1

                try:
                    parsed_events = _parse_stream_event(payload)
                    for event_data in parsed_events:
                        if event_data["event"] == "tool_call":
                            tool_calls += 1

                        logger.info(
                            "Audit [%s] #%d: %s — %s",
                            thread_id, event_count, event_data["event"],
                            _summarize_event(event_data),
                        )
                        yield {
                            "event": event_data["event"],
                            "data": json.dumps(event_data["data"]),
                        }

                    elapsed = round(asyncio.get_event_loop().time() - start_time, 1)
                    yield {
                        "event": "stats",
                        "data": json.dumps({
                            "api_calls": api_calls,
                            "tool_calls": tool_calls,
                            "events": event_count,
                            "elapsed_seconds": elapsed,
                        }),
                    }

                except Exception as parse_err:
                    logger.warning(
                        "Audit [%s] event #%d parse error: %s",
                        thread_id, event_count, parse_err,
                    )

        finally:
            thread.join(timeout=10)

    return EventSourceResponse(event_generator())


def _summarize_event(event_data: dict) -> str:
    """One-line summary for logging."""
    data = event_data.get("data", {})
    evt = event_data.get("event", "")
    if evt == "tool_call":
        return f"tool={data.get('tool', '?')}"
    if evt == "tool_result":
        return f"result({len(data.get('content', ''))} chars)"
    if evt == "agent_message":
        return f"message({len(data.get('content', ''))} chars)"
    if evt == "report":
        findings = data.get("findings", [])
        return f"report({len(findings)} findings)"
    if evt == "progress":
        return f"step={data.get('step', '?')}"
    return evt


def _parse_stream_event(event: dict) -> list[dict]:
    """Parse a LangGraph stream event into client-friendly format.

    Returns a list because one raw event may contain both messages AND structured_response.
    """
    results = []

    if not isinstance(event, dict):
        return results

    for node_name, node_data in event.items():
        if not isinstance(node_data, dict):
            continue

        structured = node_data.get("structured_response")
        if structured:
            report = structured.model_dump() if hasattr(structured, "model_dump") else structured
            
            # Generate PDF
            try:
                from agent.tools.pdf_generator import create_pdf_report
                import config
                reports_dir = os.path.join(config.BASE_DIR, "reports")
                pdf_url = create_pdf_report(report, reports_dir)
                report["pdf_url"] = pdf_url
            except Exception as e:
                logger.error(f"Failed to generate PDF: {e}")
                
            results.append({
                "event": "report",
                "data": report,
            })

        messages = node_data.get("messages", [])
        if not isinstance(messages, (list, tuple)):
            continue

        for msg in messages:
            if hasattr(msg, "tool_calls") and msg.tool_calls:
                for tc in msg.tool_calls:
                    tool_name = tc.get("name", "unknown") if isinstance(tc, dict) else getattr(tc, "name", "unknown")
                    tool_args = tc.get("args", {}) if isinstance(tc, dict) else getattr(tc, "args", {})

                    phase = _detect_phase(tool_name)
                    if phase:
                        results.append({
                            "event": "progress",
                            "data": {"step": phase["step"], "phase": phase["phase"], "detail": phase["detail"]},
                        })

                    results.append({
                        "event": "tool_call",
                        "data": {
                            "tool": tool_name,
                            "args": tool_args,
                            "node": node_name,
                        },
                    })
                continue

            content = msg.content if hasattr(msg, "content") else str(msg)
            msg_type = getattr(msg, "type", "unknown")

            if msg_type == "tool" and content:
                results.append({
                    "event": "tool_result",
                    "data": {
                        "content": content[:5000],
                        "node": node_name,
                    },
                })

            elif msg_type == "ai" and content:
                results.append({
                    "event": "agent_message",
                    "data": {
                        "content": content[:3000],
                        "node": node_name,
                    },
                })

    return results


def _detect_phase(tool_name: str) -> dict | None:
    """Map tool names to human-readable audit phases."""
    phases = {
        "write_todos": {"step": "planning", "phase": "Planning", "detail": "Creating audit plan..."},
        "load_repo": {"step": "scanning", "phase": "Scanning", "detail": "Scanning project files..."},
        "read_source_file": {"step": "reading", "phase": "Reading", "detail": "Reading source files..."},
        "get_findings_summary": {"step": "reviewing", "phase": "Reviewing", "detail": "Reviewing batch analysis summary..."},
        "read_findings": {"step": "reviewing", "phase": "Reviewing", "detail": "Querying pre-analyzed findings..."},
        "get_critical_files": {"step": "reviewing", "phase": "Reviewing", "detail": "Identifying critical files..."},
        "analyze_ast": {"step": "analyzing", "phase": "AST Analysis", "detail": "Running Python AST analysis..."},
        "scan_patterns": {"step": "analyzing", "phase": "Pattern Scan", "detail": "Scanning for vulnerability patterns..."},
        "run_linter": {"step": "linting", "phase": "Linting", "detail": "Running linter / security analysis..."},
        "scan_dependencies": {"step": "deps", "phase": "Dependency Scan", "detail": "Checking dependencies for CVEs..."},
        "analyze_imports": {"step": "imports", "phase": "Import Analysis", "detail": "Analyzing cross-file imports..."},
        "analyze_concurrency": {"step": "analyzing", "phase": "Concurrency Analysis", "detail": "Analyzing production readiness & concurrency..."},
        "task": {"step": "subagent", "phase": "Deep Analysis", "detail": "Delegating to specialist subagent..."},
    }
    return phases.get(tool_name)


@app.get("/api/health")
async def health():
    return {"status": "ok", "agent": "Bug Fixer & Code Auditor", "model": config.MODEL_NAME}
