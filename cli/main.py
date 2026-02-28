"""CLI interface for the Bug Fixer & Code Auditor agent."""

import json
import sys

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.live import Live
from rich.spinner import Spinner
from rich.markdown import Markdown

console = Console()

SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "bold yellow",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}

CATEGORY_ICONS = {
    "security": "\U0001F6E1",
    "bug": "\U0001F41B",
    "performance": "\u26A1",
    "quality": "\u2728",
}


def print_banner():
    console.print()
    console.print(
        Panel(
            "[bold white]Bug Fixer & Code Auditor[/]\n"
            "[dim]Powered by Gemini 3.1 Pro + Deep Agents SDK[/]",
            border_style="blue",
            padding=(1, 2),
        )
    )
    console.print()


def print_finding(finding: dict, index: int):
    sev = finding.get("severity", "info").lower()
    cat = finding.get("category", "quality").lower()
    color = SEVERITY_COLORS.get(sev, "white")
    icon = CATEGORY_ICONS.get(cat, "\u2022")

    console.print(
        f"  [bold]{index}.[/] [{color}][{finding['severity'].upper()}][/] "
        f"{icon} [bold]{finding.get('title', 'Finding')}[/]"
    )
    console.print(
        f"     [dim]{finding.get('file', '?')}:{finding.get('line', '?')}[/]"
    )
    console.print(f"     {finding.get('description', '')}")

    if finding.get("fix_suggestion"):
        console.print(f"     [green]Fix:[/] {finding['fix_suggestion']}")

    if finding.get("reference"):
        console.print(f"     [dim italic]{finding['reference']}[/]")
    console.print()


def print_report(report: dict):
    summary = report.get("summary", {})

    # Summary table
    table = Table(title="Audit Summary", border_style="blue", show_header=True)
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")

    table.add_row("Project", report.get("project_name", "Unknown"))
    table.add_row("Files Scanned", str(summary.get("total_files_scanned", 0)))
    table.add_row("Total Findings", str(summary.get("total_findings", 0)))
    table.add_row(
        "Health",
        Text(summary.get("overall_health", "Unknown"), style=(
            "bold red" if summary.get("overall_health") == "Critical"
            else "bold yellow" if summary.get("overall_health") == "At Risk"
            else "bold green"
        )),
    )
    table.add_row("[bold red]Critical[/]", str(summary.get("critical_count", 0)))
    table.add_row("[bold yellow]High[/]", str(summary.get("high_count", 0)))
    table.add_row("[yellow]Medium[/]", str(summary.get("medium_count", 0)))
    table.add_row("[cyan]Low[/]", str(summary.get("low_count", 0)))
    table.add_row("[dim]Info[/]", str(summary.get("info_count", 0)))

    if summary.get("languages_detected"):
        table.add_row("Languages", ", ".join(summary["languages_detected"]))

    console.print(table)
    console.print()

    # Executive summary
    if summary.get("executive_summary"):
        console.print(
            Panel(
                summary["executive_summary"],
                title="Executive Summary",
                border_style="blue",
            )
        )
        console.print()

    # Findings
    findings = report.get("findings", [])
    if findings:
        console.print(f"[bold]Findings ({len(findings)}):[/]\n")
        for i, f in enumerate(findings, 1):
            print_finding(f, i)

    # Recommendations
    recs = report.get("top_recommendations", [])
    if recs:
        console.print("[bold]Top Recommendations:[/]\n")
        for i, rec in enumerate(recs, 1):
            console.print(f"  [blue]{i}.[/] {rec}")
        console.print()


def run_cli_audit(source: str, output_json: str | None = None):
    """Run an audit from the CLI with rich output."""
    from agent.core import stream_audit, run_audit

    print_banner()
    console.print(f"[bold]Auditing:[/] {source}\n")

    with console.status("[bold blue]Running deep audit...", spinner="dots"):
        result = run_audit(source)

    structured = result.get("structured_response")
    if structured:
        report = structured.model_dump() if hasattr(structured, "model_dump") else structured
        print_report(report)

        if output_json:
            with open(output_json, "w") as f:
                json.dump(report, f, indent=2)
            console.print(f"\n[dim]Report saved to {output_json}[/]")
    else:
        last_msg = result.get("messages", [{}])[-1]
        content = last_msg.content if hasattr(last_msg, "content") else str(last_msg)
        console.print(Panel(Markdown(content), title="Audit Result", border_style="blue"))
