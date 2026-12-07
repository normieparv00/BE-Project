"""Command-line interface for the multi-agent security code review pipeline."""

import argparse
import importlib.util
import logging
import shutil
import sys
from typing import Dict, List, Sequence

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from app.config import get_settings
from app.models.schemas import (
    FixSuggestion,
    NormalizedFinding,
    ReviewResult,
    Severity,
    TriageResult,
    TriageVerdict,
)
from app.services.ollama import OllamaService
from app.workflow import ReviewGraph

SEVERITY_ORDER: Dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _severity_rank(severity: Severity) -> int:
    return SEVERITY_ORDER.get(severity, 99)


def render_report(result: ReviewResult, console: Console) -> None:
    """Render a severity-ordered CLI report for human review."""
    console.print(
        Panel.fit(
            f"[bold]Target:[/bold] {result.target_path}\n"
            f"[bold]Status:[/bold] {result.status}\n"
            f"[bold]Scanner Findings:[/bold] {result.total_scanner_findings} | "
            f"[bold]Triaged:[/bold] {result.total_triaged} | "
            f"[bold red]Confirmed TP:[/bold red] {result.total_confirmed_vulnerabilities} | "
            f"[bold green]False Positives:[/bold green] {result.total_false_positives} | "
            f"[bold yellow]Unclassified:[/bold yellow] {result.total_unclassified}",
            title="Security Code Review Summary",
        )
    )

    if result.errors:
        for err in result.errors:
            console.print(f"[bold red]Error:[/bold red] {err}")

    if not result.findings:
        console.print("[green]No security findings reported by static scanner.[/green]")
        return

    triage_map: Dict[str, TriageResult] = {t.finding_id: t for t in result.triage_results}
    fix_map: Dict[str, FixSuggestion] = {f.finding_id: f for f in result.fix_suggestions}

    sorted_findings = sorted(
        result.findings,
        key=lambda f: (
            _severity_rank(triage_map[f.id].severity if f.id in triage_map else f.severity),
            f.file_path,
            f.line_number,
        ),
    )

    table = Table(title="Findings Overview (Severity-Ordered)")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Type")
    table.add_column("Location")
    table.add_column("Verdict", no_wrap=True)

    for finding in sorted_findings:
        triage = triage_map.get(finding.id)
        eff_severity = triage.severity if triage else finding.severity
        if triage is None:
            verdict_str = "NOT TRIAGED"
        elif triage.verdict == TriageVerdict.UNCLASSIFIED:
            verdict_str = "[yellow]UNCLASSIFIED[/yellow]"
        elif triage.is_true_positive:
            verdict_str = "[red]TRUE POSITIVE[/red]"
        else:
            verdict_str = "[green]FALSE POSITIVE[/green]"

        table.add_row(
            finding.id,
            eff_severity.value,
            finding.rule_id,
            finding.vulnerability_type,
            f"{finding.file_path}:{finding.line_number}",
            verdict_str,
        )

    console.print(table)

    # Detailed sections: Confirmed TPs with fixes, then FPs & Unclassified
    for finding in sorted_findings:
        triage = triage_map.get(finding.id)
        if not triage:
            continue
        fix = fix_map.get(finding.id)
        if triage.is_true_positive and triage.verdict != TriageVerdict.UNCLASSIFIED:
            body = (
                f"[bold]Location:[/bold] {finding.file_path}:{finding.line_number}\n"
                f"[bold]Triage Reasoning:[/bold] {triage.reasoning}"
            )
            if fix:
                body += (
                    f"\n[bold]Remediation ({fix.remediation_strategy}):[/bold] {fix.explanation}\n"
                    f"[bold]Suggested Code (review before applying):[/bold]\n{fix.suggested_code}"
                )
            console.print(Panel(body, title=f"[red]Confirmed: {finding.vulnerability_type} ({finding.id})[/red]"))
        elif triage.verdict == TriageVerdict.UNCLASSIFIED:
            console.print(
                Panel(
                    f"[bold]Location:[/bold] {finding.file_path}:{finding.line_number}\n"
                    f"[bold]Reason:[/bold] {triage.reasoning}",
                    title=f"[yellow]Unclassified: {finding.vulnerability_type} ({finding.id})[/yellow]",
                )
            )
        else:
            console.print(
                Panel(
                    f"[bold]Location:[/bold] {finding.file_path}:{finding.line_number}\n"
                    f"[bold]Reason:[/bold] {triage.reasoning}",
                    title=f"[green]False Positive: {finding.vulnerability_type} ({finding.id})[/green]",
                )
            )


def run_environment_check(console: Console) -> int:
    """Verify local Bandit and Ollama availability."""
    settings = get_settings()
    bandit_bin = shutil.which(settings.bandit_path)
    bandit_module = importlib.util.find_spec("bandit") is not None
    console.print(
        f"[bold]Bandit ({settings.bandit_path}):[/bold] "
        + (
            f"[green]Found at {bandit_bin}[/green]"
            if bandit_bin
            else (
                f"[green]Available via {sys.executable} -m bandit[/green]"
                if bandit_module
                else "[red]Not found on PATH[/red]"
            )
        )
    )

    ollama = OllamaService()
    health = ollama.check_health()
    if health.get("available"):
        models = ollama.list_installed_models()
        console.print(
            f"[bold]Ollama ({settings.ollama_base_url}):[/bold] "
            f"[green]Running (v{health.get('version')})[/green]"
        )
        console.print(f"[bold]Configured Model:[/bold] {settings.ollama_model}")
        console.print(f"[bold]Installed Models:[/bold] {', '.join(models) if models else 'None pulled yet'}")
    else:
        console.print(f"[bold]Ollama ({settings.ollama_base_url}):[/bold] [yellow]{health.get('error')}[/yellow]")

    return 0 if bandit_bin else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Multi-Agent LLM System for Security-Oriented Automated Code Review (Stage I CLI)"
    )
    parser.add_argument(
        "target_path",
        nargs="?",
        help="Path to Python file or directory to review",
    )
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Run static scanner (Bandit) only without LLM triage or fix generation",
    )
    parser.add_argument(
        "--include-semgrep",
        action="store_true",
        help="Also run Semgrep alongside Bandit (experimental/optional)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check local environment (Bandit and Ollama availability)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s | %(name)s | %(message)s",
    )

    console = Console()

    if args.check:
        return run_environment_check(console)

    if not args.target_path:
        parser.print_help()
        return 2

    workflow = ReviewGraph()
    result = workflow.invoke(
        target_path=args.target_path,
        include_bandit=True,
        include_semgrep=args.include_semgrep,
        scan_only=args.scan_only,
    )
    render_report(result, console)
    return 1 if result.status == "failed" else 0


if __name__ == "__main__":
    sys.exit(main())
