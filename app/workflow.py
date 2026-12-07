"""LangGraph multi-agent orchestration workflow for security code review."""

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, TypedDict

try:
    from langgraph.graph import END, StateGraph

    _LANGGRAPH_AVAILABLE = True
    _LANGGRAPH_IMPORT_ERROR: Optional[Exception] = None
except ImportError as exc:  # pragma: no cover - environment/OS policy fallback
    END = "__end__"
    StateGraph = None  # type: ignore[assignment]
    _LANGGRAPH_AVAILABLE = False
    _LANGGRAPH_IMPORT_ERROR = exc

from app.agents.fix_suggestion import FixSuggestionAgent
from app.agents.scanner import ScannerAgent
from app.agents.triage import TriageAgent
from app.models.schemas import (
    FixSuggestion,
    NormalizedFinding,
    ReviewResult,
    TriageResult,
    TriageVerdict,
)

logger = logging.getLogger(__name__)


class PipelineState(TypedDict, total=False):
    """Shared state passed across LangGraph nodes during a review run."""

    target_path: str
    include_bandit: bool
    include_semgrep: bool
    scan_only: bool
    findings: List[NormalizedFinding]
    triage_results: List[TriageResult]
    fix_suggestions: List[FixSuggestion]
    errors: List[str]
    status: str


class ReviewGraph:
    """Coordinates ScannerAgent, TriageAgent, and FixSuggestionAgent using LangGraph."""

    def __init__(
        self,
        scanner_agent: Optional[ScannerAgent] = None,
        triage_agent: Optional[TriageAgent] = None,
        fix_agent: Optional[FixSuggestionAgent] = None,
    ) -> None:
        self.scanner_agent = scanner_agent or ScannerAgent()
        self.triage_agent = triage_agent or TriageAgent()
        self.fix_agent = fix_agent or FixSuggestionAgent()
        self._graph = self._build_graph()

    @staticmethod
    def _resolve_base_dir(target_path: str) -> Optional[str]:
        target = Path(target_path)
        if not target.exists():
            return None
        return str(target if target.is_dir() else target.parent)

    def _scan_node(self, state: PipelineState) -> Dict[str, Any]:
        target_path = state["target_path"]
        include_bandit = state.get("include_bandit", True)
        include_semgrep = state.get("include_semgrep", False)

        findings, scan_errors = self.scanner_agent.scan(
            target_path=target_path,
            include_semgrep=include_semgrep,
            include_bandit=include_bandit,
        )
        errors = list(state.get("errors", []))
        errors.extend(scan_errors)

        status = "scanned"
        if not findings and scan_errors:
            status = "failed"
        elif state.get("scan_only", False) or not findings:
            status = "completed"

        return {
            "findings": findings,
            "errors": errors,
            "status": status,
        }

    def _triage_node(self, state: PipelineState) -> Dict[str, Any]:
        findings = state.get("findings", [])
        base_dir = self._resolve_base_dir(state["target_path"])

        triage_results, triage_errors = self.triage_agent.triage_all(
            findings=findings,
            base_dir=base_dir,
        )
        errors = list(state.get("errors", []))
        errors.extend(triage_errors)

        return {
            "triage_results": triage_results,
            "errors": errors,
            "status": "triaged" if triage_results else "completed_with_errors",
        }

    def _fix_node(self, state: PipelineState) -> Dict[str, Any]:
        findings = state.get("findings", [])
        triage_results = state.get("triage_results", [])
        base_dir = self._resolve_base_dir(state["target_path"])

        fix_suggestions, fix_errors = self.fix_agent.suggest_fixes(
            findings=findings,
            triage_results=triage_results,
            base_dir=base_dir,
        )
        errors = list(state.get("errors", []))
        errors.extend(fix_errors)

        return {
            "fix_suggestions": fix_suggestions,
            "errors": errors,
            "status": "completed",
        }

    @staticmethod
    def _route_after_scan(state: PipelineState) -> str:
        if state.get("scan_only", False):
            return END
        if not state.get("findings"):
            return END
        return "triage"

    @staticmethod
    def _route_after_triage(state: PipelineState) -> str:
        triage_results = state.get("triage_results", [])
        has_confirmed = any(
            t.is_true_positive and t.verdict != TriageVerdict.UNCLASSIFIED
            for t in triage_results
        )
        if not has_confirmed:
            return END
        return "fix"

    def _build_graph(self):
        if not _LANGGRAPH_AVAILABLE or StateGraph is None:
            logger.warning(
                "LangGraph unavailable (%s); using built-in sequential state runner.",
                _LANGGRAPH_IMPORT_ERROR,
            )
            return None

        graph = StateGraph(PipelineState)
        graph.add_node("scan", self._scan_node)
        graph.add_node("triage", self._triage_node)
        graph.add_node("fix", self._fix_node)

        graph.set_entry_point("scan")
        graph.add_conditional_edges(
            "scan",
            self._route_after_scan,
            {"triage": "triage", END: END},
        )
        graph.add_conditional_edges(
            "triage",
            self._route_after_triage,
            {"fix": "fix", END: END},
        )
        graph.add_edge("fix", END)

        return graph.compile()

    def _run_fallback(self, state: PipelineState) -> PipelineState:
        """Execute the same state transitions when LangGraph DLLs are blocked."""
        current: PipelineState = dict(state)
        current.update(self._scan_node(current))
        if self._route_after_scan(current) == END:
            return current

        current.update(self._triage_node(current))
        if self._route_after_triage(current) == END:
            return current

        current.update(self._fix_node(current))
        return current

    def invoke(
        self,
        target_path: str,
        include_bandit: bool = True,
        include_semgrep: bool = False,
        scan_only: bool = False,
    ) -> ReviewResult:
        """Execute the review pipeline for the given file or directory path."""
        initial_state: PipelineState = {
            "target_path": target_path,
            "include_bandit": include_bandit,
            "include_semgrep": include_semgrep,
            "scan_only": scan_only,
            "findings": [],
            "triage_results": [],
            "fix_suggestions": [],
            "errors": [],
            "status": "running",
        }

        final_state: PipelineState = (
            self._graph.invoke(initial_state)
            if self._graph is not None
            else self._run_fallback(initial_state)
        )

        findings = final_state.get("findings", [])
        triage_results = final_state.get("triage_results", [])
        fix_suggestions = final_state.get("fix_suggestions", [])
        errors = final_state.get("errors", [])

        confirmed_count = sum(
            1
            for t in triage_results
            if t.is_true_positive and t.verdict != TriageVerdict.UNCLASSIFIED
        )
        unclassified_count = sum(
            1 for t in triage_results if t.verdict == TriageVerdict.UNCLASSIFIED
        )
        fp_count = sum(
            1
            for t in triage_results
            if not t.is_true_positive and t.verdict != TriageVerdict.UNCLASSIFIED
        )

        status = final_state.get("status", "completed")
        if status in ("triaged", "scanned") and not errors:
            status = "completed"
        elif errors and status == "running":
            status = "completed_with_errors"

        return ReviewResult(
            target_path=target_path,
            total_scanner_findings=len(findings),
            total_triaged=len(triage_results),
            total_confirmed_vulnerabilities=confirmed_count,
            total_false_positives=fp_count,
            total_unclassified=unclassified_count,
            findings=findings,
            triage_results=triage_results,
            fix_suggestions=fix_suggestions,
            errors=errors,
            status=status,
        )
