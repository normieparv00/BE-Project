"""Unit tests for LangGraph ReviewGraph workflow routing and aggregation."""

from pathlib import Path
from typing import List, Tuple

from app.models.schemas import (
    ConfidenceLevel,
    FixSuggestion,
    NormalizedFinding,
    ScannerType,
    Severity,
    TriageResult,
    TriageVerdict,
)
from app.workflow import ReviewGraph


class StubScannerAgent:
    def __init__(self, findings: List[NormalizedFinding]) -> None:
        self._findings = findings
        self.called = False

    def scan(self, target_path: str, include_semgrep: bool = False, include_bandit: bool = True) -> Tuple[List[NormalizedFinding], List[str]]:
        self.called = True
        return list(self._findings), []


class StubTriageAgent:
    def __init__(self, results: List[TriageResult]) -> None:
        self._results = results
        self.called = False

    def triage_all(self, findings, base_dir=None):
        self.called = True
        return list(self._results), []


class StubFixAgent:
    def __init__(self) -> None:
        self.received_triage_ids: List[str] = []

    def suggest_fixes(self, findings, triage_results, base_dir=None):
        confirmed = [
            t for t in triage_results
            if t.is_true_positive and t.verdict != TriageVerdict.UNCLASSIFIED
        ]
        self.received_triage_ids = [t.finding_id for t in confirmed]
        fixes = [
            FixSuggestion(
                finding_id=t.finding_id,
                vulnerability_type="SQL Injection",
                file_path="demo.py",
                explanation="Use parameterized query.",
                remediation_strategy="Parameterized Query",
                suggested_code="cursor.execute('SELECT * FROM u WHERE id = ?', (uid,))",
            )
            for t in confirmed
        ]
        return fixes, []


def _finding(fid: str) -> NormalizedFinding:
    return NormalizedFinding(
        id=fid,
        scanner=ScannerType.BANDIT,
        rule_id="B608",
        vulnerability_type="SQL Injection",
        file_path="demo.py",
        line_number=10,
        message="SQL injection",
        severity=Severity.HIGH,
    )


def test_workflow_scan_only_skips_triage_and_fix(tmp_path: Path) -> None:
    scanner = StubScannerAgent([_finding("f1")])
    triage = StubTriageAgent([])
    fix = StubFixAgent()

    graph = ReviewGraph(scanner_agent=scanner, triage_agent=triage, fix_agent=fix)
    res = graph.invoke(str(tmp_path), scan_only=True)

    assert scanner.called is True
    assert triage.called is False
    assert fix.received_triage_ids == []
    assert res.total_scanner_findings == 1
    assert res.total_triaged == 0


def test_workflow_routes_only_confirmed_tp_to_fix(tmp_path: Path) -> None:
    findings = [_finding("f-tp"), _finding("f-fp"), _finding("f-unc")]
    triage_results = [
        TriageResult(
            finding_id="f-tp",
            is_true_positive=True,
            severity=Severity.HIGH,
            confidence=ConfidenceLevel.HIGH,
            reasoning="User input reaches execute().",
        ),
        TriageResult(
            finding_id="f-fp",
            is_true_positive=False,
            severity=Severity.LOW,
            confidence=ConfidenceLevel.HIGH,
            reasoning="Constant string only.",
        ),
        TriageResult(
            finding_id="f-unc",
            is_true_positive=False,
            verdict=TriageVerdict.UNCLASSIFIED,
            severity=Severity.MEDIUM,
            confidence=ConfidenceLevel.LOW,
            reasoning="Retries exhausted.",
            retries=2,
        ),
    ]

    scanner = StubScannerAgent(findings)
    triage = StubTriageAgent(triage_results)
    fix = StubFixAgent()

    graph = ReviewGraph(scanner_agent=scanner, triage_agent=triage, fix_agent=fix)
    res = graph.invoke(str(tmp_path))

    assert res.total_scanner_findings == 3
    assert res.total_triaged == 3
    assert res.total_confirmed_vulnerabilities == 1
    assert res.total_false_positives == 1
    assert res.total_unclassified == 1
    assert fix.received_triage_ids == ["f-tp"]
    assert len(res.fix_suggestions) == 1
