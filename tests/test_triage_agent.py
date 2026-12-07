"""Unit tests for TriageAgent structured output validation, retries, and UNCLASSIFIED fallback."""

from pathlib import Path
from typing import List, Union

from app.agents.triage import TriageAgent
from app.models.schemas import (
    ConfidenceLevel,
    NormalizedFinding,
    ScannerType,
    Severity,
    TriageResult,
    TriageVerdict,
)
from app.services.ollama import OllamaMalformedResponseError


class FakeOllamaService:
    """Deterministic fake OllamaService returning queued responses or exceptions."""

    def __init__(self, outcomes: List[Union[TriageResult, Exception]]) -> None:
        self._outcomes = list(outcomes)
        self.calls = 0

    def generate_structured(self, prompt, schema_class, system=None, temperature=0.1):
        self.calls += 1
        item = self._outcomes.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _make_finding(sample_file: Path) -> NormalizedFinding:
    return NormalizedFinding(
        id="bandit-test-001",
        scanner=ScannerType.BANDIT,
        rule_id="B608",
        vulnerability_type="SQL Injection",
        file_path=str(sample_file),
        line_number=2,
        message="Possible SQL injection",
        severity=Severity.HIGH,
        code_snippet="cursor.execute(f'SELECT * FROM u WHERE id={uid}')",
    )


def test_triage_retries_and_succeeds(tmp_path: Path) -> None:
    sample = tmp_path / "app.py"
    sample.write_text("def f(uid):\n    cursor.execute(f'SELECT * FROM u WHERE id={uid}')\n", encoding="utf-8")
    finding = _make_finding(sample)

    expected = TriageResult(
        finding_id="wrong-id-from-llm",
        is_true_positive=True,
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.HIGH,
        reasoning="Untrusted parameter interpolated into SQL query.",
        attack_vector_summary="SQL injection via uid parameter",
    )
    fake_llm = FakeOllamaService([OllamaMalformedResponseError("bad json"), expected])
    agent = TriageAgent(ollama_service=fake_llm, max_retries=2)

    result = agent.triage_finding(finding)
    assert fake_llm.calls == 2
    assert result.finding_id == finding.id
    assert result.is_true_positive is True
    assert result.verdict == TriageVerdict.TP
    assert result.retries == 1


def test_triage_exhausts_retries_marks_unclassified(tmp_path: Path) -> None:
    sample = tmp_path / "app.py"
    sample.write_text("x = 1\n", encoding="utf-8")
    finding = _make_finding(sample)

    fake_llm = FakeOllamaService(
        [
            OllamaMalformedResponseError("bad json 1"),
            OllamaMalformedResponseError("bad json 2"),
            OllamaMalformedResponseError("bad json 3"),
        ]
    )
    agent = TriageAgent(ollama_service=fake_llm, max_retries=2)

    result = agent.triage_finding(finding)
    assert fake_llm.calls == 3
    assert result.verdict == TriageVerdict.UNCLASSIFIED
    assert result.is_true_positive is False
    assert result.retries == 2
