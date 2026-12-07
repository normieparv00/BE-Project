"""Unit tests for Bandit static analysis service and finding normalization."""

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from app.models.schemas import ScannerType, Severity
from app.services.bandit import BanditError, BanditService


def test_bandit_severity_mapping() -> None:
    svc = BanditService()
    assert svc._map_severity("HIGH") == Severity.HIGH
    assert svc._map_severity("MEDIUM") == Severity.MEDIUM
    assert svc._map_severity("LOW") == Severity.LOW
    assert svc._map_severity("UNDEFINED") == Severity.INFO


def test_bandit_run_scan_parses_json(tmp_path: Path) -> None:
    sample = tmp_path / "demo.py"
    sample.write_text("import sqlite3\nquery = f'SELECT * FROM t WHERE a={x}'\n", encoding="utf-8")

    fake_stdout = json.dumps(
        {
            "results": [
                {
                    "test_id": "B608",
                    "test_name": "hardcoded_sql_expressions",
                    "filename": str(sample),
                    "line_number": 2,
                    "line_range": [2],
                    "issue_text": "Possible SQL injection vector through string-based query construction.",
                    "issue_severity": "MEDIUM",
                    "code": "2 query = f'SELECT * FROM t WHERE a={x}'",
                    "issue_cwe": {"id": 89},
                }
            ]
        }
    )

    completed = subprocess.CompletedProcess(args=["bandit"], returncode=1, stdout=fake_stdout, stderr="")
    svc = BanditService()
    with patch.object(svc, "_resolve_executable", return_value="bandit"), patch(
        "app.services.bandit.subprocess.run", return_value=completed
    ):
        findings = svc.run_scan(str(sample))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.scanner == ScannerType.BANDIT
    assert finding.rule_id == "B608"
    assert finding.vulnerability_type == "SQL Injection"
    assert finding.severity == Severity.MEDIUM
    assert finding.cwe == "CWE-89"
    assert finding.line_number == 2


def test_bandit_missing_target_raises(tmp_path: Path) -> None:
    svc = BanditService()
    with pytest.raises(BanditError):
        svc.run_scan(str(tmp_path / "nonexistent.py"))
