"""Tests for the M0 Session 3 static analysis adapter.

Written BEFORE the implementation (test-first rule in AGENTS.md): the first
run of this suite was red (missing module ``gate_core.static_analysis``),
then green after ``src/gate_core/static_analysis.py`` was implemented.

The samples below are calibrated against the real JSON output of the pinned
tool versions (ruff 0.17.7 ``--output-format json``, bandit 1.9.4
``-f json``, pyright 1.1.414 ``--outputjson``): ruff emits a top-level
list with 1-based ``location.row``; bandit a dict with ``results`` /
``metrics`` and uppercase severities with zero-based ``line_number`` is
1-based; pyright ``generalDiagnostics`` with 0-based ``range.start.line``.
The adapter must fail closed on anything else.

Adversarial coverage: malformed JSON, valid JSON of the wrong shape,
missing required fields, wrong field types, out-of-range line numbers,
duplicate findings (idempotent, never silently dropped), absolute and
``..``-traversing and backslash and non-canonical paths, severity spoofing
(unknown or out-of-model severities), empty output, huge line numbers,
unknown rule ids, and exit-code vs output mismatch.

Run: ``uv run pytest``
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from gate_core.contracts import Finding, IntegrityEvent, StageResult
from gate_core.static_analysis import (
    DEFAULT_MAX_FINDINGS,
    RUFF_SEVERITY_MAP,
    STATIC_ANALYSIS_CONFIG_DIGEST,
    STATIC_ANALYSIS_STAGE_NAME,
    StaticAnalysisConfig,
    StaticAnalysisParseError,
    normalise_bandit_json,
    normalise_pyright_json,
    normalise_ruff_json,
    run_static_analysis,
)

START: datetime = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
END: datetime = START + timedelta(minutes=1)

# --- shared building blocks ---------------------------------------------


def ruff_diagnostic(**overrides: Any) -> dict[str, Any]:
    """One ruff-JSON-shaped diagnostic with sensible defaults."""
    diagnostic: dict[str, Any] = {
        "code": "F401",
        "filename": "src/leak.py",
        "location": {"column": 8, "row": 1},
        "message": "`os` imported but unused",
        "severity": "error",
    }
    diagnostic.update(overrides)
    return diagnostic


def bandit_finding(**overrides: Any) -> dict[str, Any]:
    """One bandit-JSON-shaped result entry with sensible defaults."""
    finding: dict[str, Any] = {
        "filename": "src/eval_call.py",
        "line_number": 4,
        "issue_severity": "MEDIUM",
        "issue_confidence": "HIGH",
        "test_id": "B307",
        "test_name": "blacklist",
        "issue_text": "Use of possibly insecure function - consider using safer ast.literal_eval.",
    }
    finding.update(overrides)
    return finding


def pyright_diagnostic(**overrides: Any) -> dict[str, Any]:
    """One pyright-JSON-shaped diagnostic with sensible defaults."""
    diagnostic: dict[str, Any] = {
        "file": "src/typed.py",
        "severity": "error",
        "message": 'Type "Literal[\'a\']" is not assignable to declared type "int"',
        "range": {"start": {"line": 1, "character": 9}, "end": {"line": 1, "character": 12}},
        "rule": "reportAssignmentType",
    }
    diagnostic.update(overrides)
    return diagnostic


def bandit_metrics(
    *,
    tally: dict[str, int] | None = None,
    count: int = 0,
    severity: str = "MEDIUM",
) -> dict[str, Any]:
    """A bandit metrics block totalling the given per-severity counts.

    ``tally`` maps bandit severity names (``LOW``/``MEDIUM``/``HIGH``/
    ``UNDEFINED``) to counts; ``count``/``severity`` build a single
    one-severity tally for quick default use.
    """
    counts = {
        "CONFIDENCE.HIGH": 0,
        "CONFIDENCE.LOW": 0,
        "CONFIDENCE.MEDIUM": 0,
        "CONFIDENCE.UNDEFINED": 0,
        "SEVERITY.HIGH": 0,
        "SEVERITY.LOW": 0,
        "SEVERITY.MEDIUM": 0,
        "SEVERITY.UNDEFINED": 0,
        "loc": 5,
        "nosec": 0,
        "skipped_tests": 0,
    }
    if tally is not None:
        for name, value in tally.items():
            counts[f"SEVERITY.{name}"] = value
    else:
        counts[f"SEVERITY.{severity}"] = count
    return {"_totals": counts}


def pyright_summary(**overrides: Any) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "filesAnalyzed": 2,
        "errorCount": 1,
        "warningCount": 0,
        "informationCount": 0,
        "timeInSec": 0.1,
    }
    summary.update(overrides)
    return summary


def ruff_json(diagnostics: list[dict[str, Any]]) -> str:
    return json.dumps(diagnostics)


def bandit_json(results: list[dict[str, Any]], metrics: dict[str, Any] | None = None) -> str:
    if metrics is None:
        # Metrics consistent with the results by default (per-severity).
        tally: dict[str, int] = {}
        for result in results:
            name = result.get("issue_severity", "MEDIUM")
            tally[name] = tally.get(name, 0) + 1
        metrics = bandit_metrics(tally=tally)
    return json.dumps({"errors": [], "results": results, "metrics": metrics})


def pyright_json(
    diagnostics: list[dict[str, Any]],
    summary: dict[str, Any] | None = None,
) -> str:
    if summary is None:
        counts: dict[str, int] = {"error": 0, "warning": 0, "information": 0}
        for diagnostic in diagnostics:
            name = diagnostic["severity"]
            counts[name] = counts.get(name, 0) + 1
        summary = {
            "filesAnalyzed": 1,
            "errorCount": counts["error"],
            "warningCount": counts["warning"],
            "informationCount": counts["information"],
            "timeInSec": 0.1,
        }
    return json.dumps(
        {
            "version": "1.1.414",
            "time": "1797488087271",
            "generalDiagnostics": diagnostics,
            "summary": summary,
        }
    )


class TestRuffNormalisation:
    def test_single_diagnostic_normalises_to_finding(self) -> None:
        result = normalise_ruff_json(ruff_json([ruff_diagnostic()]))
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.rule_id == "RUF-F401"
        assert finding.path == "src/leak.py"
        assert finding.line == 1
        assert finding.severity == "low"
        assert finding.status == "new"
        assert finding.message == "`os` imported but unused"
        assert finding.fingerprint == "RUF-F401:src/leak.py:1"

    def test_empty_output_yields_no_findings_and_passes(self) -> None:
        result = normalise_ruff_json(ruff_json([]))
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_severity_mapping_is_documented_constant(self) -> None:
        # ruff severities: error -> low, warning -> info, info -> info.
        assert RUFF_SEVERITY_MAP == {"error": "low", "warning": "info", "info": "info"}

    def test_multiple_diagnostics_preserve_order(self) -> None:
        diagnostics = [
            ruff_diagnostic(code="E501", filename="src/a.py", location={"column": 1, "row": 3}),
            ruff_diagnostic(code="F841", filename="src/b.py", location={"column": 1, "row": 7}),
        ]
        result = normalise_ruff_json(ruff_json(diagnostics))
        assert [f.rule_id for f in result.findings] == ["RUF-E501", "RUF-F841"]
        assert [f.path for f in result.findings] == ["src/a.py", "src/b.py"]

    def test_warning_maps_to_info(self) -> None:
        result = normalise_ruff_json(ruff_json([ruff_diagnostic(severity="warning")]))
        assert result.findings[0].severity == "info"

    def test_missing_code_field_raises(self) -> None:
        diagnostic = ruff_diagnostic()
        del diagnostic["code"]
        with pytest.raises(StaticAnalysisParseError, match="code"):
            normalise_ruff_json(ruff_json([diagnostic]))

    def test_missing_filename_field_raises(self) -> None:
        diagnostic = ruff_diagnostic()
        del diagnostic["filename"]
        with pytest.raises(StaticAnalysisParseError, match="filename"):
            normalise_ruff_json(ruff_json([diagnostic]))

    def test_missing_location_field_raises(self) -> None:
        diagnostic = ruff_diagnostic()
        del diagnostic["location"]
        with pytest.raises(StaticAnalysisParseError, match="location"):
            normalise_ruff_json(ruff_json([diagnostic]))

    def test_missing_message_field_raises(self) -> None:
        diagnostic = ruff_diagnostic()
        del diagnostic["message"]
        with pytest.raises(StaticAnalysisParseError, match="message"):
            normalise_ruff_json(ruff_json([diagnostic]))

    def test_row_zero_raises(self) -> None:
        # ruff rows are 1-based; zero is a malformed entry.
        with pytest.raises(StaticAnalysisParseError, match="row"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(location={"column": 1, "row": 0})]))

    def test_row_negative_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="row"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(location={"column": 1, "row": -1})]))

    def test_row_not_integer_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="row"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(location={"column": 1, "row": "1"})]))

    def test_huge_row_number_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="row"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(location={"column": 1, "row": 10**20})]))

    def test_unknown_severity_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="severity"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(severity="catastrophic")]))

    def test_null_entry_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="not a JSON object"):
            normalise_ruff_json(ruff_json([cast("dict[str, Any]", None)]))

    def test_absolute_path_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="relative"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(filename="/etc/passwd")]))

    def test_parent_directory_path_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="parent-directory"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(filename="../evil.py")]))

    def test_backslash_path_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="backslash"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(filename="src\\evil.py")]))

    def test_empty_path_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="empty"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(filename="")]))

    def test_dot_segment_path_rejected(self) -> None:
        # The ruff dialect has no documented './' framing: rejected.
        with pytest.raises(StaticAnalysisParseError, match="current-directory"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(filename="./evil.py")]))

    def test_double_slash_path_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="empty path segment"):
            normalise_ruff_json(ruff_json([ruff_diagnostic(filename="src//evil.py")]))

    def test_duplicate_diagnostics_kept_and_flagged(self) -> None:
        # Duplicates are never silently dropped: both are kept and a
        # duplicate-finding hard signal is emitted.
        result = normalise_ruff_json(ruff_json([ruff_diagnostic(), ruff_diagnostic()]))
        assert len(result.findings) == 2
        assert result.findings[0].fingerprint == result.findings[1].fingerprint
        assert any(e.kind == "duplicate_finding" for e in result.events)

    def test_max_findings_exceeded_fails_closed(self) -> None:
        diagnostics = [
            ruff_diagnostic(code="E501", filename=f"src/f{i}.py", location={"column": 1, "row": 2})
            for i in range(DEFAULT_MAX_FINDINGS + 1)
        ]
        with pytest.raises(StaticAnalysisParseError, match="too many findings"):
            normalise_ruff_json(ruff_json(diagnostics))


class TestBanditNormalisation:
    def test_single_finding_normalises(self) -> None:
        result = normalise_bandit_json(bandit_json([bandit_finding()]))
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.rule_id == "BANDIT-B307"
        assert finding.path == "src/eval_call.py"
        assert finding.line == 4
        assert finding.severity == "medium"
        assert finding.status == "new"
        assert finding.fingerprint == "BANDIT-B307:src/eval_call.py:4"

    def test_empty_output_yields_no_findings(self) -> None:
        result = normalise_bandit_json(bandit_json([]))
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_severity_mapping(self) -> None:
        severities = {
            "UNDEFINED": "info",
            "LOW": "info",
            "MEDIUM": "medium",
            "HIGH": "high",
        }
        for bandit_severity, expected in severities.items():
            payload = bandit_json(
                [bandit_finding(issue_severity=bandit_severity)],
                bandit_metrics(tally={bandit_severity: 1}),
            )
            result = normalise_bandit_json(payload)
            assert result.findings[0].severity == expected

    def test_missing_test_id_raises(self) -> None:
        finding = bandit_finding()
        del finding["test_id"]
        with pytest.raises(StaticAnalysisParseError, match="test_id"):
            normalise_bandit_json(bandit_json([finding]))

    def test_missing_filename_raises(self) -> None:
        finding = bandit_finding()
        del finding["filename"]
        with pytest.raises(StaticAnalysisParseError, match="filename"):
            normalise_bandit_json(bandit_json([finding]))

    def test_missing_line_number_raises(self) -> None:
        finding = bandit_finding()
        del finding["line_number"]
        with pytest.raises(StaticAnalysisParseError, match="line_number"):
            normalise_bandit_json(bandit_json([finding]))

    def test_line_number_zero_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="line_number"):
            normalise_bandit_json(bandit_json([bandit_finding(line_number=0)]))

    def test_line_number_not_integer_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="line_number"):
            normalise_bandit_json(bandit_json([bandit_finding(line_number="4")]))

    def test_unknown_severity_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="severity"):
            normalise_bandit_json(bandit_json([bandit_finding(issue_severity="EXTREME")]))

    def test_metrics_totals_mismatch_raises(self) -> None:
        # Two results but metrics say one finding: tampering indicator.
        payload = bandit_json([bandit_finding(), bandit_finding()], bandit_metrics(count=1))
        with pytest.raises(StaticAnalysisParseError, match="metrics"):
            normalise_bandit_json(payload)

    def test_metrics_missing_raises(self) -> None:
        payload = json.dumps({"errors": [], "results": [bandit_finding()]})
        with pytest.raises(StaticAnalysisParseError, match="metrics"):
            normalise_bandit_json(payload)

    def test_errors_non_empty_raises(self) -> None:
        # bandit records tool errors in "errors": fail closed on them.
        payload = json.dumps(
            {
                "errors": ["internal error"],
                "results": [bandit_finding()],
                "metrics": bandit_metrics(count=1),
            }
        )
        with pytest.raises(StaticAnalysisParseError, match="errors"):
            normalise_bandit_json(payload)

    def test_absolute_path_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="relative"):
            normalise_bandit_json(bandit_json([bandit_finding(filename="/etc/shadow")]))

    def test_bandit_dot_slash_prefix_stripped(self) -> None:
        # The one documented exception: bandit frames relative paths
        # with './' (real output shows './sample.py'); it is stripped.
        payload = bandit_json(
            [bandit_finding(filename="./src/eval.py")],
            bandit_metrics(tally={"MEDIUM": 1}),
        )
        result = normalise_bandit_json(payload)
        assert result.findings[0].path == "src/eval.py"

    def test_bandit_parent_directory_path_rejected(self) -> None:
        payload = bandit_json(
            [bandit_finding(filename="../outside.py")],
            bandit_metrics(tally={"MEDIUM": 1}),
        )
        with pytest.raises(StaticAnalysisParseError, match="parent-directory"):
            normalise_bandit_json(payload)

    def test_duplicate_finding_kept_and_flagged(self) -> None:
        result = normalise_bandit_json(bandit_json([bandit_finding(), bandit_finding()]))
        assert len(result.findings) == 2
        assert any(e.kind == "duplicate_finding" for e in result.events)


class TestPyrightNormalisation:
    def test_single_error_normalises(self) -> None:
        result = normalise_pyright_json(pyright_json([pyright_diagnostic()]))
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.rule_id == "PYRIGHT-reportAssignmentType"
        assert finding.path == "src/typed.py"
        assert finding.line == 2  # 0-based range.start.line + 1
        assert finding.severity == "low"
        assert finding.status == "new"
        assert finding.fingerprint == "PYRIGHT-reportAssignmentType:src/typed.py:2"

    def test_empty_diagnostics_yields_no_findings(self) -> None:
        result = normalise_pyright_json(pyright_json([]))
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_severity_mapping(self) -> None:
        severities = {"error": "low", "warning": "info", "information": "info"}
        for pyright_severity, expected in severities.items():
            result = normalise_pyright_json(
                pyright_json([pyright_diagnostic(severity=pyright_severity)])
            )
            assert result.findings[0].severity == expected

    def test_missing_file_raises(self) -> None:
        diagnostic = pyright_diagnostic()
        del diagnostic["file"]
        with pytest.raises(StaticAnalysisParseError, match="file"):
            normalise_pyright_json(pyright_json([diagnostic]))

    def test_missing_range_raises(self) -> None:
        diagnostic = pyright_diagnostic()
        del diagnostic["range"]
        with pytest.raises(StaticAnalysisParseError, match="range"):
            normalise_pyright_json(pyright_json([diagnostic]))

    def test_missing_message_raises(self) -> None:
        diagnostic = pyright_diagnostic()
        del diagnostic["message"]
        with pytest.raises(StaticAnalysisParseError, match="message"):
            normalise_pyright_json(pyright_json([diagnostic]))

    def test_unknown_severity_raises(self) -> None:
        # 'fatal' never reaches the summary cross-check: the severity
        # validation itself fails closed first.
        with pytest.raises(StaticAnalysisParseError, match="severity"):
            normalise_pyright_json(pyright_json([pyright_diagnostic(severity="fatal")]))

    def test_summary_counts_mismatch_raises(self) -> None:
        # One diagnostic but the summary claims zero errors: tampering.
        with pytest.raises(StaticAnalysisParseError, match="summary"):
            normalise_pyright_json(
                pyright_json([pyright_diagnostic()], pyright_summary(errorCount=0))
            )

    def test_missing_summary_raises(self) -> None:
        payload = json.dumps(
            {
                "version": "1.1.414",
                "time": "1797488087271",
                "generalDiagnostics": [pyright_diagnostic()],
            }
        )
        with pytest.raises(StaticAnalysisParseError, match="summary"):
            normalise_pyright_json(payload)

    def test_absolute_path_rejected(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="relative"):
            normalise_pyright_json(pyright_json([pyright_diagnostic(file="/abs/typed.py")]))

    def test_line_out_of_range_raises(self) -> None:
        diagnostic = pyright_diagnostic(
            range={"start": {"line": -1, "character": 0}, "end": {"line": -1, "character": 0}}
        )
        with pytest.raises(StaticAnalysisParseError, match="line"):
            normalise_pyright_json(pyright_json([diagnostic]))

    def test_missing_rule_uses_placeholder_rule_id(self) -> None:
        # The pyright "rule" field is optional; without it the rule id is
        # the documented placeholder "unknown".
        diagnostic = pyright_diagnostic()
        del diagnostic["rule"]
        result = normalise_pyright_json(pyright_json([diagnostic]))
        assert result.findings[0].rule_id == "PYRIGHT-unknown"


class TestGenericFailClosed:
    def test_malformed_json_raises_parse_error(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="malformed JSON"):
            run_static_analysis("{not json", tool="ruff")

    def test_wrong_top_level_type_raises(self) -> None:
        # ruff JSON must be a list at the top level.
        with pytest.raises(StaticAnalysisParseError, match="shape"):
            run_static_analysis('{"code": "F401"}', tool="ruff")

    def test_empty_string_output_raises(self) -> None:
        # Empty output is NOT valid JSON: fail closed, never silent pass.
        with pytest.raises(StaticAnalysisParseError, match="empty"):
            run_static_analysis("", tool="ruff")

    def test_bandit_wrong_top_level_type_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="shape"):
            run_static_analysis("[]", tool="bandit")

    def test_pyright_wrong_top_level_type_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="shape"):
            run_static_analysis("[]", tool="pyright")

    def test_unknown_tool_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="unknown tool"):
            run_static_analysis("[]", tool="mypy")

    def test_empty_whitespace_only_output_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="empty"):
            run_static_analysis("   \n\t ", tool="bandit")

    def test_non_object_entry_in_ruff_list_raises(self) -> None:
        # A ruff entry that is not an object (e.g. a nested list) fails.
        with pytest.raises(StaticAnalysisParseError, match="not a JSON object"):
            normalise_ruff_json(json.dumps([["nested"]]))


class TestRunStaticAnalysis:
    def test_ruff_findings_fail_the_stage(self) -> None:
        result = run_static_analysis(ruff_json([ruff_diagnostic()]), tool="ruff")
        assert result.stage_result.outcome == "failed"
        assert result.stage_result.stage == STATIC_ANALYSIS_STAGE_NAME
        assert result.stage_result.required is True

    def test_clean_ruff_output_passes(self) -> None:
        result = run_static_analysis(ruff_json([]), tool="ruff")
        assert result.stage_result.outcome == "passed"
        assert result.findings == ()
        assert result.events == ()

    def test_bandit_clean_output_passes(self) -> None:
        result = run_static_analysis(bandit_json([]), tool="bandit")
        assert result.stage_result.outcome == "passed"

    def test_pyright_clean_output_passes(self) -> None:
        result = run_static_analysis(pyright_json([]), tool="pyright")
        assert result.stage_result.outcome == "passed"

    def test_tool_digest_is_sha256_of_tool_id(self) -> None:
        result = run_static_analysis(ruff_json([]), tool="ruff")
        assert result.stage_result.tool_digest is not None
        assert result.stage_result.tool_digest.startswith("sha256:")
        expected = hashlib.sha256(b"ruff").hexdigest()
        assert result.stage_result.tool_digest == f"sha256:{expected}"

    def test_stage_config_digest_is_documented_constant(self) -> None:
        result = run_static_analysis(ruff_json([]), tool="ruff")
        assert result.stage_result.stage_config_digest == STATIC_ANALYSIS_CONFIG_DIGEST

    def test_runtime_digest_reflects_custom_config(self) -> None:
        result = run_static_analysis(
            ruff_json([]), tool="ruff", config=StaticAnalysisConfig(max_findings=10)
        )
        assert result.stage_result.runtime_config_digest != result.stage_result.stage_config_digest

    def test_started_and_ended_passthrough(self) -> None:
        result = run_static_analysis(ruff_json([]), tool="ruff", started=START, ended=END)
        assert result.stage_result.started == START
        assert result.stage_result.ended == END

    def test_ended_before_started_raises(self) -> None:
        with pytest.raises(ValueError, match="ended must not be earlier"):
            run_static_analysis(
                ruff_json([]), tool="ruff", started=START, ended=START - timedelta(seconds=1)
            )

    def test_evidence_hash_is_sha256_of_tool_output(self) -> None:
        output = ruff_json([])
        result = run_static_analysis(output, tool="ruff")
        expected = hashlib.sha256(output.encode("utf-8")).hexdigest()
        assert result.stage_result.evidence_hashes == (expected,)

    def test_events_mirror_findings_plus_duplicates(self) -> None:
        result = run_static_analysis(ruff_json([ruff_diagnostic(), ruff_diagnostic()]), tool="ruff")
        finding_kinds = 2
        assert len(result.events) == finding_kinds + 1  # + duplicate_finding
        assert all(e.event_class == "hard" for e in result.events)

    def test_stage_result_passed_and_failed_only(self) -> None:
        passed = run_static_analysis(ruff_json([]), tool="ruff")
        failed = run_static_analysis(ruff_json([ruff_diagnostic()]), tool="ruff")
        assert passed.stage_result.outcome == "passed"
        assert failed.stage_result.outcome == "failed"

    def test_baseline_finding_status_documented(self) -> None:
        # M0 has no baseline store: every finding is "new". The contract
        # keeps "baseline" for later sessions; this pins the decision.
        result = run_static_analysis(ruff_json([ruff_diagnostic()]), tool="ruff")
        assert all(finding.status == "new" for finding in result.findings)

    def test_exit_code_mismatch_documented_and_flagged(self) -> None:
        # A tool reporting zero findings while exiting non-zero (or vice
        # versa) is an exit-code vs output mismatch: the adapter treats it
        # as fail-closed input, not a silent pass.
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(ruff_json([]), tool="ruff", tool_exit_code=1)

    def test_exit_code_mismatch_with_findings_also_raises(self) -> None:
        with pytest.raises(StaticAnalysisParseError, match="exit"):
            run_static_analysis(ruff_json([ruff_diagnostic()]), tool="ruff", tool_exit_code=0)

    def test_exit_code_zero_with_clean_output_passes(self) -> None:
        result = run_static_analysis(ruff_json([]), tool="ruff", tool_exit_code=0)
        assert result.stage_result.outcome == "passed"

    def test_exit_code_nonzero_with_findings_consistent(self) -> None:
        # ruff exits 1 when findings exist: consistent, accepted.
        result = run_static_analysis(ruff_json([ruff_diagnostic()]), tool="ruff", tool_exit_code=1)
        assert result.stage_result.outcome == "failed"

    def test_bandit_exit_code_consistency(self) -> None:
        result = run_static_analysis(
            bandit_json([bandit_finding()]), tool="bandit", tool_exit_code=1
        )
        assert result.stage_result.outcome == "failed"

    def test_max_findings_config_is_positive_int(self) -> None:
        with pytest.raises(ValueError, match="positive integer"):
            StaticAnalysisConfig(max_findings=0)

    def test_max_findings_config_rejects_bool(self) -> None:
        with pytest.raises(ValueError, match="positive integer"):
            StaticAnalysisConfig(max_findings=True)  # type: ignore[arg-type]

    def test_config_is_immutable(self) -> None:
        from dataclasses import FrozenInstanceError

        config = StaticAnalysisConfig()
        with pytest.raises(FrozenInstanceError):
            config.max_findings = 5  # type: ignore[misc]

    def test_default_max_findings_constant(self) -> None:
        assert DEFAULT_MAX_FINDINGS == 10_000

    def test_deterministic_fingerprints_same_input_same_output(self) -> None:
        output = ruff_json([ruff_diagnostic()])
        first = run_static_analysis(output, tool="ruff")
        second = run_static_analysis(output, tool="ruff")
        assert first == second


class TestRealToolSamples:
    """Regression against the literal output of the pinned tool versions.

    These strings are the real JSON emitted by ruff 0.17.7 / bandit 1.9.4 /
    pyright 1.1.414 in this sandbox (calibration run of 2026-12-17).
    """

    def test_real_ruff_output_parses(self) -> None:
        # Real ruff output includes many more fields (fix, url, noqa_row,
        # end_location, cell, name). All are ignored; none are required.
        payload = """[
          {
            "cell": null,
            "code": "F401",
            "end_location": {"column": 10, "row": 1},
            "filename": "sample.py",
            "fix": {
              "applicability": "safe",
              "edits": [],
              "message": "Remove unused import: `os`"
            },
            "location": {"column": 8, "row": 1},
            "message": "`os` imported but unused",
            "name": "unused-import",
            "noqa_row": 1,
            "severity": "error",
            "url": "https://docs.astral.sh/ruff/rules/unused-import"
          }
        ]"""
        result = normalise_ruff_json(payload)
        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "RUF-F401"
        assert result.findings[0].path == "sample.py"
        assert result.findings[0].line == 1

    def test_real_bandit_output_parses(self) -> None:
        payload = """{
          "errors": [],
          "generated_at": "2026-12-17T06:14:45Z",
          "metrics": {
            "./sample.py": {
              "CONFIDENCE.HIGH": 1,
              "CONFIDENCE.LOW": 0,
              "CONFIDENCE.MEDIUM": 0,
              "CONFIDENCE.UNDEFINED": 0,
              "SEVERITY.HIGH": 0,
              "SEVERITY.LOW": 0,
              "SEVERITY.MEDIUM": 1,
              "SEVERITY.UNDEFINED": 0,
              "loc": 5,
              "nosec": 0,
              "skipped_tests": 0
            },
            "_totals": {
              "CONFIDENCE.HIGH": 1,
              "CONFIDENCE.LOW": 0,
              "CONFIDENCE.MEDIUM": 0,
              "CONFIDENCE.UNDEFINED": 0,
              "SEVERITY.HIGH": 0,
              "SEVERITY.LOW": 0,
              "SEVERITY.MEDIUM": 1,
              "SEVERITY.UNDEFINED": 0,
              "loc": 5,
              "nosec": 0,
              "skipped_tests": 0
            }
          },
          "results": [
            {
              "code": "3 def f(password):\\n4     eval(\\"1+1\\")\\n5     return password\\n",
              "col_offset": 4,
              "end_col_offset": 15,
              "filename": "./sample.py",
              "issue_confidence": "HIGH",
              "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
              "issue_severity": "MEDIUM",
              "issue_text": "Use of possibly insecure function - consider using safer ast",
              "line_number": 4,
              "line_range": [4],
              "more_info": "https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_calls.html#b307-eval",
              "test_id": "B307",
              "test_name": "blacklist"
            }
          ]
        }"""
        result = normalise_bandit_json(payload)
        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "BANDIT-B307"
        assert result.findings[0].path == "sample.py"
        assert result.findings[0].line == 4
        assert result.findings[0].severity == "medium"

    def test_real_pyright_output_parses(self) -> None:
        payload = """{
          "version": "1.1.414",
          "time": "1797488087271",
          "generalDiagnostics": [
            {
              "file": "typed.py",
              "severity": "error",
              "message": "Type \\"Literal['a']\\" is not assignable to declared type \\"int\\"",
              "range": {"start": {"line": 1, "character": 9}, "end": {"line": 1, "character": 12}},
              "rule": "reportAssignmentType"
            }
          ],
          "summary": {
            "filesAnalyzed": 1,
            "errorCount": 1,
            "warningCount": 0,
            "informationCount": 0,
            "timeInSec": 0.349
          }
        }"""
        result = normalise_pyright_json(payload)
        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "PYRIGHT-reportAssignmentType"
        assert result.findings[0].path == "typed.py"
        assert result.findings[0].line == 2
        assert result.findings[0].severity == "low"


class TestContractsIntegration:
    """The adapter must only emit objects that satisfy the wire contracts."""

    def test_findings_are_contract_instances(self) -> None:
        result = run_static_analysis(ruff_json([ruff_diagnostic()]), tool="ruff")
        assert all(isinstance(f, Finding) for f in result.findings)
        assert all(isinstance(e, IntegrityEvent) for e in result.events)
        assert isinstance(result.stage_result, StageResult)


class TestDuplicateKeysRejected:
    """Review round 1 (R1-R4): duplicate JSON keys must fail closed.

    ``json.loads`` keeps the last value for a repeated key, so crafted
    output can shadow findings, downgrade severity, empty a diagnostics
    list or launder an absolute path into a clean one. Duplicated keys at
    any nesting level are a parse error. The payloads below splice a
    genuine repeated key into valid JSON text (Python dicts cannot hold
    duplicate keys, so ``json.dumps`` alone can never produce them).
    """

    def _splice(self, template: str, needle: str, replacement: str) -> str:
        """Insert ``replacement`` right before ``needle`` in ``template``."""
        assert template.count(needle) == 1
        return template.replace(needle, replacement + needle)

    def test_ruff_duplicate_severity_key_rejected(self) -> None:
        # R2: severity "error" then duplicate severity "info" in one finding.
        payload = self._splice(
            ruff_json([ruff_diagnostic()]),
            '"severity": "error"',
            '"severity": "info", ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            normalise_ruff_json(payload)

    def test_ruff_duplicate_severity_survives_exit_code_check(self) -> None:
        # R2 variant: the laundered severity also survives tool_exit_code=1.
        payload = self._splice(
            ruff_json([ruff_diagnostic()]),
            '"severity": "error"',
            '"severity": "info", ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            run_static_analysis(payload, tool="ruff", tool_exit_code=1)

    def test_ruff_absolute_path_laundered_by_duplicate_filename(self) -> None:
        # R4: filename "/etc/passwd" then duplicate filename "src/a.py".
        payload = self._splice(
            ruff_json([ruff_diagnostic()]),
            '"filename": "src/leak.py"',
            '"filename": "/etc/passwd", ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            normalise_ruff_json(payload)

    def test_ruff_duplicate_key_inside_nested_location(self) -> None:
        # Duplicate key inside a nested object (location) at depth 2.
        payload = self._splice(
            ruff_json([ruff_diagnostic()]),
            '"column": 8',
            '"row": 1, ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            normalise_ruff_json(payload)

    def test_pyright_duplicate_generaldiagnostics_rejected(self) -> None:
        # R1: one error, then duplicate "generalDiagnostics": [] shadows it.
        payload = self._splice(
            pyright_json([pyright_diagnostic()]),
            '"generalDiagnostics": [',
            '"generalDiagnostics": [], ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            normalise_pyright_json(payload)

    def test_pyright_duplicate_generaldiagnostics_default_exit_code(self) -> None:
        # R1 variant: laundered empty list under default tool_exit_code=None.
        payload = self._splice(
            pyright_json([pyright_diagnostic()]),
            '"generalDiagnostics": [',
            '"generalDiagnostics": [], ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            run_static_analysis(payload, tool="pyright")

    def test_pyright_duplicate_key_inside_nested_range(self) -> None:
        # Duplicate key inside a nested range object at depth 3.
        payload = self._splice(
            pyright_json([pyright_diagnostic()]),
            '"character": 9',
            '"line": 1, ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            normalise_pyright_json(payload)

    def test_bandit_duplicate_results_key_rejected(self) -> None:
        # R3: duplicate "results" key shadows the finding list.
        payload = self._splice(
            bandit_json([bandit_finding()], bandit_metrics(tally={"MEDIUM": 1})),
            '"results": [',
            '"results": [], ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            normalise_bandit_json(payload)

    def test_bandit_duplicate_key_inside_metrics_totals(self) -> None:
        # Duplicate key inside the metrics cross-check object at depth 2.
        payload = self._splice(
            bandit_json([], bandit_metrics(tally={"MEDIUM": 1})),
            '"SEVERITY.MEDIUM": 1',
            '"SEVERITY.MEDIUM": 0, ',
        )
        with pytest.raises(StaticAnalysisParseError, match="duplicate"):
            normalise_bandit_json(payload)

    def test_ruff_duplicate_entry_is_not_a_duplicate_key(self) -> None:
        # ruff's top level is a list: a duplicated ENTRY is not a duplicated
        # KEY; it is a legitimate duplicate finding (kept and flagged).
        result = normalise_ruff_json(ruff_json([ruff_diagnostic(), ruff_diagnostic()]))
        assert len(result.findings) == 2
        assert any(e.kind == "duplicate_finding" for e in result.events)

    def test_duplicate_key_error_message_names_the_key(self) -> None:
        # The parse error names the offending key for triage.
        payload = self._splice(
            ruff_json([ruff_diagnostic()]),
            '"severity": "error"',
            '"severity": "info", ',
        )
        with pytest.raises(StaticAnalysisParseError, match="severity"):
            normalise_ruff_json(payload)


class TestParserHardening:
    """Malformed input must never leak a non-contract exception.

    A bare 5 000-digit int literal trips CPython's int conversion limit
    inside ``json.loads`` (plain ``ValueError``) and deeply nested arrays
    trip ``RecursionError``; both must surface as
    ``StaticAnalysisParseError``. Which layer rejects deep nesting is a
    CPython-version detail (<= 3.13: ``RecursionError``; 3.14: the
    iterative array scanner parses it and shape validation rejects it);
    the fail-closed outcome is not.
    """

    def test_huge_integer_raises_parse_error_not_valueerror(self) -> None:
        # The digit limit applies to int literals, not digit strings.
        payload = '[{"location": {"row": ' + "1" * 5000 + "}}]"
        with pytest.raises(StaticAnalysisParseError, match="malformed"):
            run_static_analysis(payload, tool="ruff")

    def test_deep_nesting_raises_parse_error_not_recursionerror(self) -> None:
        # Version-robust: on CPython <= 3.13 ``json.loads`` raises
        # RecursionError (converted to a parse error); on 3.14 the
        # iterative array scanner parses the payload and entry validation
        # rejects it ("entry 0 is not a JSON object"). Assert the contract
        # that holds on every version: StaticAnalysisParseError, never a
        # leaked RecursionError.
        payload = "[" * 20000 + "]" * 20000
        with pytest.raises(StaticAnalysisParseError):
            run_static_analysis(payload, tool="ruff")

    def test_deep_nesting_bandit_rejected(self) -> None:
        # Same fail-closed contract through the bandit dialect: nested
        # objects trip ``RecursionError`` on <= 3.13 and a
        # ``JSONDecodeError`` on 3.14, both converted to
        # ``StaticAnalysisParseError``. The rejecting layer is
        # version-dependent; the outcome must not be.
        payload = '{"a": {"a": ' * 20000 + "1" + "}" * 20000
        with pytest.raises(StaticAnalysisParseError):
            run_static_analysis(payload, tool="bandit")

    def test_huge_integer_in_bandit_metrics_rejected(self) -> None:
        payload = json.dumps(
            {
                "errors": [],
                "results": [],
                "metrics": {"_totals": {"SEVERITY.MEDIUM": 1}},
            }
        ).replace("1", "1" * 5000, 1)
        with pytest.raises(StaticAnalysisParseError, match="malformed"):
            normalise_bandit_json(payload)
