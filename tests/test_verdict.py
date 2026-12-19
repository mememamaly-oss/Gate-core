"""Tests for the M0 Session 4 verdict engine.

Written BEFORE the implementation (test-first rule in AGENTS.md): the first
run of this suite is red (missing module ``gate_core.verdict``), then green
after ``src/gate_core/verdict.py`` is implemented.

The module is imported as ``from gate_core import verdict`` and used
qualified, so the import block stays isort-stable whether or not the
implementation file exists yet.

Run: ``uv run pytest``
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from gate_core import verdict
from gate_core.contracts import Finding, StageResult

HEX64: str = "a" * 64
DIGEST: str = f"sha256:{HEX64}"
REQUIRED: tuple[str, ...] = ("lint", "tests")

STAGE_NAMES: tuple[str, ...] = ("lint", "tests", "audit", "build")
SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
OUTCOMES_WHEN_REQUIRED: tuple[str, ...] = ("passed", "failed", "skipped", "error")
OUTCOMES_WHEN_OPTIONAL: tuple[str, ...] = (
    "passed",
    "failed",
    "skipped",
    "error",
    "not_required",
)
HARD_SEVERITY_LIST: tuple[str, ...] = ("high", "critical")

STAGE_NAME_STRATEGY: st.SearchStrategy[str] = st.sampled_from(STAGE_NAMES)
REQUIRED_STRATEGY: st.SearchStrategy[tuple[str, ...]] = st.lists(
    STAGE_NAME_STRATEGY, max_size=4
).map(lambda names: tuple(sorted(set(names))))


def make_stage_result(**overrides: Any) -> StageResult:
    """Return a valid passed required StageResult named 'lint'."""
    data: dict[str, Any] = {
        "stage": "lint",
        "required": True,
        "outcome": "passed",
        "stage_config_digest": DIGEST,
        "runtime_config_digest": DIGEST,
        "evidence_hashes": (HEX64,),
    }
    data.update(overrides)
    return StageResult(**data)


def make_finding(**overrides: Any) -> Finding:
    """Return a valid low-severity Finding on src/main.py line 10."""
    data: dict[str, Any] = {
        "fingerprint": "fp-001",
        "severity": "low",
        "status": "new",
        "rule_id": "GATE-001",
        "path": "src/main.py",
        "line": 10,
        "message": "example finding message",
    }
    data.update(overrides)
    return Finding(**data)


@st.composite
def stage_result_strategy(draw: st.DrawFn) -> StageResult:
    """Any contract-valid StageResult over the fixed name domain."""
    required = draw(st.booleans())
    outcomes = OUTCOMES_WHEN_REQUIRED if required else OUTCOMES_WHEN_OPTIONAL
    return make_stage_result(
        stage=draw(STAGE_NAME_STRATEGY),
        required=required,
        outcome=draw(st.sampled_from(outcomes)),
    )


def draw_bad_bundle(
    data: st.DataObject,
    required: tuple[str, ...],
) -> tuple[StageResult, tuple[Finding, ...]]:
    """Draw a stage bundle whose own contribution is never a pass.

    A bundle is a (StageResult, findings) pair. Whatever the rest of the
    input looks like, this stage alone (with its findings attached to its
    own name) contributes at least ``needs_human`` strictness.
    """
    kind = data.draw(st.sampled_from(("failed", "error", "anomaly", "hard-finding")))
    if kind == "failed":
        return (
            make_stage_result(
                stage=data.draw(STAGE_NAME_STRATEGY),
                required=data.draw(st.booleans()),
                outcome="failed",
            ),
            (),
        )
    if kind == "error":
        return (
            make_stage_result(
                stage=data.draw(STAGE_NAME_STRATEGY),
                required=data.draw(st.booleans()),
                outcome="error",
            ),
            (),
        )
    if kind == "hard-finding":
        severity = data.draw(st.sampled_from(HARD_SEVERITY_LIST))
        return (
            make_stage_result(
                stage=data.draw(STAGE_NAME_STRATEGY),
                required=data.draw(st.booleans()),
                outcome="passed",
            ),
            (make_finding(severity=severity),),
        )
    # kind == "anomaly": a stage whose requiredness contradicts the run.
    if required:
        name = data.draw(st.sampled_from(required))
        anomaly = data.draw(st.sampled_from(("skipped", "not_required", "flag-mismatch")))
        if anomaly == "skipped":
            return make_stage_result(stage=name, required=True, outcome="skipped"), ()
        if anomaly == "not_required":
            return make_stage_result(stage=name, required=False, outcome="not_required"), ()
        return make_stage_result(stage=name, required=False, outcome="passed"), ()
    return (
        make_stage_result(
            stage=data.draw(STAGE_NAME_STRATEGY),
            required=True,
            outcome="passed",
        ),
        (),
    )


class TestPassPath:
    def test_all_required_stages_passed(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(), make_stage_result(stage="tests")], REQUIRED
        )
        assert result.decision == "pass"
        assert result.decision_trace[-1].endswith("-> pass")
        assert result.summary.total_stages == 2
        assert result.summary.trace_entries == 3

    def test_passed_stage_lines_follow_input_order(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(stage="tests"), make_stage_result()], REQUIRED
        )
        assert result.decision_trace[0].startswith("stage 'tests'")
        assert result.decision_trace[1].startswith("stage 'lint'")
        assert "outcome=passed" in result.decision_trace[0]

    def test_optional_passed_stage_still_passes(self) -> None:
        optional = make_stage_result(stage="audit", required=False)
        stages = [make_stage_result(), make_stage_result(stage="tests"), optional]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert "(optional)" in result.decision_trace[2]

    def test_optional_skipped_stage_still_passes(self) -> None:
        optional = make_stage_result(stage="audit", required=False, outcome="skipped")
        stages = [make_stage_result(), make_stage_result(stage="tests"), optional]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert "outcome=skipped (optional stage not run)" in result.decision_trace[2]

    def test_optional_not_required_outcome_still_passes(self) -> None:
        optional = make_stage_result(stage="audit", required=False, outcome="not_required")
        stages = [make_stage_result(), make_stage_result(stage="tests"), optional]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "pass"
        assert "outcome=not_required (optional stage)" in result.decision_trace[2]

    def test_soft_findings_do_not_block(self) -> None:
        findings = {"lint": (make_finding(), make_finding(severity="info"))}
        stages = [make_stage_result(), make_stage_result(stage="tests")]
        result = verdict.render_verdict(stages, REQUIRED, findings)
        assert result.decision == "pass"
        assert "non-blocking" in " ".join(result.decision_trace)
        assert "2 finding(s) (low=1, info=1) (non-blocking)" in " ".join(result.decision_trace)
        assert result.summary.soft_findings == 2
        assert result.summary.hard_findings == 0

    def test_no_required_stages_passes(self) -> None:
        result = verdict.render_verdict([make_stage_result(stage="audit", required=False)], ())
        assert result.decision == "pass"
        assert result.decision_trace[-1].startswith("no required stages")
        assert result.summary.required_stages == 0


class TestBlockRules:
    def test_failed_required_stage_blocks(self) -> None:
        result = verdict.render_verdict([make_stage_result(outcome="failed")], REQUIRED)
        assert result.decision == "block"
        assert "outcome=failed -> block" in result.decision_trace[0]

    def test_hard_finding_on_required_stage_blocks(self) -> None:
        findings = {"lint": (make_finding(severity="high"),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "block"
        assert "-> block" in result.decision_trace[1]

    def test_hard_finding_on_optional_stage_blocks(self) -> None:
        optional = make_stage_result(stage="audit", required=False)
        findings = {"audit": (make_finding(severity="critical"),)}
        result = verdict.render_verdict([optional], (), findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 1

    @pytest.mark.parametrize("severity", ["high", "critical"])
    def test_each_hard_severity_blocks(self, severity: str) -> None:
        findings = {"lint": (make_finding(severity=severity),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "block"

    def test_block_outranks_needs_human(self) -> None:
        stages = [
            make_stage_result(outcome="failed"),
            make_stage_result(stage="tests", outcome="skipped"),
        ]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "block"

    def test_soft_findings_do_not_mute_failed_required(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(outcome="failed")], REQUIRED, {"lint": (make_finding(),)}
        )
        assert result.decision == "block"


class TestNeedsHumanRules:
    def test_empty_stage_list_needs_human(self) -> None:
        result = verdict.render_verdict([], REQUIRED)
        assert result.decision == "needs_human"
        assert "stage result list is empty" in result.decision_trace[0]
        assert result.summary.total_stages == 0

    def test_required_stage_skipped_needs_human(self) -> None:
        result = verdict.render_verdict([make_stage_result(outcome="skipped")], REQUIRED)
        assert result.decision == "needs_human"
        assert "outcome=skipped -> needs_human" in result.decision_trace[0]

    def test_required_stage_error_needs_human(self) -> None:
        result = verdict.render_verdict([make_stage_result(outcome="error")], REQUIRED)
        assert result.decision == "needs_human"
        assert "outcome=error -> needs_human" in result.decision_trace[0]

    def test_optional_stage_error_never_passes(self) -> None:
        optional = make_stage_result(stage="audit", required=False, outcome="error")
        result = verdict.render_verdict([optional], ())
        assert result.decision == "needs_human"
        assert "never pass" in result.decision_trace[0]

    def test_optional_stage_failed_needs_human_not_block(self) -> None:
        optional = make_stage_result(stage="audit", required=False, outcome="failed")
        result = verdict.render_verdict([optional], ())
        assert result.decision == "needs_human"
        assert "never pass" in result.decision_trace[0]

    def test_not_required_when_required_needs_human(self) -> None:
        stage = make_stage_result(stage="lint", required=False, outcome="not_required")
        result = verdict.render_verdict([stage], REQUIRED)
        assert result.decision == "needs_human"
        assert "not_required while stage is required" in result.decision_trace[0]

    def test_required_stage_missing_from_results_needs_human(self) -> None:
        result = verdict.render_verdict([make_stage_result()], REQUIRED)
        assert result.decision == "needs_human"
        assert "required stage 'tests' missing" in " ".join(result.decision_trace)
        assert result.summary.required_missing == 1

    def test_stage_declares_required_but_run_does_not(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ())
        assert result.decision == "needs_human"
        assert "declares required=True while the run does not require it" in " ".join(
            result.decision_trace
        )

    def test_stage_declares_optional_but_run_requires(self) -> None:
        stage = make_stage_result(required=False)
        result = verdict.render_verdict([stage], REQUIRED)
        assert result.decision == "needs_human"
        assert "declares required=False while the run requires it" in " ".join(
            result.decision_trace
        )


class TestDuplicateStageNames:
    def test_duplicate_names_never_pass_even_when_all_passed(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests"), make_stage_result()]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.decision == "needs_human"
        assert "duplicate stage name 'lint' (2 results)" in result.decision_trace[0]
        assert result.summary.duplicate_stage_names == 1
        assert result.summary.total_stages == 3

    def test_duplicate_reason_precedes_stage_lines(self) -> None:
        stages = [make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",))
        assert result.decision_trace[0].startswith("duplicate stage name 'lint'")
        assert result.decision_trace[1].startswith("stage 'lint'")
        assert result.decision_trace[2].startswith("stage 'lint'")

    def test_triple_duplicate_reports_result_count(self) -> None:
        stages = [make_stage_result(), make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",))
        assert "(3 results)" in result.decision_trace[0]
        assert result.summary.duplicate_stage_names == 1
        assert result.summary.total_stages == 3

    def test_duplicate_with_hard_finding_blocks(self) -> None:
        findings = {"lint": (make_finding(severity="high"),)}
        stages = [make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",), findings)
        assert result.decision == "block"

    def test_duplicate_optional_stage_needs_human(self) -> None:
        optional = make_stage_result(stage="audit", required=False)
        result = verdict.render_verdict([optional, optional], ())
        assert result.decision == "needs_human"
        assert "duplicate stage name 'audit' (2 results)" in result.decision_trace[0]

    def test_duplicate_name_findings_counted_once(self) -> None:
        findings = {"lint": (make_finding(), make_finding(severity="info"))}
        stages = [make_stage_result(), make_stage_result()]
        result = verdict.render_verdict(stages, ("lint",), findings)
        assert result.summary.soft_findings == 2
        finding_lines = [line for line in result.decision_trace if "finding(s)" in line]
        assert len(finding_lines) == 1


class TestOrphanFindings:
    def test_findings_for_unknown_stage_needs_human(self) -> None:
        findings = {"ghost": (make_finding(),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "needs_human"
        assert "findings attributed to unknown stage 'ghost'" in " ".join(result.decision_trace)
        assert result.summary.soft_findings == 1

    def test_hard_orphan_finding_blocks(self) -> None:
        findings = {"ghost": (make_finding(severity="critical"),)}
        result = verdict.render_verdict([make_stage_result()], REQUIRED, findings)
        assert result.decision == "block"
        assert result.summary.hard_findings == 1

    def test_orphan_lines_sorted_deterministically(self) -> None:
        findings = {"zeta": (make_finding(),), "alpha": (make_finding(),)}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        orphan_lines = [line for line in result.decision_trace if "unknown stage" in line]
        assert orphan_lines[0].startswith("findings attributed to unknown stage 'alpha'")
        assert orphan_lines[1].startswith("findings attributed to unknown stage 'zeta'")

    def test_empty_orphan_key_still_flagged(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",), {"ghost": ()})
        assert result.decision == "needs_human"
        assert "unknown stage 'ghost'" in " ".join(result.decision_trace)


class TestStrictModel:
    def test_verdict_rejects_extra_fields(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["surprise"] = 1
        with pytest.raises(ValidationError, match="extra_forbidden"):
            verdict.Verdict.model_validate_json(json.dumps(payload))

    def test_summary_rejects_extra_fields(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["summary"]["surprise"] = 1
        with pytest.raises(ValidationError, match="extra_forbidden"):
            verdict.VerdictSummary.model_validate_json(json.dumps(payload["summary"]))

    def test_unknown_decision_value_rejected(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["decision"] = "maybe"
        with pytest.raises(ValidationError):
            verdict.Verdict.model_validate_json(json.dumps(payload))

    def test_mutation_rejected(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        with pytest.raises(ValidationError, match="frozen"):
            result.decision = "block"

    def test_summary_counts_must_be_ints(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("lint",))
        payload = json.loads(result.model_dump_json())
        payload["summary"]["hard_findings"] = "1"
        with pytest.raises(ValidationError):
            verdict.VerdictSummary.model_validate_json(json.dumps(payload["summary"]))

    def test_verdict_json_round_trip(self) -> None:
        result = verdict.render_verdict(
            [make_stage_result(), make_stage_result(stage="tests", outcome="failed")],
            REQUIRED,
            {"lint": (make_finding(severity="high"),)},
        )
        restored = verdict.Verdict.model_validate_json(result.model_dump_json())
        assert restored == result


class TestDeterminism:
    def test_same_input_identical_verdict(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests", outcome="error")]
        first = verdict.render_verdict(stages, REQUIRED)
        second = verdict.render_verdict(stages, REQUIRED)
        assert first == second
        assert first.decision_trace == second.decision_trace

    def test_required_set_order_irrelevant(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests")]
        assert verdict.render_verdict(stages, ("lint", "tests")) == verdict.render_verdict(
            stages, ("tests", "lint")
        )

    def test_decision_invariant_under_stage_permutation(self) -> None:
        stages = [
            make_stage_result(outcome="failed"),
            make_stage_result(stage="tests", outcome="skipped"),
            make_stage_result(stage="audit", required=False, outcome="error"),
        ]
        assert (
            verdict.render_verdict(stages, REQUIRED).decision
            == verdict.render_verdict(list(reversed(stages)), REQUIRED).decision
        )

    def test_missing_required_lines_sorted(self) -> None:
        result = verdict.render_verdict([make_stage_result()], ("zeta", "alpha", "lint"))
        missing_lines = [
            line for line in result.decision_trace if "missing from stage results" in line
        ]
        assert missing_lines[0].startswith("required stage 'alpha'")
        assert missing_lines[1].startswith("required stage 'zeta'")

    def test_inputs_not_mutated(self) -> None:
        stages = [make_stage_result(), make_stage_result(stage="tests", outcome="error")]
        expected_stages = [make_stage_result(), make_stage_result(stage="tests", outcome="error")]
        finding = make_finding()
        findings = {"lint": (finding,)}
        verdict.render_verdict(stages, ("lint", "tests"), findings)
        assert stages == expected_stages
        assert findings == {"lint": (finding,)}


class TestSummaryCounts:
    def test_stages_by_outcome_zero_filled(self) -> None:
        stages = [make_stage_result(outcome="failed"), make_stage_result(stage="tests")]
        result = verdict.render_verdict(stages, REQUIRED)
        assert result.summary.stages_by_outcome == {
            "passed": 1,
            "failed": 1,
            "skipped": 0,
            "error": 0,
            "not_required": 0,
        }

    def test_findings_by_severity_zero_filled(self) -> None:
        findings = {"lint": (make_finding(severity="high"), make_finding(severity="info"))}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.summary.findings_by_severity == {
            "info": 1,
            "low": 0,
            "medium": 0,
            "high": 1,
            "critical": 0,
        }
        assert result.summary.hard_findings == 1
        assert result.summary.soft_findings == 1

    def test_orphan_findings_counted_in_summary(self) -> None:
        findings = {"ghost": (make_finding(severity="critical"),)}
        result = verdict.render_verdict([make_stage_result()], ("lint",), findings)
        assert result.summary.hard_findings == 1
        assert result.summary.findings_by_severity["critical"] == 1

    def test_trace_entries_matches_trace_length(self) -> None:
        scenarios = (
            verdict.render_verdict([], ("lint",)),
            verdict.render_verdict([make_stage_result()], ("lint",), {"lint": (make_finding(),)}),
            verdict.render_verdict([make_stage_result(outcome="failed")], REQUIRED),
        )
        for result in scenarios:
            assert result.summary.trace_entries == len(result.decision_trace)

    def test_empty_input_summary(self) -> None:
        result = verdict.render_verdict([], ("lint",))
        assert result.summary.total_stages == 0
        assert result.summary.required_stages == 1
        assert result.summary.required_missing == 1
        assert result.summary.duplicate_stage_names == 0
        assert result.summary.stages_by_outcome == {
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "error": 0,
            "not_required": 0,
        }
        assert result.summary.findings_by_severity == {
            "info": 0,
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0,
        }
        assert result.summary.hard_findings == 0
        assert result.summary.soft_findings == 0
        assert len(result.decision_trace) == 2


class TestInputValidation:
    def test_non_stage_result_element_rejected(self) -> None:
        stages: Any = [make_stage_result(), object()]
        with pytest.raises(TypeError, match=r"stage_results\[1\]"):
            verdict.render_verdict(stages, ("lint",))

    def test_non_finding_entry_rejected(self) -> None:
        findings: Any = {"lint": (make_finding(), object())}
        with pytest.raises(TypeError, match=r"findings_by_stage\['lint'\]\[1\]"):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_non_sequence_findings_rejected(self) -> None:
        findings: Any = {"lint": 5}
        with pytest.raises(TypeError, match="sequence"):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_non_mapping_findings_rejected(self) -> None:
        findings: Any = ["lint"]
        with pytest.raises(TypeError, match="mapping"):
            verdict.render_verdict([make_stage_result()], ("lint",), findings)

    def test_non_string_required_name_rejected(self) -> None:
        required: Any = ("lint", 5)
        with pytest.raises(TypeError, match="required_stages"):
            verdict.render_verdict([make_stage_result()], required)

    def test_empty_required_name_rejected(self) -> None:
        required: Any = ("lint", "")
        with pytest.raises(ValueError, match="empty"):
            verdict.render_verdict([make_stage_result()], required)


class TestDocumentedDecisions:
    def test_hard_severities_are_high_and_critical(self) -> None:
        assert set(verdict.HARD_SEVERITIES) == {"high", "critical"}

    def test_decision_strictness_order(self) -> None:
        assert verdict.DECISION_STRICTNESS == {"pass": 0, "needs_human": 1, "block": 2}

    def test_findings_line_lists_severities_in_descending_order(self) -> None:
        findings = (
            make_finding(severity="info"),
            make_finding(severity="critical"),
            make_finding(severity="high"),
        )
        result = verdict.render_verdict([make_stage_result()], ("lint",), {"lint": findings})
        assert "3 finding(s) (critical=1, high=1, info=1) -> block" in " ".join(
            result.decision_trace
        )


class TestProperties:
    @given(data=st.data())
    def test_adding_worse_stage_never_loosens_decision(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        base = data.draw(st.lists(stage_result_strategy(), max_size=4))
        bad_stage, bad_findings = draw_bad_bundle(data, required)
        findings = {bad_stage.stage: bad_findings} if bad_findings else None
        before = verdict.render_verdict(base, required)
        after = verdict.render_verdict([*base, bad_stage], required, findings)
        assert (
            verdict.DECISION_STRICTNESS[after.decision]
            >= verdict.DECISION_STRICTNESS[before.decision]
        )

    @given(data=st.data())
    def test_bad_stage_present_never_passes(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        base = data.draw(st.lists(stage_result_strategy(), max_size=3))
        bad_stage, bad_findings = draw_bad_bundle(data, required)
        findings = {bad_stage.stage: bad_findings} if bad_findings else None
        result = verdict.render_verdict([*base, bad_stage], required, findings)
        assert result.decision != "pass"

    @given(data=st.data())
    def test_same_input_renders_identical_verdict(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        stages = data.draw(st.lists(stage_result_strategy(), max_size=5))
        first = verdict.render_verdict(stages, required)
        second = verdict.render_verdict(stages, required)
        assert first == second
        assert first.decision_trace == second.decision_trace

    @given(data=st.data())
    def test_decision_invariant_under_permutation(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        stages = data.draw(st.lists(stage_result_strategy(), max_size=4))
        shuffled = data.draw(st.permutations(stages))
        assert (
            verdict.render_verdict(stages, required).decision
            == verdict.render_verdict(shuffled, required).decision
        )

    @given(stages=st.lists(stage_result_strategy(), max_size=3))
    def test_missing_required_stage_never_passes(self, stages: list[StageResult]) -> None:
        result = verdict.render_verdict(stages, STAGE_NAMES)
        assert result.decision != "pass"

    @given(data=st.data())
    def test_adding_hard_finding_never_loosens_decision(self, data: st.DataObject) -> None:
        required = data.draw(REQUIRED_STRATEGY)
        stages = data.draw(st.lists(stage_result_strategy(), max_size=4))
        name = data.draw(STAGE_NAME_STRATEGY)
        severity = data.draw(st.sampled_from(HARD_SEVERITY_LIST))
        before = verdict.render_verdict(stages, required)
        after = verdict.render_verdict(stages, required, {name: (make_finding(severity=severity),)})
        assert (
            verdict.DECISION_STRICTNESS[after.decision]
            >= verdict.DECISION_STRICTNESS[before.decision]
        )
