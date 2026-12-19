"""Verdict engine for Gate (M0, Session 4).

Pure decision logic: renders a ``Verdict`` report (decision, an ordered
human-readable decision trace, and summary counts) from an ordered list of
``StageResult`` contract objects, the run's required-stage set, and the
findings each stage produced. No network, no LLM, no filesystem access, no
clock, no randomness: the same inputs always render an identical verdict.
Non-contract input objects raise ``TypeError``/``ValueError``; every valid
input renders a verdict (nothing valid raises).

Documented interpretation of the Session 4 (frozen v5.2) brief
===============================================================

Decision and strictness
-----------------------
``decision`` is one of ``pass`` | ``block`` | ``needs_human``, ranked by
strictness ``pass < needs_human < block`` (``DECISION_STRICTNESS``). The
rendered decision is the maximum strictness over all collected reasons, so
combining reasons can only ever make the verdict stricter, never looser —
the fail-closed monotonicity property: adding a worse stage result (or a
hard finding) never improves the decision.

Block reasons
-------------
- any hard-severity finding — severity ``high`` or ``critical``
  (``HARD_SEVERITIES``) — on ANY stage, required or optional, attributed
  or orphaned; or
- a FAILED required stage.

needs_human reasons (never a pass)
----------------------------------
- the stage result list is empty (nothing was verified);
- a required stage was skipped, errored, or is absent from the results
  entirely (an absent required stage is treated as skipped);
- a required stage says ``not_required`` or declares ``required=False``
  while the run's required set includes it (not_required-when-required);
- duplicate stage names: the input is rejected as a whole — neither
  last-wins nor first-wins; both results are still fully evaluated (so
  harder signals can still block) and both are counted in the summary;
- a failed or errored OPTIONAL stage: the brief enumerates block only for
  failed required stages and hard findings, and fail-closed defaults the
  unlisted case to needs_human — never a pass;
- findings attributed (via ``findings_by_stage``) to a stage name that is
  not in the stage results (orphan findings), even when the orphaned
  sequence is empty — the run's bookkeeping names a stage that did not
  report;
- a stage whose self-declared ``required`` flag disagrees with the run's
  required set in EITHER direction: the two requiredness sources must
  agree, otherwise a human decides.

Pass
----
Only when the list is non-empty and duplicate-free, every required stage
is present and passed with consistent flags, no stage failed or errored,
and no finding is hard-severity.

Findings
--------
``Finding`` carries no stage field and ``StageResult`` carries no findings
field, so findings enter per stage via ``findings_by_stage`` (stage name ->
findings), mirroring the per-stage bundles the stage adapters already
produce (e.g. ``StaticAnalysisResult``). Soft severities (info / low /
medium) never block; they are counted and cited in the trace. ``high`` and
``critical`` block (``HARD_SEVERITIES``): they are the top rungs of the
contract's five-level ladder, and the adapters map only genuinely severe
tool output there (bandit ``HIGH``; nothing else). Findings for a
duplicated stage name are attributed once, to the first result carrying
that name — the duplicate itself already forces needs_human.

Determinism
-----------
Stage entries follow input order; duplicate names are reported in
first-occurrence order; orphan-finding and missing-required lines are
reported in sorted (alphabetical) order; the required set is normalised
by validation + deduplication + sorting. The verdict never depends on dict
iteration order, hash seeds, wall-clock time, or randomness: same input,
identical verdict and identical trace order.

Trace format
------------
Each line cites the stage, the outcome, or the finding severities it
depends on, e.g. ``stage 'lint' (required): outcome=failed -> block`` or
``stage 'lint': 2 finding(s) (critical=1, low=1) -> block``. Severity
counts inside a line are the non-zero severities in descending order. A
pass closes the trace with one summary line.

Out of M0 scope (documented decision): integrity-event aggregation
(``IntegrityEvent`` is consumed elsewhere), baseline comparison, CLI
wiring, and report rendering beyond this model.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict

from gate_core.contracts import Finding, StageResult

Decision = Literal["pass", "block", "needs_human"]

#: Strictness ranking of the three decisions: pass < needs_human < block.
#: The rendered decision is the maximum strictness over all reasons, so
#: extra reasons can only make the verdict stricter, never looser.
_DECISION_RANKS: tuple[tuple[Decision, int], ...] = (
    ("pass", 0),
    ("needs_human", 1),
    ("block", 2),
)
DECISION_STRICTNESS: dict[Decision, int] = dict(_DECISION_RANKS)

#: Finding severities that block: the top two rungs of the contract's
#: five-level ladder. Re-tune here if the adapters' severity mapping moves.
HARD_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})

_OUTCOME_ORDER: tuple[str, ...] = (
    "passed",
    "failed",
    "skipped",
    "error",
    "not_required",
)
_SEVERITY_ORDER: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
_SEVERITY_DESCENDING: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


class VerdictSummary(BaseModel):
    """Aggregate counts that accompany a :class:`Verdict`.

    ``duplicate_stage_names`` counts distinct duplicated names (not extra
    occurrences); ``stages_by_outcome`` and ``findings_by_severity`` are
    zero-filled over the full contract vocabularies, in contract order.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    total_stages: int
    required_stages: int
    required_missing: int
    duplicate_stage_names: int
    stages_by_outcome: dict[str, int]
    findings_by_severity: dict[str, int]
    hard_findings: int
    soft_findings: int
    trace_entries: int


class Verdict(BaseModel):
    """Final gate verdict: decision, ordered trace, summary counts."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    decision: Decision
    decision_trace: tuple[str, ...]
    summary: VerdictSummary


def _check_required_name(index: int, value: object) -> str:
    """Validate one required-stage name; fail closed on non-strings/empties."""
    if not isinstance(value, str):
        raise TypeError(f"required_stages[{index}] must be a string, got {type(value).__name__}")
    if not value:
        raise ValueError("required stage names must not be empty")
    return value


def _check_mapping(value: object) -> None:
    if not isinstance(value, Mapping):
        raise TypeError(f"findings_by_stage must be a mapping, got {type(value).__name__}")


def _check_str_key(value: object) -> None:
    if not isinstance(value, str):
        raise TypeError(f"findings_by_stage keys must be strings, got {type(value).__name__}")


def _check_findings_sequence(key: str, value: object) -> None:
    if not isinstance(value, Sequence):
        raise TypeError(
            f"findings_by_stage[{key!r}] must be a sequence, got {type(value).__name__}"
        )


def _check_finding(key: str, index: int, value: object) -> None:
    if not isinstance(value, Finding):
        raise TypeError(
            f"findings_by_stage[{key!r}][{index}] must be a Finding, got {type(value).__name__}"
        )


def _check_stage_result(index: int, value: object) -> None:
    if not isinstance(value, StageResult):
        raise TypeError(f"stage_results[{index}] must be a StageResult, got {type(value).__name__}")


def _normalise_required(required_stages: Iterable[str]) -> tuple[str, ...]:
    """Validate the required-stage names; return them sorted and deduplicated."""
    names = [_check_required_name(index, name) for index, name in enumerate(required_stages)]
    return tuple(sorted(set(names)))


def _validated_findings(
    findings_by_stage: Mapping[str, Sequence[Finding]] | None,
) -> Mapping[str, Sequence[Finding]]:
    """Return the mapping (or an empty one), validating shape and entries.

    Each runtime check runs inside a helper that takes the value as plain
    ``object``: the declared types are trusted statically, but callers may
    pass dynamically-typed values.
    """
    if findings_by_stage is None:
        return {}
    _check_mapping(findings_by_stage)
    for key, value in findings_by_stage.items():
        _check_str_key(key)
        _check_findings_sequence(key, value)
        for index, finding in enumerate(value):
            _check_finding(key, index, finding)
    return findings_by_stage


def _format_severity_counts(counts: Mapping[str, int]) -> str:
    """Render the non-zero severity counts in descending severity order."""
    parts = [
        f"{severity}={counts[severity]}"
        for severity in _SEVERITY_DESCENDING
        if counts.get(severity, 0)
    ]
    return ", ".join(parts)


def _count_findings(findings: Sequence[Finding]) -> tuple[dict[str, int], int]:
    """Return (per-severity counts, hard count); soft count is the rest."""
    counts: dict[str, int] = {}
    hard = 0
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        if finding.severity in HARD_SEVERITIES:
            hard += 1
    return counts, hard


def render_verdict(
    stage_results: Sequence[StageResult],
    required_stages: Iterable[str] = (),
    findings_by_stage: Mapping[str, Sequence[Finding]] | None = None,
) -> Verdict:
    """Render the gate verdict for one completed run.

    Fail-closed, pure, deterministic; see the module docstring for the
    full rule set. ``stage_results`` are processed in input order (the
    trace follows that order), ``required_stages`` is normalised by
    validation + deduplication + sorting, and ``findings_by_stage``
    attributes findings to stage names.
    """
    findings = _validated_findings(findings_by_stage)
    for index, result in enumerate(stage_results):
        _check_stage_result(index, result)
    required = _normalise_required(required_stages)
    required_set = frozenset(required)

    trace: list[str] = []
    block = False
    needs_human = False
    outcome_counts: dict[str, int] = dict.fromkeys(_OUTCOME_ORDER, 0)
    severity_counts: dict[str, int] = dict.fromkeys(_SEVERITY_ORDER, 0)
    hard_total = 0
    soft_total = 0

    name_occurrences: dict[str, int] = {}
    duplicate_names: list[str] = []
    seen: set[str] = set()
    for result in stage_results:
        name_occurrences[result.stage] = name_occurrences.get(result.stage, 0) + 1
        if result.stage in seen and result.stage not in duplicate_names:
            duplicate_names.append(result.stage)
        seen.add(result.stage)

    if not stage_results:
        trace.append("stage result list is empty: fail-closed -> needs_human")
        needs_human = True
    for name in duplicate_names:
        trace.append(
            f"duplicate stage name {name!r} ({name_occurrences[name]} results): "
            f"rejected, not last-wins -> needs_human"
        )
        needs_human = True

    findings_attributed: set[str] = set()
    for result in stage_results:
        stage = result.stage
        externally_required = stage in required_set
        role = "required" if externally_required else "optional"
        outcome_counts[result.outcome] += 1
        if result.outcome == "passed":
            trace.append(f"stage {stage!r} ({role}): outcome=passed")
        elif result.outcome == "failed":
            if externally_required:
                block = True
                trace.append(f"stage {stage!r} ({role}): outcome=failed -> block")
            else:
                needs_human = True
                trace.append(
                    f"stage {stage!r} ({role}): outcome=failed -> needs_human (never pass)"
                )
        elif result.outcome == "error":
            needs_human = True
            suffix = "" if externally_required else " (never pass)"
            trace.append(f"stage {stage!r} ({role}): outcome=error -> needs_human{suffix}")
        elif result.outcome == "skipped":
            if externally_required:
                needs_human = True
                trace.append(f"stage {stage!r} ({role}): outcome=skipped -> needs_human")
            else:
                trace.append(f"stage {stage!r} ({role}): outcome=skipped (optional stage not run)")
        else:  # not_required; the contract guarantees required is False here
            if externally_required:
                needs_human = True
                trace.append(
                    f"stage {stage!r} ({role}): outcome=not_required "
                    f"while stage is required -> needs_human"
                )
            else:
                trace.append(f"stage {stage!r} ({role}): outcome=not_required (optional stage)")
        if externally_required and not result.required and result.outcome != "not_required":
            needs_human = True
            trace.append(
                f"stage {stage!r} ({role}): declares required=False "
                f"while the run requires it -> needs_human"
            )
        elif not externally_required and result.required:
            needs_human = True
            trace.append(
                f"stage {stage!r} ({role}): declares required=True "
                f"while the run does not require it -> needs_human"
            )
        if stage not in findings_attributed:
            findings_attributed.add(stage)
            stage_findings: Sequence[Finding] = findings.get(stage, ())
            stage_counts, hard = _count_findings(stage_findings)
            for severity, count in stage_counts.items():
                severity_counts[severity] += count
            hard_total += hard
            soft_total += len(stage_findings) - hard
            if stage_findings:
                severity_part = _format_severity_counts(stage_counts)
                if hard:
                    block = True
                    trace.append(
                        f"stage {stage!r}: {len(stage_findings)} finding(s) "
                        f"({severity_part}) -> block"
                    )
                else:
                    trace.append(
                        f"stage {stage!r}: {len(stage_findings)} finding(s) "
                        f"({severity_part}) (non-blocking)"
                    )

    for key in sorted(findings):
        if key in seen:
            continue
        orphan_findings = findings[key]
        orphan_counts, hard = _count_findings(orphan_findings)
        for severity, count in orphan_counts.items():
            severity_counts[severity] += count
        hard_total += hard
        soft_total += len(orphan_findings) - hard
        needs_human = True
        if hard:
            block = True
        if orphan_findings:
            target = "block" if hard else "needs_human"
            trace.append(
                f"findings attributed to unknown stage {key!r}: "
                f"{len(orphan_findings)} finding(s) ({_format_severity_counts(orphan_counts)}) "
                f"-> {target}"
            )
        else:
            trace.append(
                f"findings attributed to unknown stage {key!r}: 0 finding(s) -> needs_human"
            )

    missing = [name for name in required if name not in seen]
    for name in missing:
        needs_human = True
        trace.append(
            f"required stage {name!r} missing from stage results: treated as skipped -> needs_human"
        )

    decision: Decision
    if block:
        decision = "block"
    elif needs_human:
        decision = "needs_human"
    else:
        decision = "pass"
        if required:
            trace.append(
                f"all {len(required)} required stage(s) satisfied; "
                f"no hard-severity findings -> pass"
            )
        else:
            trace.append(
                f"no required stages; {len(stage_results)} stage result(s) processed; "
                f"no blocking conditions -> pass"
            )

    summary = VerdictSummary(
        total_stages=len(stage_results),
        required_stages=len(required),
        required_missing=len(missing),
        duplicate_stage_names=len(duplicate_names),
        stages_by_outcome=dict(outcome_counts),
        findings_by_severity=dict(severity_counts),
        hard_findings=hard_total,
        soft_findings=soft_total,
        trace_entries=len(trace),
    )
    return Verdict(decision=decision, decision_trace=tuple(trace), summary=summary)
