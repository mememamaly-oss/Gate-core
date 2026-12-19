"""Static analysis adapter for Gate (M0, Session 3).

Normalises the output of static-analysis tools into the existing wire
contracts (``Finding`` / ``IntegrityEvent`` / ``StageResult`` from
``gate_core.contracts``). Pure local logic: no network, no LLM, no
server, no database, and it never invokes the tools themselves — callers
run the tool, capture its stdout, and pass that text here. ``contracts.py``
and ``diff_guard.py`` are untouched consumers of this module.

Documented interpretation of the Session 3 (frozen v5.2) brief
===============================================================

Supported tools and input formats (fail closed on anything else)
-----------------------------------------------------------------

Exactly three tools are supported, each selected by the ``tool``
keyword (``"ruff"``, ``"bandit"``, ``"pyright"``); any other value
raises. The input is the tool's stdout only (stderr, exit codes and
stdout+stderr interleaving are out of M0 scope). The pinned versions
this module is calibrated against are ruff 0.17.7, bandit 1.9.4 and
pyright 1.1.414 (the project's exact dev pins). The formats are:

- ruff ``--output-format json``: a top-level JSON list; each entry has
  ``code`` (rule), ``filename`` (path), ``location.row`` (1-based
  line), ``message``, and ``severity`` (``error`` / ``warning`` /
  ``info``).
- bandit ``-f json``: a top-level JSON object with ``errors`` (list),
  ``results`` (list) and ``metrics``; each result has ``test_id``,
  ``filename``, ``line_number`` (1-based), ``issue_severity``
  (``UNDEFINED`` / ``LOW`` / ``MEDIUM`` / ``HIGH``) and ``issue_text``.
- pyright ``--outputjson``: a top-level JSON object with
  ``generalDiagnostics`` (list) and ``summary``; each diagnostic has
  ``file``, ``severity`` (``error`` / ``warning`` /
  ``information``), ``message``, ``range.start.line`` (0-based) and an
  optional ``rule``.

Parsing is fail-closed: non-JSON input, a wrong top-level shape, an
entry that is not a JSON object, a missing required field, a field of
the wrong type, a line number outside ``1 .. 10**12``, an unknown
severity, or an unknown tool all raise ``StaticAnalysisParseError`` — a
parse error must never silently pass. A duplicate JSON object key at any
nesting depth is likewise rejected (``json.loads`` would otherwise keep
the last value, letting a repeated key shadow findings, downgrade a
severity or launder a path); a huge integer literal (CPython's int
conversion limit) and pathologically deep nesting are converted rather
than leaked as ``ValueError`` / ``RecursionError``. Empty output (or
whitespace only)
is malformed — a tool that printed nothing did not emit JSON — while a
JSON document ``[]`` or an empty diagnostics list is a genuine clean
result. Extra fields in entries (ruff's ``fix``/``url``/``noqa_row``,
bandit's ``code``/``col_offset``, pyright's missing ``rule``) are
ignored, never required. A lone surrogate anywhere in the output makes
the evidence hash uncomputable, so it raises
``StaticAnalysisParseError`` rather than leaking
``UnicodeEncodeError``.

Cross-validation (tamper detection)
-----------------------------------

bandit's ``metrics._totals`` per-severity counts must equal the number
of results of that severity, and a non-empty ``errors`` list fails
closed. pyright's ``summary`` error/warning/information counts must
equal the number of diagnostics of that severity. These re-computations
catch truncated or edited output: a metrics/summary claim inconsistent
with the results body is a parse error, not a green pass.

Exit-code vs output mismatch
----------------------------

When ``tool_exit_code`` is supplied, it is cross-checked against the
parsed output: the accepted codes are 0 and 1; a non-zero exit with
zero findings, a zero exit with findings, or any other code raises
``StaticAnalysisParseError`` (ruff and bandit exit 1 when findings
exist; pyright exits with the error count, so 0 and 1 cover the
M0-relevant cases and anything else is suspicious). Passing ``None``
(the default) skips the check — callers that cannot capture the exit
code opt out deliberately. Mismatch is fail-closed because a spoofed
exit status is exactly the evidence-tampering Gate exists to catch.

Paths (fail closed, never normalised)
-------------------------------------

All paths must be relative, POSIX and canonical: no leading ``/``, no
Windows drive prefix, no backslash anywhere (rejected, not rewritten),
no empty ``//`` segment, no ``.`` or ``..`` segment, no leading or
trailing space, no control or non-printable characters, non-empty and
``isprintable()`` overall. Non-canonical paths raise: they are never
silently normalised, so ``./src/a.py``, ``src\\a.py`` or ``/etc/passwd``
can never pass as findings. bandit emits ``./sample.py``-style paths —
that specific leading ``./`` framing is the one documented exception:
it is stripped (the tool prepends it for relative-path invocations; it
is bandit's own framing, not a traversal attempt). Any other
non-canonical form raises.

Severity mapping (documented decision)
--------------------------------------

Tool severities map onto the contract's five levels conservatively:

- ruff ``error`` -> ``low``; ruff ``warning``/``info`` -> ``info``.
- bandit ``UNDEFINED``/``LOW`` -> ``info``; ``MEDIUM`` -> ``medium``;
  ``HIGH`` -> ``high``.
- pyright ``error`` -> ``low``; ``warning``/``information`` -> ``info``.

Rationale: Gate's M0 signals are advisory evidence, not verdicts; a
tool "error" is the ordinary severity of a lint diagnostic (ruff emits
``error`` for everything from F401 unused-import up), so mapping it
straight to ``critical`` would make severity meaningless. The mapping
is exposed as module constants (``RUFF_SEVERITY_MAP`` etc.) so a later
session can re-tune it without re-deriving the tables.

Fingerprints and duplicates
----------------------------

``fingerprint`` = ``"<TOOL>-<rule>:<path>:<line>"`` (for ruff
``RUF-F401:src/a.py:1``), deterministic across runs. Two findings
with the same fingerprint are *duplicates*: both are kept (never
silently dropped — the tool reported them twice, the evidence must
show them twice) and exactly one extra ``IntegrityEvent`` of kind
``duplicate_finding`` is emitted per duplicated fingerprint.

Baseline vs new status (documented decision)
---------------------------------------------

M0 has no baseline store, so every finding carries ``status="new"``.
The contract keeps ``"baseline"`` for the later sessions that will
compare against a persisted baseline; pinning ``"new"`` now keeps the
adapter honest about what it actually knows.

Events
------

One ``IntegrityEvent`` (``event_class="hard"``) per finding with kind
``"finding"``, plus one per duplicated fingerprint with kind
``duplicate_finding``. Their ``evidence_hash`` is sha256 over
``"<rule_id>\n<path>\n<message>"`` (``"...duplicate"`` for the
duplicate variant).

StageResult
-----------

``stage`` = ``"static_analysis"``; ``required`` = ``True`` (the M0
stage is mandatory); ``outcome`` = ``"failed"`` iff any finding was
emitted, else ``"passed"``; ``tool_digest`` = ``"sha256:" + sha256(tool
id)`` (identifies which tool's dialect was parsed — the tool itself
was run by the caller); ``stage_config_digest`` = the documented
``STATIC_ANALYSIS_CONFIG_DIGEST`` (the default-config digest — the
config carries no tool-specific fields); ``runtime_config_digest``
reflects the config actually applied; ``baseline_ref`` = ``None`` (no
baseline store); ``evidence_hashes`` = the sha256 hexdigest of the
tool's raw output text (the exact evidence being normalised);
``started``/``ended`` are caller-supplied and default ``None`` so the
stage stays deterministic and testable.

Size limits (documented decision)
---------------------------------

At most ``DEFAULT_MAX_FINDINGS`` (10 000) findings per tool output:
more raises ``StaticAnalysisParseError``. Unbounded input normalisation
is a resource-exhaustion vector; the limit is generous (the largest
realistic ruff JSON on this repo is ~200 entries) and configurable via
``StaticAnalysisConfig.max_findings``. A raw byte-size limit is out of
M0 scope: the entry-count limit bounds the work done per output.

Out of M0 scope (documented decision): running the tools, capture of
exit codes/stderr, baseline persistence, CLI, config files, report
writing, sarif/other formats, text (non-JSON) output of the three
tools, and any tool beyond ruff/bandit/pyright.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, NamedTuple, cast

from gate_core.contracts import Finding, IntegrityEvent, StageResult

FindingSeverity = Literal["info", "low", "medium", "high", "critical"]

STAGE_NAME: str = "static_analysis"
STATIC_ANALYSIS_STAGE_NAME: str = STAGE_NAME
TOOL_IDS: frozenset[str] = frozenset({"ruff", "bandit", "pyright"})

# Largest line number accepted from any tool: hostile "row": 10**20
# entries fail closed here instead of flowing into fingerprints, and
# Finding.line stays well inside int64 for any downstream consumer.
MAX_LINE_NUMBER: int = 10**12
DEFAULT_MAX_FINDINGS: int = 10_000

RUFF_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "error": "low",
    "warning": "info",
    "info": "info",
}
BANDIT_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "UNDEFINED": "info",
    "LOW": "info",
    "MEDIUM": "medium",
    "HIGH": "high",
}
PYRIGHT_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "error": "low",
    "warning": "info",
    "information": "info",
}
BANDIT_SEVERITY_NAMES: tuple[str, ...] = ("UNDEFINED", "LOW", "MEDIUM", "HIGH")
PYRIGHT_MISSING_RULE_ID: str = "unknown"

_WINDOWS_DRIVE: re.Pattern[str] = re.compile(r"[A-Za-z]:")


class StaticAnalysisParseError(ValueError):
    """Raised when a tool's output fails closed validation."""


class _DuplicateJSONKeyError(ValueError):
    """Internal: a repeated JSON object key, raised at any nesting depth."""

    def __init__(self, key: str) -> None:
        self.key = key
        super().__init__(f"duplicate key {key!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """``object_pairs_hook`` for ``json.loads``: no repeated keys, ever."""
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise _DuplicateJSONKeyError(key)
        seen.add(key)
    return dict(pairs)


class _Entry(NamedTuple):
    """One validated tool finding, pre-contract."""

    rule_id: str
    path: str
    line: int
    severity: FindingSeverity
    message: str


@dataclass(frozen=True, slots=True)
class StaticAnalysisConfig:
    """Limits for the static-analysis stage normalisation."""

    max_findings: int = DEFAULT_MAX_FINDINGS

    def __post_init__(self) -> None:
        _require_positive_int("max_findings", self.max_findings)


def _require_positive_int(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class StaticAnalysisResult:
    """Outcome of one static-analysis normalisation run."""

    tool: str
    findings: tuple[Finding, ...]
    events: tuple[IntegrityEvent, ...]
    stage_result: StageResult


def _config_payload(config: StaticAnalysisConfig) -> str:
    return json.dumps({"max_findings": config.max_findings})


def _sha256(tool: str, text: str) -> str:
    """sha256 hexdigest of UTF-8 text, failing closed on lone surrogates."""
    try:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeEncodeError as exc:
        raise StaticAnalysisParseError(
            f"{tool}: tool output is not UTF-8 encodable: {exc}"
        ) from exc


STATIC_ANALYSIS_CONFIG_DIGEST: str = (
    "sha256:" + hashlib.sha256(_config_payload(StaticAnalysisConfig()).encode("utf-8")).hexdigest()
)


def _config_digest(config: StaticAnalysisConfig) -> str:
    return "sha256:" + hashlib.sha256(_config_payload(config).encode("utf-8")).hexdigest()


def _parse_json(text: str, tool: str) -> object:
    """Parse the tool output, failing closed on malformed JSON.

    Duplicate JSON keys are rejected at any nesting depth: ``json.loads``
    otherwise keeps the last value for a repeated key, letting crafted
    output shadow findings, downgrade severities or launder paths. The
    int conversion limit (a plain ``ValueError``) and deeply nested input
    (``RecursionError``) are likewise converted, so malformed output can
    never leak a non-contract exception from the parser.
    """
    if not text or not text.strip():
        raise StaticAnalysisParseError(f"{tool}: empty tool output")
    try:
        parsed: object = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise StaticAnalysisParseError(f"{tool}: malformed JSON output: {exc.msg}") from exc
    except _DuplicateJSONKeyError as exc:
        raise StaticAnalysisParseError(f"{tool}: duplicate JSON key: {exc.key}") from exc
    except RecursionError as exc:
        raise StaticAnalysisParseError(f"{tool}: malformed JSON output: nesting too deep") from exc
    except ValueError as exc:
        # CPython's int conversion limit (huge integer literals) lands here.
        raise StaticAnalysisParseError(f"{tool}: malformed JSON output: {exc}") from exc
    return parsed


def _as_list(tool: str, value: object) -> list[object]:
    if not isinstance(value, list):
        raise StaticAnalysisParseError(f"{tool}: wrong top-level JSON shape (expected a list)")
    return cast("list[object]", value)


def _as_dict(tool: str, value: object, description: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise StaticAnalysisParseError(
            f"{tool}: wrong top-level JSON shape (expected an object) in {description}"
        )
    return cast("dict[str, object]", value)


def _as_entry(tool: str, raw: object, index: int) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise StaticAnalysisParseError(f"{tool}: entry {index} is not a JSON object")
    return cast("dict[str, object]", raw)


def _require_field(tool: str, entry: dict[str, object], field: str) -> object:
    if field not in entry:
        raise StaticAnalysisParseError(f"{tool}: missing {field!r} field")
    return entry[field]


def _validate_relative_path(tool: str, value: object) -> str:
    """Validate a canonical relative POSIX path (never normalise it)."""
    if not isinstance(value, str):
        raise StaticAnalysisParseError(f"{tool}: path must be a string")
    path = value
    if not path:
        raise StaticAnalysisParseError(f"{tool}: empty path in finding")
    if path.startswith(("/", "\\")) or _WINDOWS_DRIVE.match(path) is not None:
        raise StaticAnalysisParseError(f"{tool}: path must be relative: {path[:60]!r}")
    if "\\" in path:
        raise StaticAnalysisParseError(f"{tool}: backslash in path: {path[:60]!r}")
    segments = path.split("/")
    if any(segment == "" for segment in segments):
        raise StaticAnalysisParseError(f"{tool}: empty path segment: {path[:60]!r}")
    if ".." in segments:
        raise StaticAnalysisParseError(f"{tool}: parent-directory segment in path: {path[:60]!r}")
    if "." in segments:
        raise StaticAnalysisParseError(f"{tool}: current-directory segment in path: {path[:60]!r}")
    if path[0] == " " or path[-1] == " ":
        raise StaticAnalysisParseError(f"{tool}: leading or trailing space in path: {path[:60]!r}")
    if not path.isprintable():
        raise StaticAnalysisParseError(f"{tool}: non-printable character in path: {path[:60]!r}")
    return path


def _validate_line(tool: str, field: str, value: object) -> int:
    """Validate a 1-based line number of integral type."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise StaticAnalysisParseError(f"{tool}: {field} must be an integer")
    if value < 1 or value > MAX_LINE_NUMBER:
        raise StaticAnalysisParseError(f"{tool}: {field} out of range: {value}")
    return value


def _severity_key(
    tool: str,
    mapping: dict[str, FindingSeverity],
    value: object,
) -> str:
    """Return the validated raw severity string (a key of ``mapping``)."""
    if not isinstance(value, str) or value not in mapping:
        raise StaticAnalysisParseError(f"{tool}: unknown severity: {value!r}")
    return value


def _validate_rule_id(tool: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StaticAnalysisParseError(f"{tool}: rule id must be a non-empty string")
    if not value.isprintable():
        raise StaticAnalysisParseError(
            f"{tool}: non-printable character in rule id: {value[:60]!r}"
        )
    return value


def _validate_message(tool: str, value: object) -> str:
    if not isinstance(value, str):
        raise StaticAnalysisParseError(f"{tool}: message must be a string")
    return value


def _strip_bandit_dot_slash(path: str) -> str:
    """Strip the documented bandit ``./`` framing prefix."""
    while path.startswith("./"):
        path = path[2:]
    return path


# --- per-tool entry parsing ---------------------------------------------


def _parse_ruff_entry(tool: str, raw: object, index: int) -> _Entry:
    entry = _as_entry(tool, raw, index)
    code = _validate_rule_id(tool, _require_field(tool, entry, "code"))
    path = _validate_relative_path(tool, _require_field(tool, entry, "filename"))
    location = _as_dict(tool, _require_field(tool, entry, "location"), "'location'")
    row = _validate_line(tool, "location.row", _require_field(tool, location, "row"))
    message = _validate_message(tool, _require_field(tool, entry, "message"))
    severity_key = _severity_key(tool, RUFF_SEVERITY_MAP, _require_field(tool, entry, "severity"))
    return _Entry(
        rule_id=f"RUF-{code}",
        path=path,
        line=row,
        severity=RUFF_SEVERITY_MAP[severity_key],
        message=message,
    )


def _parse_bandit_entry(tool: str, raw: object, index: int) -> _Entry:
    entry = _as_entry(tool, raw, index)
    test_id = _validate_rule_id(tool, _require_field(tool, entry, "test_id"))
    raw_path = _require_field(tool, entry, "filename")
    if not isinstance(raw_path, str):
        raise StaticAnalysisParseError(f"{tool}: 'filename' must be a string")
    path = _validate_relative_path(tool, _strip_bandit_dot_slash(raw_path))
    line = _validate_line(tool, "line_number", _require_field(tool, entry, "line_number"))
    message = _validate_message(tool, _require_field(tool, entry, "issue_text"))
    severity_key = _severity_key(
        tool, BANDIT_SEVERITY_MAP, _require_field(tool, entry, "issue_severity")
    )
    return _Entry(
        rule_id=f"BANDIT-{test_id}",
        path=path,
        line=line,
        severity=BANDIT_SEVERITY_MAP[severity_key],
        message=message,
    )


def _parse_pyright_entry(tool: str, raw: object, index: int) -> _Entry:
    entry = _as_entry(tool, raw, index)
    path = _validate_relative_path(tool, _require_field(tool, entry, "file"))
    severity_key = _severity_key(
        tool, PYRIGHT_SEVERITY_MAP, _require_field(tool, entry, "severity")
    )
    message = _validate_message(tool, _require_field(tool, entry, "message"))
    range_ = _as_dict(tool, _require_field(tool, entry, "range"), "'range'")
    start = _as_dict(tool, _require_field(tool, range_, "start"), "'range.start'")
    zero_based = _require_field(tool, start, "line")
    if isinstance(zero_based, bool) or not isinstance(zero_based, int):
        raise StaticAnalysisParseError(f"{tool}: 'range.start.line' must be an integer")
    if zero_based < 0:
        raise StaticAnalysisParseError(f"{tool}: 'range.start.line' out of range: {zero_based}")
    line = zero_based + 1
    if line > MAX_LINE_NUMBER:
        raise StaticAnalysisParseError(f"{tool}: line out of range: {line}")
    rule = _validate_rule_id(tool, entry.get("rule", PYRIGHT_MISSING_RULE_ID))
    return _Entry(
        rule_id=f"PYRIGHT-{rule}",
        path=path,
        line=line,
        severity=PYRIGHT_SEVERITY_MAP[severity_key],
        message=message,
    )


# --- per-tool document parsing (shape + cross-validation) ----------------


def _parse_ruff(tool: str, data: object) -> list[_Entry]:
    items = _as_list(tool, data)
    return [_parse_ruff_entry(tool, raw, index) for index, raw in enumerate(items)]


def _parse_bandit(tool: str, data: object) -> list[_Entry]:
    document = _as_dict(tool, data, "top-level document")
    errors = _require_field(tool, document, "errors")
    if not isinstance(errors, list):
        raise StaticAnalysisParseError(f"{tool}: 'errors' must be a list")
    if errors:
        raise StaticAnalysisParseError(f"{tool}: tool reported internal errors: {errors[:2]!r}")
    results = _require_field(tool, document, "results")
    if not isinstance(results, list):
        raise StaticAnalysisParseError(f"{tool}: 'results' must be a list")
    metrics = _require_field(tool, document, "metrics")
    metrics_dict = _as_dict(tool, metrics, "'metrics'")
    result_items = cast("list[object]", results)
    entries = [_parse_bandit_entry(tool, raw, index) for index, raw in enumerate(result_items)]
    severity_tallies: dict[str, int] = {}
    for raw in result_items:
        entry = _as_entry(tool, raw, 0)
        key = _severity_key(
            tool, BANDIT_SEVERITY_MAP, _require_field(tool, entry, "issue_severity")
        )
        severity_tallies[key] = severity_tallies.get(key, 0) + 1
    _cross_check_bandit_metrics(tool, metrics_dict, severity_tallies, len(result_items))
    return entries


def _cross_check_bandit_metrics(
    tool: str,
    metrics: dict[str, object],
    severity_tallies: dict[str, int],
    result_count: int,
) -> None:
    if "_totals" not in metrics:
        raise StaticAnalysisParseError(f"{tool}: missing metrics '_totals' block")
    totals = _as_dict(tool, metrics["_totals"], "'metrics._totals'")
    claimed_total = 0
    for name in BANDIT_SEVERITY_NAMES:
        raw = totals.get(f"SEVERITY.{name}", 0)
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise StaticAnalysisParseError(f"{tool}: metrics 'SEVERITY.{name}' must be an integer")
        claimed_total += raw
        actual = severity_tallies.get(name, 0)
        if raw != actual:
            raise StaticAnalysisParseError(
                f"{tool}: metrics totals inconsistent for severity {name}: "
                f"{raw} claimed, {actual} in results"
            )
    if claimed_total != result_count:
        raise StaticAnalysisParseError(
            f"{tool}: metrics totals inconsistent: {claimed_total} findings "
            f"claimed, {result_count} in results"
        )


def _parse_pyright(tool: str, data: object) -> list[_Entry]:
    document = _as_dict(tool, data, "top-level document")
    diagnostics = _require_field(tool, document, "generalDiagnostics")
    if not isinstance(diagnostics, list):
        raise StaticAnalysisParseError(f"{tool}: 'generalDiagnostics' must be a list")
    summary = _require_field(tool, document, "summary")
    summary_dict = _as_dict(tool, summary, "'summary'")
    items = cast("list[object]", diagnostics)
    entries = [_parse_pyright_entry(tool, raw, index) for index, raw in enumerate(items)]
    severity_tallies: dict[str, int] = {}
    for raw in items:
        entry = _as_entry(tool, raw, 0)
        key = _severity_key(tool, PYRIGHT_SEVERITY_MAP, _require_field(tool, entry, "severity"))
        severity_tallies[key] = severity_tallies.get(key, 0) + 1
    _cross_check_pyright_summary(tool, summary_dict, severity_tallies)
    return entries


def _cross_check_pyright_summary(
    tool: str,
    summary: dict[str, object],
    severity_tallies: dict[str, int],
) -> None:
    pairs = (
        ("errorCount", "error"),
        ("warningCount", "warning"),
        ("informationCount", "information"),
    )
    for field, severity in pairs:
        if field not in summary:
            raise StaticAnalysisParseError(f"{tool}: missing summary {field!r}")
        claimed = summary[field]
        if isinstance(claimed, bool) or not isinstance(claimed, int):
            raise StaticAnalysisParseError(f"{tool}: summary {field!r} must be an integer")
        actual = severity_tallies.get(severity, 0)
        if claimed != actual:
            raise StaticAnalysisParseError(
                f"{tool}: summary inconsistent for {severity}: {claimed} "
                f"claimed, {actual} in diagnostics"
            )


# --- contract assembly ---------------------------------------------------


def _finding_event(tool: str, rule_id: str, path: str, message: str) -> IntegrityEvent:
    return IntegrityEvent(
        event_class="hard",
        kind="finding",
        evidence_hash=_sha256(tool, f"{rule_id}\n{path}\n{message}"),
    )


def _duplicate_event(tool: str, rule_id: str, path: str) -> IntegrityEvent:
    return IntegrityEvent(
        event_class="hard",
        kind="duplicate_finding",
        evidence_hash=_sha256(tool, f"{rule_id}\n{path}\nduplicate"),
    )


def _emit_findings(
    tool: str,
    entries: list[_Entry],
) -> tuple[tuple[Finding, ...], tuple[IntegrityEvent, ...]]:
    """Turn validated entries into contract findings plus events.

    Duplicates are kept, and exactly one ``duplicate_finding`` event is
    emitted per fingerprint that appears more than once (anchored to the
    first entry carrying it), never one per extra copy.
    """
    findings: list[Finding] = []
    events: list[IntegrityEvent] = []
    seen: set[str] = set()
    duplicate_keys: set[str] = set()
    for entry in entries:
        fingerprint = f"{entry.rule_id}:{entry.path}:{entry.line}"
        findings.append(
            Finding(
                fingerprint=fingerprint,
                severity=entry.severity,
                status="new",
                rule_id=entry.rule_id,
                path=entry.path,
                line=entry.line,
                message=entry.message,
            )
        )
        events.append(_finding_event(tool, entry.rule_id, entry.path, entry.message))
        if fingerprint in seen:
            duplicate_keys.add(fingerprint)
        seen.add(fingerprint)
    emitted: set[str] = set()
    for entry in entries:
        fingerprint = f"{entry.rule_id}:{entry.path}:{entry.line}"
        if fingerprint in duplicate_keys and fingerprint not in emitted:
            emitted.add(fingerprint)
            events.append(_duplicate_event(tool, entry.rule_id, entry.path))
    return tuple(findings), tuple(events)


def _check_exit_code(tool: str, exit_code: int, has_findings: bool) -> None:
    """``exit_code`` is typed int at the boundary; bool is refused."""
    if isinstance(exit_code, bool):
        raise StaticAnalysisParseError(f"{tool}: exit code must be an integer, not bool")
    if exit_code not in (0, 1):
        raise StaticAnalysisParseError(f"{tool}: unexpected exit code: {exit_code}")
    if exit_code == 0 and has_findings:
        raise StaticAnalysisParseError(
            f"{tool}: exit code 0 with findings in output (exit code vs output mismatch)"
        )
    if exit_code == 1 and not has_findings:
        raise StaticAnalysisParseError(
            f"{tool}: exit code 1 with no findings in output (exit code vs output mismatch)"
        )


def _assemble(
    tool: str,
    entries: list[_Entry],
    output: str,
    *,
    tool_exit_code: int | None = None,
    config: StaticAnalysisConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> StaticAnalysisResult:
    """Build the contract objects from validated entries."""
    applied_config = config if config is not None else StaticAnalysisConfig()
    if len(entries) > applied_config.max_findings:
        raise StaticAnalysisParseError(
            f"{tool}: too many findings: {len(entries)} (limit {applied_config.max_findings})"
        )
    findings, events = _emit_findings(tool, entries)
    if tool_exit_code is not None:
        _check_exit_code(tool, tool_exit_code, bool(findings))
    outcome: Literal["passed", "failed"] = "failed" if findings else "passed"
    stage_result = StageResult(
        stage=STAGE_NAME,
        required=True,
        outcome=outcome,
        tool_digest="sha256:" + hashlib.sha256(tool.encode("utf-8")).hexdigest(),
        stage_config_digest=STATIC_ANALYSIS_CONFIG_DIGEST,
        runtime_config_digest=_config_digest(applied_config),
        baseline_ref=None,
        evidence_hashes=(_sha256(tool, output),),
        started=started,
        ended=ended,
    )
    return StaticAnalysisResult(
        tool=tool,
        findings=findings,
        events=events,
        stage_result=stage_result,
    )


def _parse_entries(tool: str, output: str) -> list[_Entry]:
    """Parse one tool's output into validated entries (fail closed)."""
    data = _parse_json(output, tool)
    if tool == "ruff":
        return _parse_ruff(tool, data)
    if tool == "bandit":
        return _parse_bandit(tool, data)
    return _parse_pyright(tool, data)


def normalise_ruff_json(output: str) -> StaticAnalysisResult:
    """Normalise ruff ``--output-format json`` output into contracts."""
    tool = "ruff"
    return _assemble(tool, _parse_ruff(tool, _parse_json(output, tool)), output)


def normalise_bandit_json(output: str) -> StaticAnalysisResult:
    """Normalise bandit ``-f json`` output into contracts."""
    tool = "bandit"
    return _assemble(tool, _parse_bandit(tool, _parse_json(output, tool)), output)


def normalise_pyright_json(output: str) -> StaticAnalysisResult:
    """Normalise pyright ``--outputjson`` output into contracts."""
    tool = "pyright"
    return _assemble(tool, _parse_pyright(tool, _parse_json(output, tool)), output)


def run_static_analysis(
    output: str,
    *,
    tool: str,
    tool_exit_code: int | None = None,
    config: StaticAnalysisConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> StaticAnalysisResult:
    """Normalise one tool's JSON output into Gate contracts.

    ``tool`` selects the dialect (``"ruff"``, ``"bandit"``,
    ``"pyright"``); ``tool_exit_code``, when the caller captured it, is
    cross-checked against the parsed output and a mismatch fails closed.
    Raises ``StaticAnalysisParseError`` on malformed or inconsistent
    input; mapping it to a ``StageResult`` with outcome ``error`` is the
    future CLI's responsibility.
    """
    if tool not in TOOL_IDS:
        raise StaticAnalysisParseError(f"unknown tool: {tool!r}")
    return _assemble(
        tool,
        _parse_entries(tool, output),
        output,
        tool_exit_code=tool_exit_code,
        config=config,
        started=started,
        ended=ended,
    )
