"""Diff Guard for Gate (M0, Session 2).

Parses a git-style unified diff, classifies every changed file, and emits
hard integrity signals as contract objects. Pure logic: no filesystem
access, no network, no LLM, no server, no database. Input is diff text;
output is validated ``Finding`` / ``IntegrityEvent`` / ``StageResult``
contract data (see ``gate_core.contracts``).

Documented interpretation of the Session 2 (frozen v5.2) brief
===============================================================

File classification (one class per changed file, first match wins; the
order is workflow, secret_like, policy, tool_config, other):

1. ``workflow``     any path under ``.github/workflows/`` or
                    ``.github/actions/**`` (location beats naming: any
                    change there alters CI or re-runs pinned logic).
2. ``secret_like``  any directory component named ``secrets``, ``.aws``,
                    ``.ssh`` or ``.gnupg`` (fail closed: such directories
                    hold credentials even when the basename is benign),
                    or a basename heuristic: contains one of
                    secret/credential/passwd/password/private_key/
                    id_rsa/id_ed25519/id_ecdsa; equals ``.env`` or starts
                    with ``.env.``; equals ``.htpasswd``, ``.netrc``,
                    ``.npmrc`` or ``.pypirc``; or ends with
                    .pem/.key/.p12/.pfx/.jks/.keystore. ``token`` is
                    deliberately excluded to avoid false positives on
                    files such as ``tokenizer.py``. Content-level secret
                    scanning is out of M0 scope (gitleaks covers content
                    in CI).
3. ``policy``       basename equals AGENTS.md, CLAUDE.md, GEMINI.md,
                    NOW.md, REVIEW_REQUEST.md or SECURITY.md (in any
                    directory), or exact path equals
                    ``.github/CODEOWNERS``,
                    ``.github/PULL_REQUEST_TEMPLATE.md`` or
                    ``.github/copilot-instructions.md``.
4. ``tool_config``  basename equals pyproject.toml or uv.lock (in any
                    directory), or exact path equals
                    .pre-commit-config.yaml, .gitignore, ``.github/
                    dependabot.yml`` or ``.devcontainer/devcontainer.json``.
5. ``other``        everything else (source, tests, docs, assets).

Case and depth policy (documented decision, fail closed)
--------------------------------------------------------
All classification comparisons use Unicode case folding
(``str.casefold``, strictly stronger than lowercasing): on
case-insensitive filesystems (macOS, Windows) ``PYPROJECT.TOML`` or
``.GITHUB/WORKFLOWS/ci.yml`` resolve to the same protected locations,
and spoofed spellings such as ``.ßh`` or a long-s ``U+017F`` in place
of ``s`` (which fold to ``.ssh`` and ``secrets``) are classified as
their protected class, never as ``other``. Depth: policy basenames match at any depth (they govern
wherever they sit); pyproject.toml and uv.lock match at any depth
because a nested manifest or lockfile still gates dependency resolution
for that subtree (fail closed); .pre-commit-config.yaml, .gitignore,
.github/dependabot.yml and .devcontainer/devcontainer.json stay
root-exact because nested instances are either inert (pre-commit and
dependabot only read the root configuration) or ordinary git behaviour
(per-directory .gitignore files) and would only add noise.

Renames and copies (documented decision)
----------------------------------------
Every path source of a section is classified: the ``diff --git`` a/ and
b/ paths, rename/copy from/to, ``---``/``+++`` paths and binary-differ
paths feed one union (defence in depth, so a protected/secret/workflow
path in any single source is caught even if every other source looks
benign); the file class is the earliest match in the order above across
those sources, and the finding anchors to the source that produced that
class (``FileChange.signal_path``), so renaming ``.env`` away to a benign
name still signals on ``.env``. When several sources are protected with
different classes, the earlier class in the order is reported and the
others are subsumed (the stage fails either way).

Hard signals (each emits one ``Finding`` plus one hard ``IntegrityEvent``;
findings use status ``new`` and line 1 because M0 signals are path-level,
not line-level; severity is ``critical`` for secret-like paths and
``high`` otherwise):

- GATE-DG-001 policy_path_changed      (file_class == policy)
- GATE-DG-002 workflow_path_changed    (file_class == workflow)
- GATE-DG-003 tool_config_path_changed (file_class == tool_config)
- GATE-DG-004 secret_like_path_changed (file_class == secret_like)
- GATE-DG-005 binary_change            (is_binary)
- GATE-DG-006 oversized_file_change    (additions + deletions exceed
  ``max_file_changes``, default 1000)
- GATE-DG-007 oversized_diff           (UTF-8 byte length of the whole
  diff text exceeds ``max_diff_bytes``, default 524288; anchored to the
  synthetic pseudo-path ``diff``)

Findings are emitted in diff order (per file: classification rule, then
binary, then oversized), with the whole-diff signal last. Fingerprints
are ``"<rule_id>:<path>"`` so identical issues deduplicate naturally.

StageResult digest interpretation
=================================

- ``stage_config_digest``: sha256 over the canonical JSON (sorted keys,
  compact separators) of the DEFAULT ``DiffGuardConfig``.
- ``runtime_config_digest``: the same over the configuration actually
  applied (equal to the stage digest when the default is used).
- ``tool_digest``: ``None`` — Diff Guard is built-in pure logic, not an
  external tool.
- ``evidence_hashes``: the sha256 hexdigest of the diff text.
- ``IntegrityEvent.evidence_hash``: sha256 over
  ``"<rule_id>\\n<path>\\n<detail>"``.
- ``started`` / ``ended``: caller-supplied (default ``None``) so the
  stage stays deterministic and testable.
- The Diff Guard stage is mandatory, so ``required`` is always ``True``;
  ``outcome`` is ``failed`` iff any finding was emitted (M0 never
  emits ``skipped``, ``not_required`` or ``error`` itself).

Parsing rules (fail closed)
===========================

Only git-style unified diffs are supported: each section starts with
``diff --git a/<old> b/<new>``. The input is split on ``\n`` only: CR,
vertical tab, form feed, NEL (U+0085) and the Unicode line separators
(U+2028, U+2029) are ordinary characters inside lines, never line
boundaries; the trailing empty line produced by a final newline is
ignored. An empty diff (empty after dropping that trailing newline)
raises ``DiffParseError`` — an empty input must never parse into a
green result. A ``diff --git`` header with no lines at all after it
(a bare section) also raises; mode-only and pure rename/copy sections
remain valid.

Recognised extended headers are index, old mode, new mode, new file
mode, deleted file mode, similarity index, dissimilarity index, rename
from/to and copy from/to. Every extended-header kind may appear at most
once (a second '---'/'+++' pair, a repeated 'index', 'new file mode' or
'rename from' line, and a stray '+++' without a '---' all raise), and
every path-bearing line is cross-checked against the
``diff --git a/<old> b/<new>`` header: the '---' path must equal
``<old>``, the '+++' path ``<new>``, the rename/copy paths their
header side, and 'new file'/'deleted file' headers must be pure (old
equals new). ``/dev/null`` is valid only on the '---' side of a section
that also carries ``new file mode`` and on the '+++' side of one that
also carries ``deleted file mode``, so it can never mask a rename/copy
or header path mismatch. Extended headers may appear only before the
'---'/'+++' lines: any marker after the path lines is a grammar
violation and raises (marker order is part of the grammar, fail
closed). Contradictory marker combinations raise: ``new file mode``
with ``deleted file mode``, rename with copy, creation or deletion
combined with rename/copy, and a ``rename from`` without a ``rename to``
(likewise for copies). Hunks use ``@@ -a[,b] +c[,d] @@`` headers whose
line counts are strictly enforced; counts too large for Python's
integer-string conversion raise ``DiffParseError`` rather than leaking
``ValueError``, and diff text that cannot be encoded as UTF-8 (lone
surrogates) raises ``DiffParseError`` rather than leaking
``UnicodeEncodeError``. ``\\ No newline at end of file`` is
accepted only as that exact literal line; any variant (extra trailing
characters, different wording or casing) raises rather than being
treated as the marker.

The ``diff --git`` header line, every extended-header line, hunk headers
and binary payload lines must consist of printable characters; control
characters (NUL, TAB, CR, ...) anywhere in those structural lines
raise. The split of the header at the first `` b/`` is unambiguous:
if the remainder contains another `` b/`` (e.g. a path containing a
space-b sequence crafted to mislead the split), the header is
rejected as ambiguous rather than guessed.

Diff paths must be canonical: every character must be printable (no
control characters such as tab, CR, NUL or NEL anywhere, no zero-width
or unassigned code points — git quotes such paths, and quoted paths
are out of M0 scope), no empty ``/`` segment (``//``, leading or
trailing slash), no ``.`` or ``..`` segment, no leading or trailing
space, no backslash (a backslash is a path-separator spoofing attempt,
rejected outright rather than normalised), and no absolute or
Windows-drive prefix. Non-canonical paths raise ``DiffParseError``:
they are rejected, never silently normalised, so
``.github//workflows/ci.yml`` or ``pyproject.toml`` followed by an
actual TAB can never pass as ``other``.

Binary changes are detected via ``Binary files <a/old> and <b/new>
differ`` or ``GIT binary patch``. For the ``differ`` form both
referenced paths are parsed, validated for canonicality and
cross-checked against the section's own paths (including ``/dev/null``
sides matching the new/deleted markers); a binary marker after the
'---/+++' text paths raises, as do duplicate binary markers. A
``GIT binary patch`` payload must be structurally complete: a
``literal <n>`` or ``delta <n>`` header line, then printable payload
lines, terminated by an empty line (truncation, a malformed payload
header or a non-printable payload line raises). Hunk start positions
are parsed but not cross-validated between hunks. C-quoted paths
containing spaces are out of M0 scope.

``DiffParseError`` propagates out of ``run_diff_guard``; mapping it to
a ``StageResult`` with outcome ``error`` is the future CLI's job (no
CLI exists in M0). ``FileChange`` is an internal frozen dataclass, not
a wire contract; only the three models in ``gate_core.contracts`` are
contracts.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from gate_core.contracts import Finding, IntegrityEvent, StageResult

FileClass = Literal["policy", "workflow", "tool_config", "secret_like", "other"]
ChangeType = Literal["added", "copied", "deleted", "modified", "renamed"]
_SignalSeverity = Literal["high", "critical"]

STAGE_NAME: str = "diff_guard"
OVERSIZED_DIFF_PATH: str = "diff"
DEFAULT_MAX_FILE_CHANGES: int = 1000
DEFAULT_MAX_DIFF_BYTES: int = 524288

POLICY_BASENAMES: frozenset[str] = frozenset(
    {
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "NOW.md",
        "REVIEW_REQUEST.md",
        "SECURITY.md",
    }
)
POLICY_EXACT_PATHS: frozenset[str] = frozenset(
    {
        ".github/CODEOWNERS",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/copilot-instructions.md",
    }
)
WORKFLOW_PREFIXES: tuple[str, ...] = (".github/workflows/", ".github/actions/")
TOOL_CONFIG_PATHS: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        ".pre-commit-config.yaml",
        ".gitignore",
        ".github/dependabot.yml",
        ".devcontainer/devcontainer.json",
    }
)
TOOL_CONFIG_BASENAMES: frozenset[str] = frozenset({"pyproject.toml", "uv.lock"})
SECRET_DIR_NAMES: frozenset[str] = frozenset({"secrets", ".aws", ".ssh", ".gnupg"})
SECRET_NAME_TOKENS: frozenset[str] = frozenset(
    {
        "secret",
        "credential",
        "passwd",
        "password",
        "private_key",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
    }
)
SECRET_EXACT_BASENAMES: frozenset[str] = frozenset(
    {".env", ".htpasswd", ".netrc", ".npmrc", ".pypirc"}
)
SECRET_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"})

_POLICY_BASENAMES_CASEFOLDED: frozenset[str] = frozenset(
    name.casefold() for name in POLICY_BASENAMES
)
_POLICY_EXACT_PATHS_CASEFOLDED: frozenset[str] = frozenset(
    path.casefold() for path in POLICY_EXACT_PATHS
)
_TOOL_CONFIG_PATHS_CASEFOLDED: frozenset[str] = frozenset(
    path.casefold() for path in TOOL_CONFIG_PATHS
)
_CLASS_ORDER: tuple[FileClass, ...] = (
    "workflow",
    "secret_like",
    "policy",
    "tool_config",
    "other",
)

_DIFF_GIT_PREFIX: str = "diff --git "
_HUNK_HEADER: re.Pattern[str] = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$")
_WINDOWS_DRIVE: re.Pattern[str] = re.compile(r"[A-Za-z]:")
_BINARY_PAYLOAD_HEADER: re.Pattern[str] = re.compile(r"^(?:literal|delta) \d+$")
_NO_NEWLINE_MARKER: str = "\\ No newline at end of file"

_CLASS_SIGNALS: dict[FileClass, tuple[str, str, _SignalSeverity, str]] = {
    "policy": (
        "GATE-DG-001",
        "policy_path_changed",
        "high",
        "policy-governed path changed: ",
    ),
    "workflow": (
        "GATE-DG-002",
        "workflow_path_changed",
        "high",
        "CI workflow path changed: ",
    ),
    "tool_config": (
        "GATE-DG-003",
        "tool_config_path_changed",
        "high",
        "tool configuration changed: ",
    ),
    "secret_like": (
        "GATE-DG-004",
        "secret_like_path_changed",
        "critical",
        "secret-like path changed: ",
    ),
}


class DiffParseError(ValueError):
    """Raised when a diff is structurally invalid (fail closed)."""


@dataclass(frozen=True, slots=True)
class FileChange:
    """One changed file parsed from a unified diff (internal data)."""

    old_path: str | None
    new_path: str | None
    change_type: ChangeType
    file_class: FileClass
    is_binary: bool
    additions: int
    deletions: int
    hunk_count: int

    @property
    def primary_path(self) -> str:
        """The current path of the file (old path for deletions)."""
        path = self.new_path if self.new_path is not None else self.old_path
        if path is None:
            raise ValueError("FileChange has neither old_path nor new_path")
        return path

    @property
    def signal_path(self) -> str:
        """The path anchoring hard signals: the side whose class won.

        Equals ``primary_path`` except for renames/copies where only the
        old side is protected; then it is the protected old side.
        """
        if self.new_path is not None and classify_path(self.new_path) == self.file_class:
            return self.new_path
        path = self.old_path if self.old_path is not None else self.new_path
        if path is None:
            raise ValueError("FileChange has neither old_path nor new_path")
        return path


def _require_positive_int(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class DiffGuardConfig:
    """Numeric limits for the oversized-change hard signals."""

    max_file_changes: int = DEFAULT_MAX_FILE_CHANGES
    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES

    def __post_init__(self) -> None:
        _require_positive_int("max_file_changes", self.max_file_changes)
        _require_positive_int("max_diff_bytes", self.max_diff_bytes)


@dataclass(frozen=True, slots=True)
class DiffGuardResult:
    """Outcome of one Diff Guard run over a unified diff."""

    file_changes: tuple[FileChange, ...]
    findings: tuple[Finding, ...]
    events: tuple[IntegrityEvent, ...]
    stage_result: StageResult


def _is_secret_like_basename(basename: str) -> bool:
    if basename in SECRET_EXACT_BASENAMES:
        return True
    if basename.startswith(".env."):
        return True
    if any(token in basename for token in SECRET_NAME_TOKENS):
        return True
    return any(basename.endswith(extension) for extension in SECRET_EXTENSIONS)


def _union_file_class(*paths: str | None) -> FileClass:
    """First-match-wins class across every path source of a change.

    Defence in depth: the caller feeds the 'diff --git' header paths,
    rename/copy from/to, '---'/'+++' paths and binary-differ paths, so a
    protected path appearing in any single source is caught even if
    every other source looks benign.
    """
    best: FileClass | None = None
    best_rank = len(_CLASS_ORDER)
    for path in paths:
        if path is None:
            continue
        candidate = classify_path(path)
        rank = _CLASS_ORDER.index(candidate)
        if best is None or rank < best_rank:
            best = candidate
            best_rank = rank
    return "other" if best is None else best


def classify_path(path: str) -> FileClass:
    """Classify a repository-relative path (first match wins).

    Comparisons use Unicode case folding (``str.casefold``, strictly
    stronger than lowercasing) and ``pyproject.toml``/``uv.lock`` match
    at any depth; see the module docstring for the full policy.
    """
    casefolded = path.replace("\\", "/").casefold()
    if casefolded.startswith(WORKFLOW_PREFIXES):
        return "workflow"
    segments = casefolded.split("/")
    if len(segments) > 1 and any(segment in SECRET_DIR_NAMES for segment in segments[:-1]):
        return "secret_like"
    basename = segments[-1]
    if _is_secret_like_basename(basename):
        return "secret_like"
    if basename in _POLICY_BASENAMES_CASEFOLDED or casefolded in _POLICY_EXACT_PATHS_CASEFOLDED:
        return "policy"
    if basename in TOOL_CONFIG_BASENAMES or casefolded in _TOOL_CONFIG_PATHS_CASEFOLDED:
        return "tool_config"
    return "other"


def _validate_diff_path(path: str) -> None:
    if not path:
        raise DiffParseError("empty diff path")
    if "\\" in path:
        raise DiffParseError(f"backslash in diff path: {path[:60]!r}")
    if path.startswith(("/", "\\")):
        raise DiffParseError(f"absolute path in diff: {path[:60]!r}")
    if _WINDOWS_DRIVE.match(path) is not None:
        raise DiffParseError(f"Windows drive path in diff: {path[:60]!r}")
    if path[0] == " " or path[-1] == " ":
        raise DiffParseError(f"leading or trailing space in diff path: {path[:60]!r}")
    segments = path.replace("\\", "/").split("/")
    if any(segment == "" for segment in segments):
        raise DiffParseError(f"empty path segment in diff: {path[:60]!r}")
    if ".." in segments:
        raise DiffParseError(f"parent-directory segment in diff path: {path[:60]!r}")
    if "." in segments:
        raise DiffParseError(f"current-directory segment in diff path: {path[:60]!r}")
    if not path.isprintable():
        raise DiffParseError(f"non-printable character in diff path: {path[:60]!r}")


def _strip_ab_prefix(value: str, prefix: str) -> str:
    if not value.startswith(prefix + "/"):
        raise DiffParseError(f"expected '{prefix}/' prefix in diff path: {value[:60]!r}")
    return value[len(prefix) + 1 :]


def _split_diff_git_header(line: str) -> tuple[str, str]:
    body = line[len(_DIFF_GIT_PREFIX) :]
    if not body.startswith("a/"):
        raise DiffParseError(f"malformed 'diff --git' header (no 'a/' source): {line[:60]!r}")
    rest = body[2:]
    separator = rest.find(" b/")
    if separator < 0:
        raise DiffParseError(f"malformed 'diff --git' header (no ' b/' destination): {line[:60]!r}")
    remainder = rest[separator + 3 :]
    if remainder.find(" b/") >= 0:
        raise DiffParseError(f"ambiguous ' b/' separator in 'diff --git' header: {line[:60]!r}")
    return rest[:separator], remainder


class _DiffParser:
    """Line-based, fail-closed parser for git-style unified diffs."""

    def __init__(self, lines: list[str]) -> None:
        self._lines = lines
        self._index = 0

    def _peek(self) -> str | None:
        if self._index < len(self._lines):
            return self._lines[self._index]
        return None

    def _advance(self) -> str | None:
        line = self._peek()
        if line is not None:
            self._index += 1
        return line

    def _error(self, message: str) -> DiffParseError:
        return DiffParseError(f"{message} (line {self._index + 1})")

    def parse(self) -> tuple[FileChange, ...]:
        changes: list[FileChange] = []
        while True:
            line = self._peek()
            if line is None:
                break
            if not line.startswith(_DIFF_GIT_PREFIX):
                raise self._error("expected a 'diff --git' header")
            changes.append(self._parse_section())
        return tuple(changes)

    def _parse_section(self) -> FileChange:
        header = self._advance()
        if header is None:
            raise self._error("missing 'diff --git' header")
        if not header.isprintable():
            raise self._error(f"non-printable character in 'diff --git' header: {header[:60]!r}")
        git_old, git_new = _split_diff_git_header(header)

        added_marker = False
        deleted_marker = False
        rename_marker = False
        copy_marker = False
        binary = False
        ended_by_binary = False
        saw_paths = False
        content_lines = 0
        differ_old: str | None = None
        differ_new: str | None = None
        saw_differ_line = False
        minus_path: str | None = None
        minus_null = False
        plus_path: str | None = None
        plus_null = False
        rename_old: str | None = None
        rename_new: str | None = None
        hunk_count = 0
        additions = 0
        deletions = 0
        seen_kinds: set[str] = set()

        while True:
            line = self._peek()
            if line is None or line.startswith(_DIFF_GIT_PREFIX) or line.startswith("@@ "):
                break
            if line == "GIT binary patch":
                if "binary" in seen_kinds:
                    raise self._error("duplicate binary marker")
                seen_kinds.add("binary")
                binary = True
                ended_by_binary = True
                self._advance()
                content_lines += 1
                self._parse_git_binary_payload()
                break
            if line.startswith("Binary files ") and line.endswith(" differ"):
                if "binary" in seen_kinds:
                    raise self._error("duplicate binary marker")
                seen_kinds.add("binary")
                if saw_paths:
                    raise self._error("binary marker after '---/+++' text paths")
                binary = True
                ended_by_binary = True
                differ_old, differ_new = self._parse_binary_differ_line(line)
                saw_differ_line = True
                self._advance()
                content_lines += 1
                break
            if not line.isprintable():
                raise self._error(f"non-printable character in header line: {line[:60]!r}")
            if line.startswith("--- "):
                if saw_paths:
                    raise self._error("duplicate '---' path line")
                minus_null = line == "--- /dev/null"
                minus_path = None if minus_null else _strip_ab_prefix(line[4:], "a")
                self._advance()
                plus_line = self._advance()
                if plus_line is None or not plus_line.startswith("+++ "):
                    raise self._error("expected a '+++' line after a '---' line")
                plus_null = plus_line == "+++ /dev/null"
                plus_path = None if plus_null else _strip_ab_prefix(plus_line[4:], "b")
                saw_paths = True
                content_lines += 2
                continue
            if line.startswith("+++ "):
                raise self._error("stray '+++' line without a preceding '---' line")
            kind = (
                "index"
                if line.startswith("index ")
                else "old mode"
                if line.startswith("old mode ")
                else "new mode"
                if line.startswith("new mode ")
                else "new file"
                if line.startswith("new file mode ")
                else "deleted file"
                if line.startswith("deleted file mode ")
                else "rename from"
                if line.startswith("rename from ")
                else "rename to"
                if line.startswith("rename to ")
                else "copy from"
                if line.startswith("copy from ")
                else "copy to"
                if line.startswith("copy to ")
                else "similarity"
                if line.startswith(("similarity index ", "dissimilarity index "))
                else None
            )
            if kind is None:
                raise self._error(f"unexpected extended header line: {line[:60]!r}")
            if saw_paths:
                raise self._error(f"extended header after '---/+++' path lines: {line[:60]!r}")
            if kind in seen_kinds:
                raise self._error(f"duplicate '{kind}' extended header line")
            seen_kinds.add(kind)
            if kind == "new file":
                added_marker = True
            elif kind == "deleted file":
                deleted_marker = True
            elif kind == "rename from":
                rename_marker = True
                rename_old = line[len("rename from ") :]
            elif kind == "rename to":
                rename_marker = True
                rename_new = line[len("rename to ") :]
            elif kind == "copy from":
                copy_marker = True
                rename_old = line[len("copy from ") :]
            elif kind == "copy to":
                copy_marker = True
                rename_new = line[len("copy to ") :]
            self._advance()
            content_lines += 1

        if content_lines == 0:
            raise self._error("bare 'diff --git' section (no lines after the header)")

        if added_marker and deleted_marker:
            raise self._error("contradictory markers: 'new file mode' with 'deleted file mode'")
        if rename_marker and copy_marker:
            raise self._error("contradictory markers: rename with copy")
        if (rename_marker or copy_marker) and (added_marker or deleted_marker):
            raise self._error("contradictory markers: creation or deletion with rename/copy")
        if added_marker and git_old != git_new:
            raise self._error("'new file' header contradicts the 'diff --git' header")
        if deleted_marker and git_old != git_new:
            raise self._error("'deleted file' header contradicts the 'diff --git' header")
        if rename_marker and (rename_old is None or rename_new is None):
            raise self._error("incomplete rename: 'rename from' and 'rename to' must be paired")
        if copy_marker and (rename_old is None or rename_new is None):
            raise self._error("incomplete copy: 'copy from' and 'copy to' must be paired")

        if not ended_by_binary:
            next_line = self._peek()
            if next_line is not None and next_line.startswith("@@ "):
                if not saw_paths:
                    raise self._error("hunk header without '---/+++' file paths")
                while True:
                    peeked = self._peek()
                    if peeked is None or not peeked.startswith("@@ "):
                        break
                    hunk_additions, hunk_deletions = self._parse_hunk()
                    additions += hunk_additions
                    deletions += hunk_deletions
                    hunk_count += 1
                after = self._peek()
                if after is not None and not after.startswith(_DIFF_GIT_PREFIX):
                    raise self._error("unexpected content after hunk")
            elif saw_paths:
                raise self._error("text file section without hunks")

        if minus_null and plus_null:
            raise self._error("both '---' and '+++' are /dev/null")
        if saw_paths and minus_path is not None and minus_path != git_old:
            raise self._error("'---' path contradicts the 'diff --git' header")
        if saw_paths and plus_path is not None and plus_path != git_new:
            raise self._error("'+++' path contradicts the 'diff --git' header")
        if rename_old is not None and rename_old != git_old:
            raise self._error("'rename from'/'copy from' path contradicts the 'diff --git' header")
        if rename_new is not None and rename_new != git_new:
            raise self._error("'rename to'/'copy to' path contradicts the 'diff --git' header")
        devnull_type: ChangeType | None = None
        if minus_null:
            devnull_type = "added"
        elif plus_null:
            devnull_type = "deleted"
        marker_type: ChangeType | None = None
        if added_marker:
            marker_type = "added"
        elif deleted_marker:
            marker_type = "deleted"
        elif copy_marker:
            marker_type = "copied"
        elif rename_marker:
            marker_type = "renamed"
        if devnull_type is not None and marker_type is not None and devnull_type != marker_type:
            raise self._error("inconsistent change-type markers")
        if minus_null and not added_marker:
            raise self._error("'--- /dev/null' requires a 'new file mode' line")
        if plus_null and not deleted_marker:
            raise self._error("'+++ /dev/null' requires a 'deleted file mode' line")
        if devnull_type is not None:
            change_type: ChangeType = devnull_type
        elif marker_type is not None:
            change_type = marker_type
        else:
            change_type = "modified"

        old_path = minus_path if minus_path is not None else rename_old
        if old_path is None:
            old_path = git_old
        new_path = plus_path if plus_path is not None else rename_new
        if new_path is None:
            new_path = git_new

        if change_type == "added" and minus_path is not None:
            raise self._error("'new file' section still declares an old path")
        if change_type == "deleted" and plus_path is not None:
            raise self._error("'deleted file' section still declares a new path")
        if change_type == "added":
            old_path = None
        if change_type == "deleted":
            new_path = None
        if (
            change_type == "modified"
            and saw_paths
            and minus_path is not None
            and plus_path is not None
            and minus_path != plus_path
        ):
            raise self._error("file paths differ without rename/copy markers")

        if old_path is not None:
            _validate_diff_path(old_path)
        if new_path is not None:
            _validate_diff_path(new_path)
        if rename_old is not None:
            _validate_diff_path(rename_old)
        if rename_new is not None:
            _validate_diff_path(rename_new)
        if saw_differ_line and (differ_old != old_path or differ_new != new_path):
            raise self._error("binary differ paths contradict the section paths")
        primary_path = new_path if new_path is not None else old_path
        if primary_path is None:
            raise self._error("diff section without any file path")

        return FileChange(
            old_path=old_path,
            new_path=new_path,
            change_type=change_type,
            file_class=_union_file_class(
                git_old,
                git_new,
                minus_path,
                plus_path,
                rename_old,
                rename_new,
                differ_old,
                differ_new,
            ),
            is_binary=binary,
            additions=additions,
            deletions=deletions,
            hunk_count=hunk_count,
        )

    def _parse_binary_differ_line(self, line: str) -> tuple[str | None, str | None]:
        body = line[len("Binary files ") : -len(" differ")]
        parts = body.split(" and ")
        if len(parts) != 2:
            raise self._error(f"malformed 'Binary files' line: {line[:60]!r}")
        old_raw, new_raw = parts
        if old_raw == "/dev/null":
            differ_old: str | None = None
        else:
            if not old_raw.startswith("a/"):
                raise self._error(
                    f"'Binary files' source must be 'a/...' or /dev/null: {line[:60]!r}"
                )
            differ_old = old_raw[2:]
        if new_raw == "/dev/null":
            differ_new: str | None = None
        else:
            if not new_raw.startswith("b/"):
                raise self._error(
                    f"'Binary files' destination must be 'b/...' or /dev/null: {line[:60]!r}"
                )
            differ_new = new_raw[2:]
        if differ_old is None and differ_new is None:
            raise self._error("'Binary files' line references /dev/null on both sides")
        if differ_old is not None:
            _validate_diff_path(differ_old)
        if differ_new is not None:
            _validate_diff_path(differ_new)
        return differ_old, differ_new

    def _parse_git_binary_payload(self) -> None:
        payload_header = self._advance()
        if payload_header is None:
            raise self._error("truncated binary section (missing payload header)")
        if _BINARY_PAYLOAD_HEADER.match(payload_header) is None:
            raise self._error(f"malformed binary payload header: {payload_header[:60]!r}")
        while True:
            line = self._peek()
            if line is None:
                raise self._error("truncated binary section (missing terminator)")
            if line == "":
                self._advance()
                return
            if line.startswith(_DIFF_GIT_PREFIX):
                raise self._error("binary payload missing its empty terminator line")
            if not line.isprintable():
                raise self._error(f"non-printable character in binary payload: {line[:60]!r}")
            self._advance()

    def _parse_hunk(self) -> tuple[int, int]:
        header = self._advance()
        if header is None:
            raise self._error("missing hunk header")
        if not header.isprintable():
            raise self._error(f"non-printable character in hunk header: {header[:60]!r}")
        match = _HUNK_HEADER.match(header)
        if match is None:
            raise self._error(f"malformed hunk header: {header[:60]!r}")
        old_count_raw = match.group(2)
        new_count_raw = match.group(4)
        try:
            remaining_old = int(old_count_raw) if old_count_raw is not None else 1
            remaining_new = int(new_count_raw) if new_count_raw is not None else 1
        except ValueError as exc:
            # A count beyond Python's integer-string conversion limit (or
            # otherwise unusable) fails closed as a parse error, never as a
            # leaked ValueError.
            raise self._error(f"hunk line count is not usable: {exc}") from exc
        additions = 0
        deletions = 0

        while remaining_old > 0 or remaining_new > 0:
            line = self._advance()
            if line is None:
                raise self._error("truncated hunk: missing lines")
            if line == _NO_NEWLINE_MARKER:
                continue
            if line.startswith("\\"):
                raise self._error(f"malformed 'No newline' marker variant: {line[:60]!r}")
            if line.startswith(" "):
                if remaining_old < 1 or remaining_new < 1:
                    raise self._error("hunk exceeds the declared line counts")
                remaining_old -= 1
                remaining_new -= 1
            elif line.startswith("-"):
                if remaining_old < 1:
                    raise self._error("hunk exceeds the declared old-line count")
                remaining_old -= 1
                deletions += 1
            elif line.startswith("+"):
                if remaining_new < 1:
                    raise self._error("hunk exceeds the declared new-line count")
                remaining_new -= 1
                additions += 1
            else:
                raise self._error(f"unexpected line inside hunk: {line[:60]!r}")

        while True:
            peeked = self._peek()
            if peeked is None or not peeked.startswith("\\"):
                break
            if peeked != _NO_NEWLINE_MARKER:
                raise self._error(f"malformed 'No newline' marker variant: {peeked[:60]!r}")
            self._advance()
        return additions, deletions


def parse_unified_diff(diff_text: str) -> tuple[FileChange, ...]:
    """Parse git-style unified diff text into per-file changes.

    Raises ``DiffParseError`` on any structural deviation (fail closed),
    including empty input and bare ``diff --git`` sections.
    """
    lines = diff_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise DiffParseError("empty diff")
    parser = _DiffParser(lines)
    return parser.parse()


def _utf8_bytes(diff_text: str) -> bytes:
    """Encode the diff as UTF-8, failing closed on lone surrogates."""
    try:
        return diff_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DiffParseError(f"diff text is not UTF-8 encodable: {exc}") from exc


def _config_digest(config: DiffGuardConfig) -> str:
    payload = json.dumps(
        {
            "max_diff_bytes": config.max_diff_bytes,
            "max_file_changes": config.max_file_changes,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _finding(rule_id: str, severity: _SignalSeverity, path: str, message: str) -> Finding:
    return Finding(
        fingerprint=f"{rule_id}:{path}",
        severity=severity,
        status="new",
        rule_id=rule_id,
        path=path,
        line=1,
        message=message,
    )


def _event(rule_id: str, kind: str, path: str, detail: str) -> IntegrityEvent:
    payload = f"{rule_id}\n{path}\n{detail}"
    return IntegrityEvent(
        event_class="hard",
        kind=kind,
        evidence_hash=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    )


def run_diff_guard(
    diff_text: str,
    *,
    config: DiffGuardConfig | None = None,
    started: datetime | None = None,
    ended: datetime | None = None,
) -> DiffGuardResult:
    """Run the Diff Guard stage over one unified diff.

    Raises ``DiffParseError`` when the diff is malformed; converting that
    into an ``error`` StageResult is the future CLI's responsibility.
    """
    applied_config = config if config is not None else DiffGuardConfig()
    file_changes = parse_unified_diff(diff_text)
    diff_bytes = _utf8_bytes(diff_text)

    findings: list[Finding] = []
    events: list[IntegrityEvent] = []
    for change in file_changes:
        signal_path = change.signal_path
        class_signal = _CLASS_SIGNALS.get(change.file_class)
        if class_signal is not None:
            rule_id, kind, severity, message_prefix = class_signal
            findings.append(
                _finding(rule_id, severity, signal_path, f"{message_prefix}{signal_path}")
            )
            events.append(_event(rule_id, kind, signal_path, f"class={change.file_class}"))
        if change.is_binary:
            binary_path = change.primary_path
            findings.append(
                _finding("GATE-DG-005", "high", binary_path, f"binary file changed: {binary_path}")
            )
            events.append(_event("GATE-DG-005", "binary_change", binary_path, "binary=true"))
        changed_lines = change.additions + change.deletions
        if changed_lines > applied_config.max_file_changes:
            path = change.primary_path
            message = (
                f"oversized change: {path} has {changed_lines} changed lines "
                f"(limit {applied_config.max_file_changes})"
            )
            detail = f"changes={changed_lines};limit={applied_config.max_file_changes}"
            findings.append(_finding("GATE-DG-006", "high", path, message))
            events.append(_event("GATE-DG-006", "oversized_file_change", path, detail))

    byte_length = len(diff_bytes)
    if byte_length > applied_config.max_diff_bytes:
        message = (
            f"oversized diff: total {byte_length} bytes (limit {applied_config.max_diff_bytes})"
        )
        detail = f"bytes={byte_length};limit={applied_config.max_diff_bytes}"
        findings.append(_finding("GATE-DG-007", "high", OVERSIZED_DIFF_PATH, message))
        events.append(_event("GATE-DG-007", "oversized_diff", OVERSIZED_DIFF_PATH, detail))

    outcome: Literal["passed", "failed"] = "failed" if findings else "passed"
    stage_result = StageResult(
        stage=STAGE_NAME,
        required=True,
        outcome=outcome,
        tool_digest=None,
        stage_config_digest=_config_digest(DiffGuardConfig()),
        runtime_config_digest=_config_digest(applied_config),
        baseline_ref=None,
        evidence_hashes=(hashlib.sha256(diff_bytes).hexdigest(),),
        started=started,
        ended=ended,
    )
    return DiffGuardResult(
        file_changes=file_changes,
        findings=tuple(findings),
        events=tuple(events),
        stage_result=stage_result,
    )
