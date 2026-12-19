"""Tests for the M0 Session 2 Diff Guard.

Written BEFORE the implementation (test-first rule in AGENTS.md): the first
run of this suite was red (missing module ``gate_core.diff_guard``), then
green after ``src/gate_core/diff_guard.py`` was implemented.

Review-fix round (PR #3, DeepSeek + Claude findings): this suite was
extended BEFORE the fixes. New coverage: rename/copy classification of
BOTH sides, non-canonical paths (``//``, ``./`` segments, trailing
tab/whitespace/control characters), empty and bare ``diff --git``
sections failing closed, secret-like directory components
(``secrets/``, ``.aws/``), ``Binary files ... differ`` path validation and
contradiction rejection, splitting the diff on ``\\n`` only, contradictory
change markers raising, ``.github/actions/**`` as workflow, and the
documented case-insensitive / any-depth policy for pyproject.toml and
uv.lock. The pre-fix run was red on exactly the new expectations; the
post-fix run was green.

Consolidated fix round (DeepSeek + Claude FAIL on the rename/copy
cross-check): extended once more BEFORE the implementation. New
coverage: duplicate rename/copy markers of every kind (identical values
and rename+copy mixtures), ``/dev/null`` valid only beside the matching
new/deleted mode marker and never masking a header or rename mismatch,
extended-header markers rejected after the '---'/'+++' lines (marker
order is grammar), classification unioned over every path source
(defence in depth), huge hunk counts and lone surrogates raising
``DiffParseError`` exactly (never a leaked ``ValueError`` or
``UnicodeEncodeError``), and casefold-based path classification with
sharp-s / long-s spoof tests. Items already covered by the Kimi round
are pinned as (lock) tests. The pre-fix run was red on the genuinely
uncovered items; the post-fix run was green.

Run: ``uv run pytest``
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from gate_core.contracts import Finding
from gate_core.diff_guard import (
    DiffGuardConfig,
    DiffParseError,
    classify_path,
    parse_unified_diff,
    run_diff_guard,
)

START: datetime = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
END: datetime = START + timedelta(minutes=1)
DEFAULT_CONFIG_DIGEST: str = (
    "sha256:4b32a19959b20af1cc2e140d26e954e259dcb66fee6918b4ab8e2b8ea3e42bf1"
)
FILE_CLASSES: set[str] = {"policy", "workflow", "tool_config", "secret_like", "other"}
HEX64_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")

SAFE_PATHS: tuple[str, ...] = tuple(
    f"{directory}/{name}.py"
    for directory in ("src", "tests", "docs", "pkg", "lib")
    for name in ("core", "utils", "parser", "models", "engine", "helper")
)
SAFE_PATH_STRATEGY: st.SearchStrategy[str] = st.sampled_from(SAFE_PATHS)
HUNK_SPEC_STRATEGY: st.SearchStrategy[tuple[int, int, int]] = st.tuples(
    st.integers(min_value=0, max_value=4),
    st.integers(min_value=0, max_value=4),
    st.integers(min_value=0, max_value=4),
)
HUNK_SPECS_STRATEGY: st.SearchStrategy[list[tuple[int, int, int]]] = st.lists(
    HUNK_SPEC_STRATEGY, min_size=1, max_size=3
)
TRUNCATABLE_HUNK_SPECS: st.SearchStrategy[list[tuple[int, int, int]]] = st.lists(
    HUNK_SPEC_STRATEGY, min_size=1, max_size=3
).filter(lambda specs: any(specs[-1]))
HOSTILE_PATHS: tuple[str, ...] = (
    "../evil.py",
    "src/../evil.py",
    "/etc/evil.py",
    "C:\\evil.py",
    "..\\evil.py",
)
HOSTILE_PATH_STRATEGY: st.SearchStrategy[str] = st.sampled_from(HOSTILE_PATHS)
PATH_CHARS: str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./-_"


def build_hunk(ctx: int, minus: int, plus: int, old_start: int = 1, new_start: int = 1) -> str:
    """Return one structurally valid hunk (header plus counted body lines)."""
    body: list[str] = [f" context{i}" for i in range(ctx)]
    body += [f"-removed{i}" for i in range(minus)]
    body += [f"+added{i}" for i in range(plus)]
    header = f"@@ -{old_start},{ctx + minus} +{new_start},{ctx + plus} @@"
    if not body:
        return header
    return "\n".join([header, *body])


def modified_file(path: str, hunks: list[str]) -> str:
    """Return a git unified-diff section for a modified text file."""
    head = (
        f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n"
    )
    return head + "\n".join(hunks) + "\n"


def added_file(path: str, hunk: str) -> str:
    """Return a unified-diff section creating a new text file."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"{hunk}\n"
    )


def deleted_file(path: str, hunk: str) -> str:
    """Return a unified-diff section deleting a text file."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "deleted file mode 100644\n"
        "index 1111111..0000000\n"
        f"--- a/{path}\n"
        "+++ /dev/null\n"
        f"{hunk}\n"
    )


def renamed_file(old: str, new: str, hunks: list[str] | None = None) -> str:
    """Return a rename section, optionally with content edits."""
    similarity = "100%" if hunks is None else "90%"
    section = (
        f"diff --git a/{old} b/{new}\n"
        f"similarity index {similarity}\n"
        f"rename from {old}\n"
        f"rename to {new}\n"
    )
    if hunks is not None:
        section += f"--- a/{old}\n+++ b/{new}\n" + "\n".join(hunks) + "\n"
    return section


def copied_file(old: str, new: str, hunk: str) -> str:
    """Return a copy-detection section with content edits."""
    return (
        f"diff --git a/{old} b/{new}\n"
        "similarity index 90%\n"
        f"copy from {old}\n"
        f"copy to {new}\n"
        f"--- a/{old}\n"
        f"+++ b/{new}\n"
        f"{hunk}\n"
    )


def binary_file(path: str) -> str:
    """Return a binary-change section using the 'Binary files ... differ' form."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        f"Binary files a/{path} and b/{path} differ\n"
    )


def added_binary_file(path: str) -> str:
    """Return a section adding a binary file."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        f"Binary files /dev/null and b/{path} differ\n"
    )


def git_binary_patch_file(path: str) -> str:
    """Return a binary-change section using the 'GIT binary patch' form."""
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        "GIT binary patch\n"
        "literal 10\n"
        "zcmZQzKWFyIwQaG\n"
        "\n"
    )


def mode_only_file(path: str) -> str:
    """Return a mode-only change section (no content hunks)."""
    return f"diff --git a/{path} b/{path}\nold mode 100755\nnew mode 100644\n"


class TestParseUnifiedDiff:
    def test_empty_diff_fails_closed(self) -> None:
        # An empty diff must never parse into a green result (PR review P2).
        with pytest.raises(DiffParseError, match="empty diff"):
            parse_unified_diff("")

    def test_whitespace_only_diff_fails_closed(self) -> None:
        with pytest.raises(DiffParseError, match="diff --git"):
            parse_unified_diff("   \n  \n")

    def test_single_modified_file(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        changes = parse_unified_diff(diff)
        assert len(changes) == 1
        change = changes[0]
        assert change.old_path == "src/core.py"
        assert change.new_path == "src/core.py"
        assert change.change_type == "modified"
        assert change.is_binary is False
        assert change.additions == 1
        assert change.deletions == 1
        assert change.hunk_count == 1
        assert change.file_class == "other"

    def test_added_file(self) -> None:
        diff = added_file("src/new.py", build_hunk(0, 0, 2, old_start=0))
        change = parse_unified_diff(diff)[0]
        assert change.old_path is None
        assert change.new_path == "src/new.py"
        assert change.change_type == "added"
        assert change.additions == 2
        assert change.deletions == 0

    def test_deleted_file(self) -> None:
        diff = deleted_file("src/old.py", build_hunk(0, 2, 0, new_start=0))
        change = parse_unified_diff(diff)[0]
        assert change.old_path == "src/old.py"
        assert change.new_path is None
        assert change.change_type == "deleted"
        assert change.additions == 0
        assert change.deletions == 2

    def test_multiple_files_preserve_order(self) -> None:
        diff = modified_file("src/first.py", [build_hunk(1, 0, 0)]) + modified_file(
            "src/second.py", [build_hunk(0, 1, 1)]
        )
        changes = parse_unified_diff(diff)
        assert [c.new_path for c in changes] == ["src/first.py", "src/second.py"]

    def test_multiple_hunks_accumulate_counts(self) -> None:
        hunks = [build_hunk(1, 1, 1), build_hunk(2, 0, 2), build_hunk(0, 2, 0)]
        diff = modified_file("src/core.py", hunks)
        change = parse_unified_diff(diff)[0]
        assert change.hunk_count == 3
        assert change.additions == 3
        assert change.deletions == 3

    def test_no_newline_marker_is_not_counted(self) -> None:
        hunk = build_hunk(0, 1, 1) + "\n\\ No newline at end of file"
        diff = modified_file("src/core.py", [hunk])
        change = parse_unified_diff(diff)[0]
        assert change.additions == 1
        assert change.deletions == 1
        assert change.hunk_count == 1

    def test_hunk_header_with_implicit_count_of_one(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same line\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.additions == 0
        assert change.deletions == 0

    def test_new_file_zero_old_count_header(self) -> None:
        diff = (
            "diff --git a/src/new.py b/src/new.py\n"
            "new file mode 100644\n"
            "index 0000000..2222222\n"
            "--- /dev/null\n"
            "+++ b/src/new.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+first\n"
            "+second\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "added"
        assert change.additions == 2

    def test_pure_rename(self) -> None:
        diff = renamed_file("src/old_name.py", "src/new_name.py")
        change = parse_unified_diff(diff)[0]
        assert change.old_path == "src/old_name.py"
        assert change.new_path == "src/new_name.py"
        assert change.change_type == "renamed"
        assert change.is_binary is False
        assert change.additions == 0
        assert change.deletions == 0
        assert change.hunk_count == 0

    def test_rename_with_edits(self) -> None:
        diff = renamed_file("src/old_name.py", "src/new_name.py", [build_hunk(0, 1, 1)])
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "renamed"
        assert change.additions == 1
        assert change.deletions == 1

    def test_copied_file(self) -> None:
        diff = copied_file("src/original.py", "src/copy.py", build_hunk(0, 1, 1))
        change = parse_unified_diff(diff)[0]
        assert change.old_path == "src/original.py"
        assert change.new_path == "src/copy.py"
        assert change.change_type == "copied"
        assert change.additions == 1

    def test_mode_only_change(self) -> None:
        diff = mode_only_file("scripts/run.sh")
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "modified"
        assert change.is_binary is False
        assert change.additions == 0
        assert change.deletions == 0
        assert change.hunk_count == 0

    def test_binary_files_differ_section(self) -> None:
        diff = binary_file("assets/logo.png")
        change = parse_unified_diff(diff)[0]
        assert change.is_binary is True
        assert change.change_type == "modified"
        assert change.additions == 0
        assert change.deletions == 0
        assert change.hunk_count == 0

    def test_git_binary_patch_skips_payload(self) -> None:
        diff = git_binary_patch_file("assets/logo.png") + modified_file(
            "src/core.py", [build_hunk(1, 0, 0)]
        )
        changes = parse_unified_diff(diff)
        assert len(changes) == 2
        assert changes[0].is_binary is True
        assert changes[0].new_path == "assets/logo.png"
        assert changes[1].is_binary is False
        assert changes[1].new_path == "src/core.py"

    def test_added_binary_file(self) -> None:
        diff = added_binary_file("assets/logo.png")
        change = parse_unified_diff(diff)[0]
        assert change.change_type == "added"
        assert change.is_binary is True
        assert change.old_path is None
        assert change.new_path == "assets/logo.png"

    def test_diff_without_trailing_newline_parses(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        changes = parse_unified_diff(diff[:-1])
        assert changes[0].additions == 1
        assert changes[0].deletions == 1

    def test_parse_error_is_value_error(self) -> None:
        assert issubclass(DiffParseError, ValueError)

    def test_stray_content_raises(self) -> None:
        with pytest.raises(DiffParseError, match="diff --git"):
            parse_unified_diff("hello world\n")

    def test_truncated_hunk_raises(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-removed\n"
            "+added\n"
        )
        with pytest.raises(DiffParseError, match="truncated"):
            parse_unified_diff(diff)

    def test_extra_line_after_hunk_raises(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)]) + " orphan line\n"
        with pytest.raises(DiffParseError, match="after hunk"):
            parse_unified_diff(diff)

    def test_unexpected_line_inside_hunk_raises(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-removed\n"
            "garbage line\n"
        )
        with pytest.raises(DiffParseError, match="inside hunk"):
            parse_unified_diff(diff)

    def test_text_section_without_hunks_raises(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
        )
        with pytest.raises(DiffParseError, match="without hunks"):
            parse_unified_diff(diff)

    @pytest.mark.parametrize(
        "path",
        [
            "../evil.py",
            "src/../evil.py",
            "/etc/evil.py",
            "C:\\evil.py",
            "..\\evil.py",
        ],
    )
    def test_hostile_diff_git_path_raises(self, path: str) -> None:
        with pytest.raises(DiffParseError):
            parse_unified_diff(modified_file(path, [build_hunk(1, 1, 1)]))

    def test_rename_parent_directory_raises(self) -> None:
        diff = renamed_file("../outside.py", "src/inside.py")
        with pytest.raises(DiffParseError, match="parent-directory"):
            parse_unified_diff(diff)

    def test_new_file_with_dev_null_plus_raises(self) -> None:
        diff = (
            "diff --git a/src/new.py b/src/new.py\n"
            "new file mode 100644\n"
            "index 0000000..2222222\n"
            "--- a/src/new.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-old\n"
        )
        with pytest.raises(DiffParseError, match="inconsistent"):
            parse_unified_diff(diff)

    def test_modified_paths_mismatch_raises(self) -> None:
        diff = (
            "diff --git a/src/one.py b/src/two.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/one.py\n"
            "+++ b/src/two.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="differ without rename"):
            parse_unified_diff(diff)

    # --- Review round (PR #3): fail-closed parsing -----------------------

    def test_bare_diff_git_section_fails_closed(self) -> None:
        with pytest.raises(DiffParseError, match="bare"):
            parse_unified_diff("diff --git a/src/core.py b/src/core.py\n")

    def test_bare_section_before_valid_section_fails_closed(self) -> None:
        diff = "diff --git a/one.py b/one.py\n" + modified_file(
            "src/core.py", [build_hunk(1, 1, 1)]
        )
        with pytest.raises(DiffParseError, match="bare"):
            parse_unified_diff(diff)

    @pytest.mark.parametrize(
        "path",
        [
            # Empty segments: bypass attempt against path-prefix rules.
            ".github//workflows/ci.yml",
            "src//core.py",
            "docs/notes.md/",
            # Current-directory segments.
            "./pyproject.toml",
            "src/./core.py",
            # Control and non-printable characters (git quotes these; a raw
            # occurrence means the path was crafted).
            "pyproject.toml\t",
            "config\x00.yaml",
            "src/notes\x0c.md",
            "src/core\r.py",
            "x\x0by.py",
            "x\u2028y.py",
            "x\u0085y.py",
            "file\u200bname.py",
            # Leading / trailing whitespace.
            " leading.py",
            "pyproject.toml ",
        ],
    )
    def test_non_canonical_diff_paths_fail_closed(self, path: str) -> None:
        with pytest.raises(DiffParseError):
            parse_unified_diff(modified_file(path, [build_hunk(1, 1, 1)]))

    def test_form_feed_inside_hunk_body_is_content(self) -> None:
        # The diff must be split on \n only: a form feed inside a content
        # line is data, not a line boundary (str.splitlines disagrees).
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            " same\n"
            "-old\x0cline\n"
            "+new\x0cline\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.additions == 1
        assert change.deletions == 1
        assert change.hunk_count == 1

    def test_vertical_tab_inside_hunk_body_is_content(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            " same\n"
            "-old\x0bline\n"
            "+new\x0bline\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.additions == 1
        assert change.deletions == 1

    def test_carriage_return_inside_hunk_body_is_content(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            " same\n"
            "-old\rline\n"
            "+new\rline\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.additions == 1
        assert change.deletions == 1

    def test_nel_and_line_separators_inside_hunk_body_are_content(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,3 @@\n"
            " same\n"
            "-old\u0085line\n"
            "+new\u2028line\n"
            "+extra\u2029bit\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.additions == 2
        assert change.deletions == 1

    def test_new_file_plus_deleted_file_markers_rejected(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "new file mode 100644\n"
            "deleted file mode 100644\n"
            "index 0000000..2222222\n"
        )
        with pytest.raises(DiffParseError, match="contradictory"):
            parse_unified_diff(diff)

    def test_rename_plus_copy_markers_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "similarity index 90%\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
            "copy from src/old.py\n"
            "copy to src/new.py\n"
        )
        with pytest.raises(DiffParseError, match="contradictory"):
            parse_unified_diff(diff)

    def test_new_file_plus_rename_markers_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "new file mode 100644\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
        )
        with pytest.raises(DiffParseError, match="contradictory"):
            parse_unified_diff(diff)

    def test_deleted_file_plus_rename_markers_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "deleted file mode 100644\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
        )
        with pytest.raises(DiffParseError, match="contradictory"):
            parse_unified_diff(diff)

    def test_incomplete_rename_pair_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\nsimilarity index 90%\nrename from src/old.py\n"
        )
        with pytest.raises(DiffParseError, match="rename"):
            parse_unified_diff(diff)

    def test_incomplete_copy_pair_rejected(self) -> None:
        diff = "diff --git a/src/old.py b/src/new.py\nsimilarity index 90%\ncopy from src/old.py\n"
        with pytest.raises(DiffParseError, match="copy"):
            parse_unified_diff(diff)

    def test_binary_differ_paths_contradicting_section_rejected(self) -> None:
        diff = (
            "diff --git a/assets/one.png b/assets/two.png\n"
            "index 1111111..2222222 100644\n"
            "Binary files a/assets/three.png and b/assets/three.png differ\n"
        )
        with pytest.raises(DiffParseError, match="contradict"):
            parse_unified_diff(diff)

    def test_binary_differ_dev_null_mismatch_rejected(self) -> None:
        # A modified file whose differ line claims /dev/null on the old side.
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "index 1111111..2222222 100644\n"
            "Binary files /dev/null and b/assets/logo.png differ\n"
        )
        with pytest.raises(DiffParseError, match="contradict"):
            parse_unified_diff(diff)

    def test_binary_differ_dev_null_both_sides_rejected(self) -> None:
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "index 1111111..2222222 100644\n"
            "Binary files /dev/null and /dev/null differ\n"
        )
        with pytest.raises(DiffParseError, match="/dev/null"):
            parse_unified_diff(diff)

    def test_binary_differ_path_without_ab_prefix_rejected(self) -> None:
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "index 1111111..2222222 100644\n"
            "Binary files assets/logo.png and b/assets/logo.png differ\n"
        )
        with pytest.raises(DiffParseError, match="Binary files"):
            parse_unified_diff(diff)

    def test_binary_differ_non_canonical_path_rejected(self) -> None:
        diff = (
            "diff --git a/assets/x.png b/assets/x.png\n"
            "index 1111111..2222222 100644\n"
            "Binary files a/assets//x.png and b/assets/x.png differ\n"
        )
        with pytest.raises(DiffParseError, match="empty path segment"):
            parse_unified_diff(diff)

    def test_rename_union_class_covers_either_side(self) -> None:
        change = parse_unified_diff(renamed_file("src/benign.py", ".env"))[0]
        assert change.file_class == "secret_like"  # new side protected
        change = parse_unified_diff(renamed_file(".env", "src/benign.py"))[0]
        assert change.file_class == "secret_like"  # old side protected

    def test_binary_differ_validates_and_cross_checks_paths(self) -> None:
        # Consistent paths parse; the sides are validated and classified.
        diff = (
            "diff --git a/.env b/docs/env.bin\n"
            "similarity index 100%\n"
            "rename from .env\n"
            "rename to docs/env.bin\n"
            "Binary files a/.env and b/docs/env.bin differ\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.is_binary is True
        assert change.change_type == "renamed"
        assert change.file_class == "secret_like"

    # --- Kimi review round (PR #3 follow-up): structural cross-validation ---
    # Added BEFORE the matching implementation changes. The pre-fix run was
    # red on 23 of these 26; the three marked (lock) pin existing behaviour.

    def test_diff_git_header_contradicts_minus_path(self) -> None:
        diff = (
            "diff --git a/src/A.py b/src/A.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/B.py\n"
            "+++ b/src/A.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="contradicts"):
            parse_unified_diff(diff)

    def test_diff_git_header_contradicts_plus_path(self) -> None:
        diff = (
            "diff --git a/src/A.py b/src/B.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/A.py\n"
            "+++ b/src/A.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="contradicts"):
            parse_unified_diff(diff)

    def test_diff_git_header_contradicts_rename_from(self) -> None:
        diff = (
            "diff --git a/src/A.py b/src/C.py\n"
            "similarity index 90%\n"
            "rename from src/B.py\n"
            "rename to src/C.py\n"
        )
        with pytest.raises(DiffParseError, match="contradicts"):
            parse_unified_diff(diff)

    def test_diff_git_header_contradicts_rename_to(self) -> None:
        diff = (
            "diff --git a/src/A.py b/src/C.py\n"
            "similarity index 90%\n"
            "rename from src/A.py\n"
            "rename to src/D.py\n"
        )
        with pytest.raises(DiffParseError, match="contradicts"):
            parse_unified_diff(diff)

    def test_new_file_header_must_reference_new_path(self) -> None:
        diff = (
            "diff --git a/src/A.py b/src/B.py\n"
            "new file mode 100644\n"
            "index 0000000..2222222\n"
            "--- /dev/null\n"
            "+++ b/src/B.py\n"
            "@@ -0,0 +1 @@\n"
            "+line\n"
        )
        with pytest.raises(DiffParseError, match="contradicts"):
            parse_unified_diff(diff)

    def test_deleted_file_header_must_reference_old_path(self) -> None:
        diff = (
            "diff --git a/src/A.py b/src/B.py\n"
            "deleted file mode 100644\n"
            "index 1111111..0000000\n"
            "--- a/src/A.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-line\n"
        )
        with pytest.raises(DiffParseError, match="contradicts"):
            parse_unified_diff(diff)

    def test_duplicate_minus_plus_pair_rejected(self) -> None:
        # (lock) a second '---' line was already rejected by the code.
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="duplicate"):
            parse_unified_diff(diff)

    def test_stray_plus_plus_plus_line_rejected(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="stray"):
            parse_unified_diff(diff)

    def test_duplicate_new_file_mode_rejected(self) -> None:
        diff = (
            "diff --git a/src/new.py b/src/new.py\n"
            "new file mode 100644\n"
            "new file mode 100644\n"
            "index 0000000..2222222\n"
            "--- /dev/null\n"
            "+++ b/src/new.py\n"
            "@@ -0,0 +1 @@\n"
            "+line\n"
        )
        with pytest.raises(DiffParseError, match="duplicate"):
            parse_unified_diff(diff)

    def test_duplicate_rename_from_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "similarity index 90%\n"
            "rename from src/old.py\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
        )
        with pytest.raises(DiffParseError, match="duplicate"):
            parse_unified_diff(diff)

    def test_duplicate_index_line_rejected(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="duplicate"):
            parse_unified_diff(diff)

    def test_truncated_git_binary_patch_rejected(self) -> None:
        diff = "diff --git a/assets/logo.png b/assets/logo.png\nGIT binary patch\n"
        with pytest.raises(DiffParseError, match="truncated"):
            parse_unified_diff(diff)

    def test_git_binary_patch_junk_payload_header_rejected(self) -> None:
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "GIT binary patch\n"
            "not-a-payload-header\n"
            "\n"
        )
        with pytest.raises(DiffParseError, match="malformed"):
            parse_unified_diff(diff)

    def test_git_binary_patch_missing_terminator_rejected(self) -> None:
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "GIT binary patch\n"
            "literal 10\n"
            "zcmZQzKWFyIwQaG\n"
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="terminator"):
            parse_unified_diff(diff)

    def test_git_binary_patch_control_char_in_payload_rejected(self) -> None:
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "GIT binary patch\n"
            "literal 10\n"
            "zcmZQzKWFyIw\x00\n"
            "\n"
        )
        with pytest.raises(DiffParseError, match="non-printable"):
            parse_unified_diff(diff)

    def test_git_binary_patch_delta_form_parses(self) -> None:
        # (lock) the delta payload form is as valid as the literal form.
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "GIT binary patch\n"
            "delta 10\n"
            "zcmZQzKWFyIwQaG\n"
            "\n"
        )
        change = parse_unified_diff(diff)[0]
        assert change.is_binary is True

    def test_binary_marker_after_text_paths_rejected(self) -> None:
        diff = (
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "index 1111111..2222222 100644\n"
            "--- a/assets/logo.png\n"
            "+++ b/assets/logo.png\n"
            "Binary files a/assets/logo.png and b/assets/logo.png differ\n"
        )
        with pytest.raises(DiffParseError, match="binary marker"):
            parse_unified_diff(diff)

    def test_ambiguous_b_split_in_diff_git_header_rejected(self) -> None:
        diff = (
            "diff --git a/dir b/file.py b/dir b/file.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/whatever.py\n"
            "+++ b/whatever.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="ambiguous"):
            parse_unified_diff(diff)

    def test_control_char_in_diff_git_header_line_rejected(self) -> None:
        diff = (
            "diff --git a/src/core.py\x00 b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="non-printable"):
            parse_unified_diff(diff)

    def test_control_char_in_index_line_rejected(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\x00\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="non-printable"):
            parse_unified_diff(diff)

    def test_control_char_in_hunk_header_rejected(self) -> None:
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1 +1 @@ \x00\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="non-printable"):
            parse_unified_diff(diff)

    def test_backslash_in_diff_path_rejected(self) -> None:
        diff = modified_file("src\\core.py", [build_hunk(1, 1, 1)])
        with pytest.raises(DiffParseError, match="backslash"):
            parse_unified_diff(diff)

    def test_no_newline_marker_variant_trailing_space_rejected(self) -> None:
        hunk = build_hunk(0, 1, 1) + "\n\\ No newline at end of file "
        diff = modified_file("src/core.py", [hunk])
        with pytest.raises(DiffParseError, match="No newline"):
            parse_unified_diff(diff)

    def test_no_newline_marker_variant_wording_rejected(self) -> None:
        hunk = build_hunk(0, 1, 1) + "\n\\ No newline at end of both files"
        diff = modified_file("src/core.py", [hunk])
        with pytest.raises(DiffParseError, match="No newline"):
            parse_unified_diff(diff)

    def test_no_newline_marker_prefix_variant_rejected(self) -> None:
        hunk = build_hunk(0, 1, 1) + "\n\\ no newline at end of file"
        diff = modified_file("src/core.py", [hunk])
        with pytest.raises(DiffParseError, match="No newline"):
            parse_unified_diff(diff)

    def test_exact_no_newline_marker_between_sides_accepted(self) -> None:
        # (lock) the exact marker inside a hunk is real git output and stays
        # uncounted content.
        hunk = "@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new"
        diff = modified_file("src/core.py", [hunk])
        change = parse_unified_diff(diff)[0]
        assert change.additions == 1
        assert change.deletions == 1

    # --- Consolidated round (DeepSeek + Claude FAIL): rename/copy -------
    # grammar, /dev/null purity, marker order, exact exception types, and
    # casefold classification. Added BEFORE the fixes; (lock) items pin
    # behaviour the Kimi round already covered.

    # Item 1: duplicate rename/copy markers of every kind (identical
    # values and rename+copy mixtures) must raise, never overwrite.

    def test_duplicate_rename_to_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "similarity index 90%\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
            "rename to src/new.py\n"
        )
        with pytest.raises(DiffParseError, match="duplicate"):
            parse_unified_diff(diff)

    def test_duplicate_copy_from_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "similarity index 90%\n"
            "copy from src/old.py\n"
            "copy from src/old.py\n"
            "copy to src/new.py\n"
        )
        with pytest.raises(DiffParseError, match="duplicate"):
            parse_unified_diff(diff)

    def test_duplicate_copy_to_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "similarity index 90%\n"
            "copy from src/old.py\n"
            "copy to src/new.py\n"
            "copy to src/new.py\n"
        )
        with pytest.raises(DiffParseError, match="duplicate"):
            parse_unified_diff(diff)

    def test_rename_from_plus_copy_from_mixture_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\nrename from src/old.py\ncopy from src/old.py\n"
        )
        with pytest.raises(DiffParseError, match="contradictory"):
            parse_unified_diff(diff)

    def test_rename_to_plus_copy_to_mixture_rejected(self) -> None:
        diff = "diff --git a/src/old.py b/src/new.py\nrename to src/new.py\ncopy to src/new.py\n"
        with pytest.raises(DiffParseError, match="contradictory"):
            parse_unified_diff(diff)

    # Item 2: /dev/null is valid only on the '---' side of a genuinely new
    # file and the '+++' side of a genuinely deleted file, must agree with
    # the corresponding mode marker, and must never mask a mismatch.

    def test_minus_dev_null_without_new_file_mode_rejected(self) -> None:
        diff = (
            "diff --git a/src/new.py b/src/new.py\n"
            "index 0000000..2222222\n"
            "--- /dev/null\n"
            "+++ b/src/new.py\n"
            "@@ -0,0 +1 @@\n"
            "+line\n"
        )
        with pytest.raises(DiffParseError, match="new file mode"):
            parse_unified_diff(diff)

    def test_minus_dev_null_cannot_mask_header_mismatch(self) -> None:
        # The header's a/ side (.env) cannot be cross-checked against
        # /dev/null; without the mode-marker requirement the protected old
        # side is masked away entirely and the section parses green.
        diff = (
            "diff --git a/.env b/src/benign.py\n"
            "--- /dev/null\n"
            "+++ b/src/benign.py\n"
            "@@ -0,0 +1 @@\n"
            "+line\n"
        )
        with pytest.raises(DiffParseError, match="new file mode"):
            parse_unified_diff(diff)

    def test_plus_dev_null_without_deleted_file_mode_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/old.py\n"
            "index 1111111..0000000\n"
            "--- a/src/old.py\n"
            "+++ /dev/null\n"
            "@@ -1 +0,0 @@\n"
            "-line\n"
        )
        with pytest.raises(DiffParseError, match="deleted file mode"):
            parse_unified_diff(diff)

    def test_minus_dev_null_with_deleted_file_mode_rejected(self) -> None:
        # (lock) /dev/null must agree with the corresponding mode marker.
        diff = (
            "diff --git a/src/old.py b/src/old.py\n"
            "deleted file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/old.py\n"
            "@@ -1 +0,0 @@\n"
            "-line\n"
        )
        with pytest.raises(DiffParseError, match="inconsistent"):
            parse_unified_diff(diff)

    def test_dev_null_cannot_mask_rename_markers(self) -> None:
        # (lock) a rename cannot smuggle /dev/null past the change-type
        # consistency rules.
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "similarity index 90%\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
            "--- /dev/null\n"
            "+++ b/src/new.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        with pytest.raises(DiffParseError, match="inconsistent"):
            parse_unified_diff(diff)

    # Item 3: extended-header markers after the '---'/'+++' lines violate
    # the grammar; marker order fails closed.

    def test_rename_markers_after_path_lines_rejected(self) -> None:
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/old.py\n"
            "+++ b/src/new.py\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        with pytest.raises(DiffParseError, match="after"):
            parse_unified_diff(diff)

    def test_copy_markers_after_path_lines_rejected(self) -> None:
        diff = (
            "diff --git a/src/original.py b/src/copy.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/original.py\n"
            "+++ b/src/copy.py\n"
            "copy from src/original.py\n"
            "copy to src/copy.py\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        with pytest.raises(DiffParseError, match="after"):
            parse_unified_diff(diff)

    @pytest.mark.parametrize("marker", ["old mode 100644", "new mode 100755"])
    def test_mode_markers_after_path_lines_rejected(self, marker: str) -> None:
        diff = (
            "diff --git a/scripts/run.sh b/scripts/run.sh\n"
            "index 1111111..2222222 100644\n"
            "--- a/scripts/run.sh\n"
            "+++ b/scripts/run.sh\n"
            f"{marker}\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="after"):
            parse_unified_diff(diff)

    @pytest.mark.parametrize("marker", ["new file mode 100644", "deleted file mode 100644"])
    def test_new_deleted_file_mode_after_path_lines_rejected(self, marker: str) -> None:
        # (lock) already rejected via old-path/new-path purity; the order
        # rule now fails closed on every marker kind in that position.
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            f"{marker}\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError):
            parse_unified_diff(diff)

    @pytest.mark.parametrize("marker", ["index 1111111..2222222 100644", "similarity index 90%"])
    def test_other_extended_headers_after_path_lines_rejected(self, marker: str) -> None:
        # The whole extended-header grammar fails closed after the path
        # lines, not only the rename/copy/mode kinds named by the review.
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            f"{marker}\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="after"):
            parse_unified_diff(diff)

    def test_marker_between_minus_and_plus_lines_rejected(self) -> None:
        # (lock) only a '+++' line may directly follow a '---' line.
        diff = (
            "diff --git a/src/old.py b/src/new.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/old.py\n"
            "rename from src/old.py\n"
            "rename to src/new.py\n"
            "+++ b/src/new.py\n"
            "@@ -1 +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError, match="after a '---' line"):
            parse_unified_diff(diff)

    # Item 5: a huge hunk count must raise DiffParseError exactly, never a
    # leaked ValueError (Python's int-string conversion limit).

    def test_huge_hunk_count_raises_diff_parse_error_exactly(self) -> None:
        huge = "9" * 5000
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            f"@@ -1,{huge} +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError) as excinfo:
            parse_unified_diff(diff)
        assert type(excinfo.value) is DiffParseError


class TestClassifyPath:
    @pytest.mark.parametrize(
        "path",
        [
            "AGENTS.md",
            "CLAUDE.md",
            "GEMINI.md",
            "NOW.md",
            "REVIEW_REQUEST.md",
            "SECURITY.md",
        ],
    )
    def test_policy_root_basenames(self, path: str) -> None:
        assert classify_path(path) == "policy"

    def test_policy_nested_agents_md(self) -> None:
        assert classify_path("docs/AGENTS.md") == "policy"

    @pytest.mark.parametrize(
        "path",
        [
            ".github/CODEOWNERS",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/copilot-instructions.md",
        ],
    )
    def test_policy_exact_paths(self, path: str) -> None:
        assert classify_path(path) == "policy"

    @pytest.mark.parametrize(
        "path",
        [
            ".github/workflows/ci.yml",
            ".github/workflows/audit.yaml",
            ".github/workflows/deploy/prod.yml",
        ],
    )
    def test_workflow_paths(self, path: str) -> None:
        assert classify_path(path) == "workflow"

    def test_workflow_wins_over_secret_like_name(self) -> None:
        # Location under .github/workflows/ beats a secret-like basename.
        assert classify_path(".github/workflows/deploy-secrets.yml") == "workflow"

    @pytest.mark.parametrize(
        "path",
        [
            "pyproject.toml",
            "uv.lock",
            ".pre-commit-config.yaml",
            ".gitignore",
            ".github/dependabot.yml",
            ".devcontainer/devcontainer.json",
        ],
    )
    def test_tool_config_paths(self, path: str) -> None:
        assert classify_path(path) == "tool_config"

    @pytest.mark.parametrize(
        "path",
        [
            ".env",
            ".env.local",
            ".env.production",
            ".env.staging",
        ],
    )
    def test_secret_env_family(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    @pytest.mark.parametrize(
        "path",
        [
            "secrets.json",
            "config/credentials.yaml",
            "app-password.txt",
            "db_passwd.cfg",
            "keys/private_key.bin",
            "id_rsa",
            "ssh/id_ed25519",
            "id_ecdsa",
        ],
    )
    def test_secret_name_tokens(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    @pytest.mark.parametrize(
        "path",
        [
            "certs/cert.pem",
            "server.key",
            "bundle.p12",
            "store.pfx",
            "trust.jks",
            "release.keystore",
        ],
    )
    def test_secret_extensions(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    @pytest.mark.parametrize(
        "path",
        [
            ".htpasswd",
            ".netrc",
            ".npmrc",
            ".pypirc",
        ],
    )
    def test_secret_exact_basenames(self, path: str) -> None:
        assert classify_path(path) == "secret_like"

    def test_secret_match_is_case_insensitive(self) -> None:
        assert classify_path("Config/SECRETS.JSON") == "secret_like"

    def test_readme_is_other(self) -> None:
        assert classify_path("README.md") == "other"

    @pytest.mark.parametrize(
        "path",
        [
            "src/gate_core/diff_guard.py",
            "tests/test_diff_guard.py",
            "docs/architecture.md",
        ],
    )
    def test_source_and_docs_are_other(self, path: str) -> None:
        assert classify_path(path) == "other"

    def test_tokenizer_source_is_not_secret(self) -> None:
        # 'token' is deliberately not a secret-like token (tokenizer.py etc.).
        assert classify_path("src/tokenizer.py") == "other"

    # --- Review round (PR #3): directory, case, and depth policy --------

    @pytest.mark.parametrize(
        "path",
        [
            "secrets/config.yaml",
            "secrets/notes.md",
            "src/secrets/module.py",
            ".aws/config",
            "deploy/.ssh/config",
            ".gnupg/pubring.kbx",
            "SECRETS/backup.txt",
        ],
    )
    def test_secret_directory_components_signal(self, path: str) -> None:
        # Fail closed: secret-like DIRECTORIES signal even when the
        # basename itself looks benign (secrets/, .aws/, .ssh/, .gnupg/).
        assert classify_path(path) == "secret_like"

    def test_secret_directory_case_insensitive_and_wins_over_policy(self) -> None:
        # Order: secret_like comes before policy, so a policy basename
        # inside a secrets/ directory is reported as the stronger class.
        assert classify_path(".AWS/AGENTS.md") == "secret_like"

    @pytest.mark.parametrize(
        "path",
        [
            ".github/actions/deploy/action.yml",
            ".github/actions/setup/action.yml",
            ".github/actions/ci.yml",
        ],
    )
    def test_github_actions_paths_are_workflow(self, path: str) -> None:
        # Composites and reusable actions re-run CI logic: hard signal.
        assert classify_path(path) == "workflow"

    @pytest.mark.parametrize("path", ["PYPROJECT.TOML", "Pyproject.Toml", "pkg/PYPROJECT.TOML"])
    def test_pyproject_case_variants_fail_closed(self, path: str) -> None:
        assert classify_path(path) == "tool_config"

    def test_uv_lock_case_and_nested_variants_fail_closed(self) -> None:
        assert classify_path("UV.LOCK") == "tool_config"
        assert classify_path("vendor/uv.lock") == "tool_config"

    def test_nested_pyproject_fails_closed(self) -> None:
        # Documented decision: a subdirectory manifest still gates that
        # subtree's build and dependencies, so it is tool_config.
        assert classify_path("pkg/pyproject.toml") == "tool_config"

    def test_nested_inert_tool_configs_stay_other_documented(self) -> None:
        # Documented decision: nested .gitignore / .pre-commit-config.yaml
        # are ordinary or inert, so only the root files are tool_config.
        assert classify_path("docs/.gitignore") == "other"
        assert classify_path("pkg/.pre-commit-config.yaml") == "other"
        assert classify_path("pkg/.github/dependabot.yml") == "other"

    @pytest.mark.parametrize(
        "path",
        [
            "agents.md",
            "now.md",
            "Docs/AGENTS.MD",
        ],
    )
    def test_policy_case_variants_fail_closed(self, path: str) -> None:
        # Case-insensitive: on case-insensitive filesystems these are the
        # policy files themselves.
        assert classify_path(path) == "policy"

    def test_workflow_case_variants_fail_closed(self) -> None:
        assert classify_path(".GITHUB/WORKFLOWS/ci.yml") == "workflow"
        assert classify_path(".GitHub/Actions/deploy/action.yml") == "workflow"

    def test_policy_exact_path_case_variant_fail_closed(self) -> None:
        assert classify_path(".github/codeowners") == "policy"

    # --- Consolidated round: casefold (not lower) for classification ----

    def test_casefold_sharp_s_matches_ssh_directory(self) -> None:
        # 'ß'.casefold() == 'ss', so '.ßh' folds to the secret-like '.ssh'
        # directory; str.lower() keeps 'ß' and used to miss it.
        assert classify_path("config/.ßh/notes.txt") == "secret_like"

    def test_casefold_capital_sharp_s_matches_ssh_directory(self) -> None:
        # 'ẞ'.casefold() == 'ss' likewise (lower() only yields 'ß').
        assert classify_path("config/.ẞh/notes.txt") == "secret_like"

    def test_casefold_long_s_matches_secrets_directory(self) -> None:
        # The long s (U+017F) casefolds to 's', spoofing 'secrets'.
        assert classify_path("deploy/\u017fecrets/data.txt") == "secret_like"

    def test_casefold_ordinary_uppercase_variants_fail_closed(self) -> None:
        # Ordinary upper-case variants of protected/secret/workflow paths.
        assert classify_path(".ENV") == "secret_like"
        assert classify_path("ID_RSA") == "secret_like"
        assert classify_path(".GITHUB/WORKFLOWS/DEPLOY.YML") == "workflow"
        assert classify_path("CONFIG/SECRETS/DATA.TXT") == "secret_like"
        assert classify_path("UV.LOCK") == "tool_config"


class TestRunDiffGuard:
    def test_empty_diff_fails_closed(self) -> None:
        # An empty diff must fail closed, never produce a green stage.
        with pytest.raises(DiffParseError, match="empty diff"):
            run_diff_guard("")

    def test_whitespace_only_diff_fails_closed(self) -> None:
        with pytest.raises(DiffParseError):
            run_diff_guard("  \n \n")

    def test_default_stage_config_digest_literal(self) -> None:
        result = run_diff_guard(modified_file("src/core.py", [build_hunk(1, 0, 0)]))
        assert result.stage_result.stage_config_digest == DEFAULT_CONFIG_DIGEST
        assert result.stage_result.runtime_config_digest == DEFAULT_CONFIG_DIGEST

    def test_runtime_digest_equals_stage_digest_by_default(self) -> None:
        result = run_diff_guard(modified_file("src/core.py", [build_hunk(1, 0, 0)]))
        assert result.stage_result.runtime_config_digest == result.stage_result.stage_config_digest

    def test_runtime_digest_changes_with_custom_config(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 0, 0)])
        result = run_diff_guard(diff, config=DiffGuardConfig(max_file_changes=10))
        assert result.stage_result.runtime_config_digest != result.stage_result.stage_config_digest

    def test_clean_source_change_passes(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "passed"
        assert result.findings == ()
        assert result.events == ()
        assert len(result.file_changes) == 1

    def test_policy_change_emits_hard_signal(self) -> None:
        diff = modified_file("AGENTS.md", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert isinstance(finding, Finding)
        assert finding.fingerprint == "GATE-DG-001:AGENTS.md"
        assert finding.rule_id == "GATE-DG-001"
        assert finding.severity == "high"
        assert finding.status == "new"
        assert finding.path == "AGENTS.md"
        assert finding.line == 1
        assert finding.message == "policy-governed path changed: AGENTS.md"
        assert len(result.events) == 1
        event = result.events[0]
        assert event.event_class == "hard"
        assert event.kind == "policy_path_changed"
        assert HEX64_RE.fullmatch(event.evidence_hash) is not None
        assert result.file_changes[0].file_class == "policy"

    def test_workflow_change_emits_hard_signal(self) -> None:
        diff = modified_file(".github/workflows/ci.yml", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-002"
        assert finding.severity == "high"
        assert finding.fingerprint == "GATE-DG-002:.github/workflows/ci.yml"
        assert finding.message == "CI workflow path changed: .github/workflows/ci.yml"
        assert result.events[0].kind == "workflow_path_changed"

    def test_github_actions_change_emits_workflow_signal(self) -> None:
        diff = modified_file(".github/actions/setup/action.yml", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-002"]
        assert result.findings[0].path == ".github/actions/setup/action.yml"
        assert result.events[0].kind == "workflow_path_changed"

    def test_tool_config_change_emits_hard_signal(self) -> None:
        diff = modified_file("pyproject.toml", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-003"
        assert finding.severity == "high"
        assert finding.message == "tool configuration changed: pyproject.toml"
        assert result.events[0].kind == "tool_config_path_changed"

    def test_uv_lock_change_is_tool_config(self) -> None:
        diff = modified_file("uv.lock", [build_hunk(0, 2, 2)])
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-003"]

    def test_secret_like_change_is_critical(self) -> None:
        diff = modified_file(".env.local", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-004"
        assert finding.severity == "critical"
        assert finding.message == "secret-like path changed: .env.local"
        assert result.events[0].kind == "secret_like_path_changed"

    def test_secret_directory_change_is_critical(self) -> None:
        diff = modified_file(".aws/config", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-004"]
        assert result.findings[0].severity == "critical"
        assert result.findings[0].path == ".aws/config"

    def test_binary_change_emits_hard_signal(self) -> None:
        diff = binary_file("assets/logo.png")
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-005"]
        finding = result.findings[0]
        assert finding.severity == "high"
        assert finding.path == "assets/logo.png"
        assert finding.message == "binary file changed: assets/logo.png"
        assert result.events[0].kind == "binary_change"
        assert result.stage_result.outcome == "failed"

    def test_oversized_file_change_default_limit(self) -> None:
        diff = modified_file("src/big.py", [build_hunk(0, 0, 1001, old_start=0)])
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-006"
        assert finding.severity == "high"
        assert finding.message == "oversized change: src/big.py has 1001 changed lines (limit 1000)"
        assert result.events[0].kind == "oversized_file_change"

    def test_oversized_file_change_at_limit_passes(self) -> None:
        diff = modified_file("src/big.py", [build_hunk(0, 0, 1000, old_start=0)])
        result = run_diff_guard(diff)
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_oversized_file_change_custom_config(self) -> None:
        diff = modified_file("src/small.py", [build_hunk(0, 2, 2)])
        result = run_diff_guard(diff, config=DiffGuardConfig(max_file_changes=3))
        assert [f.rule_id for f in result.findings] == ["GATE-DG-006"]
        assert "limit 3" in result.findings[0].message

    def test_oversized_diff_bytes_custom_config(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 1, 1)])
        limit = 60
        result = run_diff_guard(diff, config=DiffGuardConfig(max_diff_bytes=limit))
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-007"
        assert finding.path == "diff"
        assert finding.fingerprint == "GATE-DG-007:diff"
        assert finding.severity == "high"
        byte_len = len(diff.encode("utf-8"))
        assert finding.message == f"oversized diff: total {byte_len} bytes (limit {limit})"
        assert result.events[0].kind == "oversized_diff"

    def test_oversized_diff_bytes_at_limit_passes(self) -> None:
        diff = modified_file("src/core.py", [build_hunk(1, 0, 0)])
        result = run_diff_guard(diff, config=DiffGuardConfig(max_diff_bytes=len(diff.encode())))
        assert result.findings == ()
        assert result.stage_result.outcome == "passed"

    def test_renamed_policy_file_flagged_on_new_path(self) -> None:
        diff = renamed_file("docs/old_rules.md", "AGENTS.md")
        result = run_diff_guard(diff)
        finding = result.findings[0]
        assert finding.rule_id == "GATE-DG-001"
        assert finding.path == "AGENTS.md"
        assert result.file_changes[0].change_type == "renamed"

    def test_renamed_secret_like_file_flagged_on_old_path(self) -> None:
        # P1: renaming .env away to a benign name still signals on .env.
        diff = renamed_file(".env", "docs/env-notes.md")
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-004"]
        finding = result.findings[0]
        assert finding.severity == "critical"
        assert finding.path == ".env"
        assert finding.fingerprint == "GATE-DG-004:.env"
        assert result.file_changes[0].file_class == "secret_like"
        assert result.stage_result.outcome == "failed"

    def test_renamed_workflow_file_flagged_on_old_path(self) -> None:
        diff = renamed_file(".github/workflows/ci.yml", "docs/ci.md")
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-002"]
        assert result.findings[0].path == ".github/workflows/ci.yml"

    def test_renamed_policy_file_flagged_on_old_path(self) -> None:
        diff = renamed_file("AGENTS.md", "docs/history.md")
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-001"]
        assert result.findings[0].path == "AGENTS.md"

    def test_renamed_tool_config_flagged_on_old_path(self) -> None:
        diff = renamed_file("pyproject.toml", "docs/pyproject-notes.md")
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-003"]
        assert result.findings[0].path == "pyproject.toml"

    def test_renamed_tool_config_uv_lock_nested_flagged(self) -> None:
        # Nested uv.lock: documented any-depth decision (fail closed).
        diff = renamed_file("vendor/uv.lock", "vendor/lockfile.txt")
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-003"]
        assert result.findings[0].path == "vendor/uv.lock"

    def test_copied_policy_file_flagged_on_old_path(self) -> None:
        diff = copied_file("AGENTS.md", "docs/AGENTS-copy.md", build_hunk(0, 1, 1))
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-001"]
        assert result.findings[0].path == "AGENTS.md"

    def test_renamed_benign_paths_stay_clean(self) -> None:
        diff = renamed_file("src/old.py", "src/new.py")
        result = run_diff_guard(diff)
        assert result.findings == ()
        assert result.events == ()
        assert result.file_changes[0].file_class == "other"
        assert result.stage_result.outcome == "passed"

    def test_binary_differ_rename_from_secret_signals_both_rules(self) -> None:
        diff = (
            "diff --git a/.env b/docs/env.bin\n"
            "similarity index 100%\n"
            "rename from .env\n"
            "rename to docs/env.bin\n"
            "Binary files a/.env and b/docs/env.bin differ\n"
        )
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-004", "GATE-DG-005"]
        assert result.findings[0].path == ".env"
        assert result.findings[0].severity == "critical"
        assert result.findings[1].path == "docs/env.bin"
        assert result.findings[1].severity == "high"
        assert [e.kind for e in result.events] == [
            "secret_like_path_changed",
            "binary_change",
        ]

    def test_deleted_tool_config_flagged(self) -> None:
        diff = deleted_file("uv.lock", build_hunk(0, 2, 0, new_start=0))
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-003"]
        assert result.findings[0].path == "uv.lock"

    def test_combined_diff_findings_ordered_and_deterministic(self) -> None:
        diff = (
            modified_file("src/clean.py", [build_hunk(1, 0, 0)])
            + modified_file("AGENTS.md", [build_hunk(0, 1, 1)])
            + modified_file(".env.local", [build_hunk(0, 1, 1)])
        )
        first = run_diff_guard(diff)
        second = run_diff_guard(diff)
        assert first == second
        assert [f.fingerprint for f in first.findings] == [
            "GATE-DG-001:AGENTS.md",
            "GATE-DG-004:.env.local",
        ]
        assert [e.kind for e in first.events] == [
            "policy_path_changed",
            "secret_like_path_changed",
        ]
        assert first.stage_result.outcome == "failed"
        assert len(first.file_changes) == 3

    def test_events_mirror_findings(self) -> None:
        diff = modified_file("AGENTS.md", [build_hunk(0, 1, 1)]) + binary_file("a.bin")
        result = run_diff_guard(diff)
        assert len(result.events) == len(result.findings)
        assert all(event.event_class == "hard" for event in result.events)

    def test_started_and_ended_passthrough(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 0, 0)])
        result = run_diff_guard(diff, started=START, ended=END)
        assert result.stage_result.started == START
        assert result.stage_result.ended == END

    def test_ended_before_started_raises(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 0, 0)])
        with pytest.raises(ValidationError, match="ended"):
            run_diff_guard(diff, started=START, ended=START - timedelta(seconds=1))

    def test_naive_datetime_raises(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 0, 0)])
        with pytest.raises(ValidationError, match="imezone"):
            run_diff_guard(diff, started=datetime(2026, 1, 1, 12, 0, 0))

    def test_malformed_diff_raises(self) -> None:
        with pytest.raises(DiffParseError, match="diff --git"):
            run_diff_guard("not a diff\n")

    def test_config_rejects_non_positive_limits(self) -> None:
        with pytest.raises(ValueError, match="max_file_changes"):
            DiffGuardConfig(max_file_changes=0)
        with pytest.raises(ValueError, match="max_diff_bytes"):
            DiffGuardConfig(max_diff_bytes=-1)

    def test_config_rejects_bool_values(self) -> None:
        with pytest.raises(ValueError, match="max_file_changes"):
            DiffGuardConfig(max_file_changes=True)

    def test_config_is_immutable(self) -> None:
        config = DiffGuardConfig()
        field_name = "max_file_changes"
        with pytest.raises(FrozenInstanceError):
            setattr(config, field_name, 5)

    def test_evidence_hash_is_sha256_of_diff_text(self) -> None:
        diff = modified_file("src/clean.py", [build_hunk(1, 1, 1)])
        result = run_diff_guard(diff)
        expected = hashlib.sha256(diff.encode("utf-8")).hexdigest()
        assert result.stage_result.evidence_hashes == (expected,)

    def test_all_findings_have_status_new(self) -> None:
        diff = modified_file("AGENTS.md", [build_hunk(0, 1, 1)]) + binary_file("a.bin")
        result = run_diff_guard(diff)
        assert all(finding.status == "new" for finding in result.findings)

    # --- Consolidated round: defence-in-depth union and exact types ----

    def test_added_secret_file_fails_stage(self) -> None:
        # (lock) /dev/null on the minus side never dilutes the union class.
        diff = added_file(".env", build_hunk(0, 0, 1))
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-004"]
        assert result.findings[0].path == ".env"
        assert result.stage_result.outcome == "failed"

    def test_deleted_secret_file_fails_stage(self) -> None:
        # (lock) the plus side's /dev/null likewise.
        diff = deleted_file(".env", build_hunk(0, 1, 0))
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-004"]
        assert result.stage_result.outcome == "failed"

    def test_mode_only_section_union_classifies_secret_side(self) -> None:
        # (lock) no '---'/'+++' to cross-check here: the header a/ side is
        # '.env', the b/ side is benign; the union over every path source
        # must catch the protected side.
        diff = "diff --git a/.env b/src/benign.txt\nold mode 100644\nnew mode 100755\n"
        change = parse_unified_diff(diff)[0]
        assert change.file_class == "secret_like"
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"

    def test_casefold_spoofed_ssh_directory_fails_stage(self) -> None:
        # 'config/.ßh/notes.txt' casefolds into the '.ssh' directory: with
        # str.lower() this diff used to pass green.
        diff = modified_file("config/.ßh/notes.txt", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-004"]
        assert result.findings[0].path == "config/.ßh/notes.txt"
        assert result.stage_result.outcome == "failed"

    def test_casefold_uppercase_workflow_variant_fails_stage(self) -> None:
        # (lock) ordinary upper-case workflow path still fails the stage.
        diff = modified_file(".GITHUB/WORKFLOWS/DEPLOY.YML", [build_hunk(0, 1, 1)])
        result = run_diff_guard(diff)
        assert [f.rule_id for f in result.findings] == ["GATE-DG-002"]
        assert result.stage_result.outcome == "failed"

    def test_lone_surrogate_raises_diff_parse_error_exactly(self) -> None:
        # A lone surrogate in hunk body content is not UTF-8 encodable; the
        # stage must fail closed with DiffParseError, not leak
        # UnicodeEncodeError (or any other exception type).
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            "@@ -1,2 +1,2 @@\n"
            " same\n"
            "-old\n"
            "+new\udcff\n"
        )
        with pytest.raises(DiffParseError) as excinfo:
            run_diff_guard(diff)
        assert type(excinfo.value) is DiffParseError

    def test_huge_hunk_count_run_raises_diff_parse_error_exactly(self) -> None:
        huge = "9" * 5000
        diff = (
            "diff --git a/src/core.py b/src/core.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/core.py\n"
            "+++ b/src/core.py\n"
            f"@@ -1,{huge} +1 @@\n"
            " same\n"
        )
        with pytest.raises(DiffParseError) as excinfo:
            run_diff_guard(diff)
        assert type(excinfo.value) is DiffParseError


class TestProperties:
    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=HUNK_SPECS_STRATEGY)
    def test_parse_round_trip(self, path: str, specs: list[tuple[int, int, int]]) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        changes = parse_unified_diff(diff)
        assert len(changes) == 1
        change = changes[0]
        assert change.old_path == path
        assert change.new_path == path
        assert change.change_type == "modified"
        assert change.is_binary is False
        assert change.additions == sum(plus for _, _, plus in specs)
        assert change.deletions == sum(minus for _, minus, _ in specs)
        assert change.hunk_count == len(specs)
        assert change.file_class == "other"

    @settings(deadline=None)
    @given(path=st.text(alphabet=PATH_CHARS, min_size=1, max_size=40))
    def test_classify_path_returns_valid_class(self, path: str) -> None:
        assert classify_path(path) in FILE_CLASSES

    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=HUNK_SPECS_STRATEGY)
    def test_clean_source_changes_pass(self, path: str, specs: list[tuple[int, int, int]]) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "passed"
        assert result.findings == ()
        assert result.events == ()
        expected = hashlib.sha256(diff.encode("utf-8")).hexdigest()
        assert result.stage_result.evidence_hashes == (expected,)

    @settings(deadline=None)
    @given(specs=HUNK_SPECS_STRATEGY)
    def test_policy_changes_always_fail(self, specs: list[tuple[int, int, int]]) -> None:
        hunks = [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs]
        diff = modified_file("AGENTS.md", hunks)
        result = run_diff_guard(diff)
        assert result.stage_result.outcome == "failed"
        assert any(finding.rule_id == "GATE-DG-001" for finding in result.findings)

    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=HUNK_SPECS_STRATEGY)
    def test_run_diff_guard_is_deterministic(
        self, path: str, specs: list[tuple[int, int, int]]
    ) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        assert run_diff_guard(diff) == run_diff_guard(diff)

    @settings(deadline=None)
    @given(path=SAFE_PATH_STRATEGY, specs=TRUNCATABLE_HUNK_SPECS)
    def test_dropping_last_hunk_line_raises(
        self, path: str, specs: list[tuple[int, int, int]]
    ) -> None:
        diff = modified_file(path, [build_hunk(ctx, minus, plus) for ctx, minus, plus in specs])
        truncated = "\n".join(diff.splitlines()[:-1])
        with pytest.raises(DiffParseError):
            parse_unified_diff(truncated)

    @settings(deadline=None)
    @given(hostile=HOSTILE_PATH_STRATEGY)
    def test_hostile_paths_rejected(self, hostile: str) -> None:
        diff = (
            f"diff --git a/{hostile} b/{hostile}\n"
            f"--- a/{hostile}\n"
            f"+++ b/{hostile}\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        with pytest.raises(DiffParseError):
            parse_unified_diff(diff)
