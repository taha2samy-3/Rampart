#!/usr/bin/env python3
"""The file tools of hack/ai-review.py stay inside the checkout of the pull request."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("ai_review", Path(__file__).with_name("ai-review.py"))
ai_review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ai_review)


class RepoToolsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        (base / "outside.txt").write_text("needle outside")
        repo = base / "repo"
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "a.txt").write_text("needle inside")
        (repo / "link.txt").symlink_to(base / "outside.txt")
        (repo / "dir").symlink_to(base)
        self.tools = ai_review.RepoTools(repo, {})

    def test_search_reads_no_link(self):
        out = self.tools.search_text("needle")
        self.assertIn("docs/a.txt:1", out)
        self.assertNotIn("outside", out)

    def test_a_link_out_of_the_checkout_is_refused(self):
        for call in (self.tools.read_file, lambda p: self.tools.search_text("needle", p)):
            for path in ("link.txt", "dir/outside.txt", "../outside.txt"):
                with self.assertRaises(ValueError):
                    call(path)

    def test_long_line_does_not_skip_subsequent_lines(self):
        repo = self.tools.root
        # 10 lines of 4000 chars each exceed MAX_TOOL_OUTPUT_CHARS (24000) before line 10.
        lines = [f"L{i}-" + ("x" * 3990) for i in range(1, 11)]
        (repo / "wide.txt").write_text("\n".join(lines) + "\n")
        out = self.tools.read_file("wide.txt", 1, 10)
        self.assertIn("lines 1-6 of 10", out)
        self.assertIn("start_line=7", out)
        out2 = self.tools.read_file("wide.txt", 7, 10)
        self.assertIn("7: L7-", out2)
        self.assertIn("10: L10-", out2)

    def test_large_file_skipped_before_reading(self):
        repo = self.tools.root
        big = repo / "big.txt"
        with big.open("wb") as fh:
            fh.truncate(ai_review.MAX_READ_FILE_BYTES + 1024)
        self.assertIn("too large", self.tools.read_file("big.txt"))
        self.assertNotIn("big.txt", self.tools.inspected_files)

    def test_secrets_redacted_and_sensitive_paths_blocked(self):
        repo = self.tools.root
        (repo / ".env").write_text("SECRET=abc123456789012345678\n")
        self.assertIn("sensitive file", self.tools.read_file(".env"))
        sample = "token = sk-or-v1-abcdefghijklmnopqrstuvwxyz1234567890"
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", ai_review.redact_secrets(sample))
        self.assertIn("[REDACTED_SECRET]", ai_review.redact_secrets(sample))

    def test_partial_read_coverage_reported_accurately(self):
        repo = self.tools.root
        (repo / "multi.txt").write_text("a\nb\nc\nd\n")
        self.tools.read_file("multi.txt", 1, 2)
        report = ai_review.build_report_markdown(
            pr={"number": 1, "title": "t", "head": {"sha": "a" * 40}},
            model="m",
            run_url="",
            usage={},
            finish_reason="stop",
            turns=1,
            files=[{"filename": "multi.txt", "status": "modified", "additions": 1, "deletions": 0}],
            skipped_generated=[],
            skipped_size=[],
            inspected_files=sorted(self.tools.inspected_files),
            call_log=self.tools.call_log,
            extra_focus="",
            review_text="ok",
            mode_label="Full-repo",
            files_truncated=True,
            diff_by_path={"multi.txt": "diff", "extra.txt": "diff"},
            read_ranges=self.tools.read_ranges,
            total_lines=self.tools.total_lines,
            truncated_reads=self.tools.truncated_reads,
            diff_read_files=self.tools.diff_read_files,
        )
        self.assertIn("[DRAFT]", report)
        self.assertIn("Partial read (1-2)", report)
        self.assertNotIn("Full file read", report)
        self.assertIn("capped at 300 files", report)


if __name__ == "__main__":
    unittest.main()
