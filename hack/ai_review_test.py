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


if __name__ == "__main__":
    unittest.main()
