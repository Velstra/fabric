"""The release pull request's changelog cut (scripts/bot_changelog.py)."""

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bot_changelog as changelog

PREAMBLE = "# Changelog\n\nNotable changes.\n\n"


class Cut(unittest.TestCase):
    def test_unreleased_entries_become_the_version_and_a_fresh_section_is_kept(self):
        text = PREAMBLE + "## [Unreleased]\n\n### Fixed\n\n- a fix\n\n## [0.5.0] — 2026-11-24\n\nold\n"
        self.assertEqual(
            changelog.cut(text, "0.5.1", keep_unreleased=True, date="2026-12-02"),
            PREAMBLE + "## [Unreleased]\n\n## [0.5.1] — 2026-12-02\n\n### Fixed\n\n- a fix\n\n"
            "## [0.5.0] — 2026-11-24\n\nold\n")

    def test_without_keep_the_unreleased_heading_is_renamed_undated(self):
        text = PREAMBLE + "## [Unreleased]\n\n- a fix\n\n## [1.0.1]\n\nold\n"
        self.assertEqual(changelog.cut(text, "1.0.2"),
                         PREAMBLE + "## [1.0.2]\n\n- a fix\n\n## [1.0.1]\n\nold\n")

    def test_no_unreleased_section_inserts_a_skeleton_above_the_newest(self):
        text = PREAMBLE + "## [1.0.1]\n\nold\n"
        self.assertEqual(changelog.cut(text, "1.0.2", notes_link="See the notes."),
                         PREAMBLE + "## [1.0.2]\n\nSee the notes.\n\n" + changelog.SKELETON
                         + "\n## [1.0.1]\n\nold\n")

    def test_empty_unreleased_section_gets_the_skeleton(self):
        text = PREAMBLE + "## [Unreleased]\n\n## [0.1.0] — 2026-09-10\n\nold\n"
        self.assertEqual(changelog.cut(text, "0.2.0", keep_unreleased=True),
                         PREAMBLE + "## [Unreleased]\n\n## [0.2.0]\n\n" + changelog.SKELETON
                         + "\n## [0.1.0] — 2026-09-10\n\nold\n")

    def test_existing_version_is_left_alone(self):
        text = PREAMBLE + "## [1.0.2]\n\nwritten by hand\n\n## [1.0.1]\n"
        self.assertEqual(changelog.cut(text, "1.0.2"), text)

    def test_older_or_equal_versions_and_malformed_versions_are_refused(self):
        text = PREAMBLE + "## [1.0.1]\n\nold\n"
        for version in ("1.0.0", "1.0.1-rc.1", "1.0", "v1.0.2", "01.0.2"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                changelog.cut(text, version)

    def test_a_final_release_follows_its_candidate(self):
        text = PREAMBLE + "## [1.1.0-rc.1]\n\nrc\n"
        self.assertIn("## [1.1.0]\n", changelog.cut(text, "1.1.0"))

    def test_empty_file(self):
        self.assertEqual(changelog.cut("", "0.1.0"), "## [0.1.0]\n\n" + changelog.SKELETON)


class ReleaseNotes(unittest.TestCase):
    def test_page_summary_entry_and_changelog_link(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs/src").mkdir(parents=True)
            (root / "docs/src/SUMMARY.md").write_text(
                "# Summary\n\n[Guide](introduction.md)\n[Release notes 1.0.1](release-notes-1.0.1.md)\n")
            (root / "CHANGELOG.md").write_text(PREAMBLE + "## [1.0.1]\n\nold\n")
            for _ in range(2):  # idempotent
                self.assertEqual(changelog.main(["1.0.2", "--root", str(root),
                                                 "--release-notes", "Sentinel"]), 0)
            self.assertEqual((root / "docs/src/SUMMARY.md").read_text(),
                             "# Summary\n\n[Guide](introduction.md)\n"
                             "[Release notes 1.0.2](release-notes-1.0.2.md)\n"
                             "[Release notes 1.0.1](release-notes-1.0.1.md)\n")
            page = (root / "docs/src/release-notes-1.0.2.md").read_text()
            self.assertTrue(page.startswith("# Sentinel 1.0.2 release notes\n"))
            text = (root / "CHANGELOG.md").read_text()
            self.assertEqual(text.count("## [1.0.2]"), 1)
            self.assertIn("## [1.0.2]\n\nSee the [1.0.2 release notes](docs/src/release-notes-1.0.2.md)", text)

    def test_first_release_notes_follow_the_prefix_chapter(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs/src").mkdir(parents=True)
            (root / "docs/src/SUMMARY.md").write_text("# Summary\n\n[Guide](introduction.md)\n\n# Part\n")
            (root / "CHANGELOG.md").write_text("")
            self.assertEqual(changelog.main(["2.0.0", "--root", str(root), "--release-notes", "Sentinel"]), 0)
            self.assertEqual((root / "docs/src/SUMMARY.md").read_text(),
                             "# Summary\n\n[Guide](introduction.md)\n"
                             "[Release notes 2.0.0](release-notes-2.0.0.md)\n\n# Part\n")

    def test_bad_date_fails_without_writing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "CHANGELOG.md").write_text("x\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(changelog.main(["1.0.0", "--root", str(root), "--date", "2026-13-01"]), 1)
            self.assertEqual((root / "CHANGELOG.md").read_text(), "x\n")


if __name__ == "__main__":
    unittest.main()
