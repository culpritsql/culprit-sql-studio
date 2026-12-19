"""The public sync workflows depend on a single JSON value on stdout."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from dev.browser import staging


class StageCommandTests(unittest.TestCase):
    def setUp(self):
        self.stage = Mock(return_value={"version": "2.0.0"})

    def command(self, *args):
        output = StringIO()
        with redirect_stdout(output):
            staging.run_stage_command(self.stage, "stage test", args)
        return json.loads(output.getvalue())

    def test_seed_and_token_sync_options_reach_the_package_stager(self):
        result = self.command("--seed-only", "out", "--omit-workflows")
        self.stage.assert_called_once_with(Path("out"), include_pkg=False, include_workflows=False)
        self.assertEqual(result, {"version": "2.0.0"})

    def test_comparison_modes_do_not_restage_the_candidate(self):
        with tempfile.TemporaryDirectory() as temp:
            dirs = (Path(temp) / "stage", Path(temp) / "published")
            for directory in dirs:
                directory.mkdir()
                (directory / "package.json").write_text("{}")
            (dirs[0] / "README.md").write_text("new docs")
            staged, published = map(str, dirs)
            self.assertIs(self.command(staged, "--compare-sync", published), True)
            self.assertIs(self.command(staged, "--compare-pkg", published), False)
        self.stage.assert_not_called()

    def test_resolution_requires_a_receipt_before_calling_release_policy(self):
        with patch.object(staging, "resolve_staged_release", return_value={"tag": "v2.0.0"}) as resolve:
            errors = StringIO()
            args = ("out", "--resolve-release", "baseline")
            with redirect_stderr(errors), self.assertRaises(SystemExit) as failure:
                self.command(*args)
            self.assertEqual(failure.exception.code, 2)
            self.assertIn("requires --receipt", errors.getvalue())
            resolve.assert_not_called()
            receipt = {"candidate": "fixture"}
            self.assertEqual(self.command(*args, "--receipt", json.dumps(receipt)), {"tag": "v2.0.0"})
            resolve.assert_called_once_with(Path("out"), Path("baseline"), receipt)
        self.stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
