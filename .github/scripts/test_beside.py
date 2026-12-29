"""What a step starts beside the next ones is reported by the step that waits for it."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("beside.sh")


class Beside(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def call(self, *arguments):
        return subprocess.run(["bash", SCRIPT, *arguments], env={**os.environ, "RUNNER_TEMP": str(self.folder)},
                              capture_output=True, text=True, timeout=30, check=False)

    def test_the_next_step_starts_at_once_and_the_waiting_one_reports(self):
        go = self.folder / "go"
        started = self.call("start", "lints", "bash", "-c", 'until [ -e "$0" ]; do sleep 0.05; done; echo out; echo err >&2', str(go))
        self.assertEqual((started.returncode, started.stdout), (0, ""))
        self.assertFalse((self.folder / "beside-lints.status").exists())
        go.touch()
        waited = self.call("wait", "lints")
        self.assertEqual((waited.returncode, waited.stdout), (0, "out\nerr\n"))

    def test_the_waiting_step_fails_as_the_command_failed(self):
        self.call("start", "lints", "bash", "-ec", "echo before; (exit 7); echo after")
        waited = self.call("wait", "lints")
        self.assertEqual((waited.returncode, waited.stdout), (7, "before\n"))

    def test_nothing_waits_for_what_never_started(self):
        self.assertEqual(self.call("wait", "lints").returncode, 1)


if __name__ == "__main__":
    unittest.main()
