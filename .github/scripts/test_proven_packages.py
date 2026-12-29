"""Whose list of proven packages a run goes on from."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("proven_packages.sh")
# Answers for `gh`. The runs of each event and branch, newest first, and which of them have a list.
GH = """#!/usr/bin/env python3
import json, os, sys
runs, lists = json.loads(os.environ["RUNS"])
if sys.argv[1] == "api":
    asked = dict(argument.split("=") for argument in sys.argv if "=" in argument)
    print("\\n".join(f"{run} {repository}" for run, repository in runs.get(f"{asked['event']} {asked['branch']}", [])))
elif sys.argv[3] in lists:
    folder = sys.argv[sys.argv.index("--dir") + 1]
    os.makedirs(folder)
    open(f"{folder}/{sys.argv[3]}.json", "w").close()
else:
    sys.exit("no artifact matches")
"""


class ProvenPackages(unittest.TestCase):
    def lists(self, runs, *branch, lists=("1", "2", "3", "4")):
        """The lists that the script downloads."""
        with tempfile.TemporaryDirectory() as folder:
            gh = Path(folder) / "gh"
            gh.write_text(GH, encoding="utf-8")
            gh.chmod(0o755)
            environment = {**os.environ, "PATH": f"{folder}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "home/app", "RUNS": json.dumps([runs, lists])}
            subprocess.run(["bash", SCRIPT, f"{folder}/proven", *branch], env=environment, capture_output=True, timeout=60, check=True)
            return sorted(path.relative_to(f"{folder}/proven").as_posix() for path in Path(folder, "proven").rglob("*.json"))

    def test_a_pull_request_goes_on_from_main_and_from_its_last_push(self):
        runs = {"push main": [["2", "home/app"], ["1", "home/app"]], "pull_request fix": [["4", "home/app"], ["3", "home/app"]]}
        self.assertEqual(self.lists(runs, "fix", "home/app"), ["branch/4.json", "main/2.json"])
        # The last run can have ended before it had a list.
        self.assertEqual(self.lists(runs, "fix", "home/app", lists=("1", "3")), ["branch/3.json", "main/1.json"])
        self.assertEqual(self.lists({}, "fix", "home/app"), [])

    def test_main_and_a_release_never_go_on_from_a_pull_request(self):
        # A fork can name its branch main.
        runs = {"push main": [["1", "home/app"]], "pull_request main": [["2", "fork/app"]]}
        self.assertEqual(self.lists(runs), ["main/1.json"])

    def test_a_fork_with_a_branch_of_the_same_name_is_somebody_else(self):
        runs = {"pull_request fix": [["4", "fork/app"], ["3", "home/app"]]}
        self.assertEqual(self.lists(runs, "fix", "home/app"), ["branch/3.json"])
        self.assertEqual(self.lists(runs, "fix", "fork/app"), ["branch/4.json"])


if __name__ == "__main__":
    unittest.main()
