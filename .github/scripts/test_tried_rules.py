"""Whose list of tried rules main takes over."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("tried_rules.py")
# Answers for `gh` and `git`: one merge brought the commit "merged". Each run has a list, except the one with the number 9.
ANSWERS = """#!/usr/bin/env python3
import json, os, sys
runs = json.loads(os.environ["RUNS"])
if os.path.basename(sys.argv[0]) == "git":
    print("before merged")
elif sys.argv[1] == "api" and "--method" in sys.argv:
    assert "head_sha=merged" in sys.argv and "event=pull_request" in sys.argv
    print(json.dumps({"workflow_runs": [run for run in runs if run["event"] == "pull_request"]}))
elif sys.argv[1] == "api":
    print(json.dumps(next(run for run in runs if sys.argv[2].endswith(f"/home/app/actions/runs/{run['id']}"))))
elif sys.argv[3] != "9":
    os.makedirs(sys.argv[sys.argv.index("--dir") + 1])
else:
    sys.exit("no artifact matches")
"""


def run(number, event="pull_request", repository="home/app", commit="merged", branch="fix"):
    home = repository and {"full_name": repository}
    return {"id": number, "event": event, "head_repository": home, "head_sha": commit, "head_branch": branch}


class TriedRules(unittest.TestCase):
    def taken(self, *runs, trials=""):
        """The runs whose lists are downloaded, and what the log says about the others."""
        with tempfile.TemporaryDirectory() as folder:
            for name in ("gh", "git"):
                Path(folder, name).write_text(ANSWERS, encoding="utf-8")
                Path(folder, name).chmod(0o755)
            environment = os.environ | {"PATH": f"{folder}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "home/app",
                                        "RUNS": json.dumps(runs), "TRIALS": trials}
            done = subprocess.run([sys.executable, SCRIPT, f"{folder}/lists", "changed-rules"], env=environment,
                                  capture_output=True, encoding="utf-8", timeout=60, check=True)
            lists = Path(folder, "lists")
            return sorted(path.name for path in lists.iterdir()) if lists.is_dir() else [], done.stdout

    def test_main_goes_on_from_the_pull_request_that_was_merged(self):
        self.assertEqual(self.taken(run(1), run(2), run(9))[0], ["1", "2"])

    def test_a_fork_cannot_pass_anything_off_as_tried(self):
        # It can use the same branch name and even the same commit, and it can be gone by now.
        for repository in ("fork/app", None):
            taken, log = self.taken(run(3, repository=repository), run(4, "push", repository, branch="ci/rules"), trials="4")
            self.assertEqual(taken, [])
            for number in (3, 4):
                self.assertIn(f"Run {number} doesn't count: its branch isn't in this repository.", log)

    def test_a_run_of_another_commit_says_nothing_about_what_was_merged(self):
        taken, log = self.taken(run(3, commit="earlier"))
        self.assertEqual(taken, [])
        self.assertIn("Run 3 doesn't count: it didn't run for the commit that was merged.", log)

    def test_a_trial_counts_by_its_number_and_only_from_a_ci_branch(self):
        trial = run(5, "push", commit="any", branch="ci/one-rules")
        self.assertEqual(self.taken(trial, trials="5")[0], ["5"])
        self.assertEqual(self.taken(trial)[0], [], "nobody named it")
        for other in (run(5, "push", branch="fix"), run(5, branch="ci/one-rules")):
            _, log = self.taken(other, trials="5")
            self.assertIn("Run 5 doesn't count: no push to a ci/ branch started it.", log)


if __name__ == "__main__":
    unittest.main()
