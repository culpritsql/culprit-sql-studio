#!/usr/bin/env python3
"""Downloads the lists of rules that other runs have tried, so that dev/rule_mutation.py doesn't try them again on main.

    tried_rules.py <folder> <name of the list>

Anybody can open a pull request from a fork, and its run uploads whatever its own code writes. So a list only counts from
- a run of exactly the commit that one of the last merges brought, if its branch was in this repository;
- a run whose number is in TRIALS, if a push to a ci/ branch of this repository started it. That takes write access.
The log names every other one. To fetch the list of another run takes the right `actions: read`, and nothing here writes.
"""
import json
import os
import subprocess
import sys

MERGES = 5  # Each push to main has a run of its own. A few more, because one can fail before it takes anything over.


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def why_not(run, home, merged=None):
    """Why the list of a run doesn't count, or None if it does."""
    # The repository of a fork can be gone.
    if (run["head_repository"] or {}).get("full_name") != home:
        return "its branch isn't in this repository"
    if merged:
        exactly = (run["event"], run["head_sha"]) == ("pull_request", merged)
        return None if exactly else "it didn't run for the commit that was merged"
    trial = run["event"] == "push" and run["head_branch"].startswith("ci/")
    return None if trial else "no push to a ci/ branch started it"


def main(folder, name):
    home = os.environ["GITHUB_REPOSITORY"]
    runs = f"repos/{home}/actions/workflows/guards.yml/runs"
    asked = []
    for parents in output("git", "log", "--first-parent", "--merges", f"-{MERGES}", "--format=%P").splitlines():
        merged = parents.split()[1]
        found = json.loads(output("gh", "api", "--method", "GET", runs, "-f", "event=pull_request", "-f", f"head_sha={merged}"))
        asked += [(run, merged) for run in found["workflow_runs"]]
    for number in os.environ.get("TRIALS", "").split():
        asked.append((json.loads(output("gh", "api", f"repos/{home}/actions/runs/{int(number)}")), None))
    for run, merged in asked:
        number = int(run["id"])
        if why := why_not(run, home, merged):
            print(f"Run {number} doesn't count: {why}.")
            continue
        download = ["gh", "run", "download", str(number), "--repo", home, "--name", name, "--dir", f"{folder}/{number}"]
        # A run that ended early can be without a list.
        print(f"Run {number}: {'its list is here' if subprocess.run(download).returncode == 0 else 'it has no list'}.")


if __name__ == "__main__":
    main(*sys.argv[1:])
