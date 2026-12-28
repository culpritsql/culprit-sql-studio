#!/usr/bin/env python3
"""Add a small engine to a scratch copy with a single registration in engines.toml.

    python3 -B dev/new_engine_trial.py <scratch folder> [--offline] [--steps]

The copy and its build stay in the scratch folder, so a second run only rebuilds Culprit's packages. The engine's own
files are in `new_engine_trial/`, at the paths they get in the copy. Its test takes a scan through the registry to a
report and to a shared copy. Only the test consumer and the binding can see the application unions.

With `--steps` also run the normal repository checks, then prove they reject a missing registration.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

from shared_check_trial import ROOT, copy_checkout

ENGINE = ROOT / "dev/new_engine_trial"
# It speaks SQLite's SQL. No engine may depend on another one, so it gets a copy of these files under its own name.
POLICIES = "crates/engines/{}/portable/src"
POLICY_FILES = ("advice_fragments.rs", "brief_rules.rs", "dialect.rs", "plan/redaction.rs", "profile.rs", "query_log.rs")
NAMES = {'id: "sqlite"': 'id: "seventh"', ' label: "SQLite"': ' label: "Seventh"', 'debug_name: "Sqlite"': 'debug_name: "Seventh"'}
ROSTER = Path("crates/culprit-portable-roster/engines.toml")
REGISTRATION = """
[[engines]]
package = "culprit-seventh-portable"
path = "crates/engines/seventh/portable"
tag = "seventh"
plan_codecs = []
deadlock_codecs = []
event_formats = []
presentation_rank = 6
comparison_rank = 6
sql_syntax = "sqlite"
products = ["seventh"]
host = true

[engines.knowledge]
package = "culprit-seventh-knowledge"
fact = "facts::SeventhFact"
over = []
answers = []
"""


def copy_policies(tree):
    for name in POLICY_FILES:
        text = (ROOT / POLICIES.format("sqlite") / name).read_text(encoding="utf-8")
        for old, new in NAMES.items():
            if name == "profile.rs" and text.count(old) != 1:
                sys.exit(f"SQLite's profile should have one {old!r}: change NAMES in {Path(__file__).name}")
            text = text.replace(old, new)
        copy = tree / POLICIES.format("seventh") / name
        copy.parent.mkdir(exist_ok=True)
        copy.write_text(text, encoding="utf-8")


def register(tree, *, enabled):
    original = (ROOT / ROSTER).read_text(encoding="utf-8")
    (tree / ROSTER).write_text(original + (REGISTRATION if enabled else ""), encoding="utf-8")
    for generator in ("engine-roster.py", "dependency_page.py"):
        subprocess.run([sys.executable, "-B", f"dev/{generator}", "--write"], cwd=tree, check=True)


def check_registration(tree, offline, environment):
    """Both the positive and negative checks use normal CI entry points."""
    for command in [
        ["cargo", "clippy", *offline, "-p", "culprit-core", "-p", "culprit-workspace", "-p", "culprit-seventh-*",
         "--lib", "--", "-D", "warnings"],
        [sys.executable, "-B", "dev/check-boundaries.py"],
        ["cargo", "test", *offline, "-p", "culprit-workspace", "--lib", "registry::tests::"],
    ]:
        subprocess.run(command, cwd=tree, env=environment, check=True)
    register(tree, enabled=False)
    result = subprocess.run([sys.executable, "-B", "dev/check-boundaries.py", "--source-only"],
                            cwd=tree, env=environment, capture_output=True, text=True)
    if not result.returncode or "culprit-seventh-host" not in result.stderr:
        sys.exit(f"A host without a roster entry must be rejected by the host check.\n{result.stderr[-1000:]}")
    print("Unregistered seventh host rejected.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--offline", action="store_true", help="use only the packages that Cargo already has")
    parser.add_argument("--steps", action="store_true", help="also verify rejection of an unregistered host")
    options = parser.parse_args()
    tree = options.scratch.resolve() / "tree"
    shutil.rmtree(tree, ignore_errors=True)
    copy_checkout(ROOT, tree)
    shutil.copytree(ENGINE, tree, dirs_exist_ok=True)
    copy_policies(tree)
    register(tree, enabled=True)
    # The lock file gains the engine's packages, so this can't be a locked build.
    offline = ["--offline"] if options.offline else []
    environment = {**os.environ, "CARGO_TARGET_DIR": str(tree.with_name("target"))}
    done = subprocess.run(["cargo", "test", *offline, "-p", "culprit-seventh-trial", "--test", "scan"],
                          cwd=tree, stdout=subprocess.PIPE, text=True, env=environment)
    print(done.stdout)
    if done.returncode or "a_scan_of_the_new_engine" not in done.stdout:
        sys.exit("The registered engine must complete a scan through Workspace and share its report.")
    print("1 roster row")
    if options.steps:
        check_registration(tree, offline, environment)


if __name__ == "__main__":
    main()
