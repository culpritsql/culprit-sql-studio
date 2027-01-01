#!/usr/bin/env python3
"""Add a small engine to a scratch copy with a single registration in engines.toml, and what the other trials add.

    python3 -B dev/new_engine_trial.py <scratch folder> [--offline]

What Cargo compiled of others stays in `target/guards`, so a second run only builds Culprit's packages. The engine's own
files are in `new_engine_trial/`, at the paths they get in the copy. Its test takes a scan through the registry to a
report and to a shared copy. Only the test consumer and the binding can see the application unions. The findings with a
read of their own are in the copy too, and have to appear in a live scan and from a saved capture.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

from shared_check_trial import BUILT, ROOT, workplace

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


def register(tree):
    original = (ROOT / ROSTER).read_text(encoding="utf-8")
    (tree / ROSTER).write_text(original + REGISTRATION, encoding="utf-8")
    for writer in ("shared_check_trial.py", "engine-roster.py", "dependency_page.py"):
        subprocess.run([sys.executable, "-B", f"dev/{writer}", "--write"], cwd=tree, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--offline", action="store_true", help="use only the packages that Cargo already has")
    options = parser.parse_args()
    options.scratch.mkdir(parents=True, exist_ok=True)
    # The lock file gains the engine's packages, so this can't be a locked build. One short test needs no optimized packages.
    flags = ["--config", 'profile.dev.package."*".opt-level=0', *(["--offline"] if options.offline else [])]
    environment = {**os.environ, "CARGO_TARGET_DIR": str(ROOT / BUILT), "CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0"}
    with workplace(ROOT, options.scratch) as tree:
        shutil.copytree(ENGINE, tree, dirs_exist_ok=True)
        copy_policies(tree)
        register(tree)
        done = subprocess.run(["cargo", "test", *flags, "-p", "culprit-seventh-trial"],
                              cwd=tree, stdout=subprocess.PIPE, text=True, env=environment)
    print(done.stdout)
    if done.returncode or not all(ran in done.stdout for ran in ("a_scan_of_the_new_engine", "a_check_says_the_same")):
        sys.exit("The new engine must complete a scan and share its report, and each new finding must appear live and saved.")
    print("1 roster row")


if __name__ == "__main__":
    main()
