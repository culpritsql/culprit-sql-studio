#!/usr/bin/env python3
"""Add a small engine to a scratch copy, and fail when shared files need more than the edits listed here.

    python3 -B dev/new_engine_trial.py <scratch folder> [--offline] [--steps]

The copy and its build stay in the scratch folder, so a second run only rebuilds Culprit's packages. The engine's own
files are in `new_engine_trial/`, at the paths they get in the copy. Its test takes a scan through the registry to a
report and to a shared copy, so what the trial adds is an engine that works and not only one that compiles.

`--steps` then leaves out one edit after the other, and at last all of them. The engine's own test doesn't count there:
one of the checks that every change goes through has to notice.
"""

import argparse
from collections import Counter
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import NamedTuple

from shared_check_trial import ROOT, copy_checkout

ENGINE = ROOT / "dev/new_engine_trial"
# It speaks SQLite's SQL. No engine may depend on another one, so it gets a copy of these files under its own name.
POLICIES = "crates/engines/{}/portable/src"
POLICY_FILES = ("advice_fragments.rs", "brief_rules.rs", "dialect.rs", "plan/redaction.rs", "profile.rs", "query_log.rs")
NAMES = {'id: "sqlite"': 'id: "seventh"', ' label: "SQLite"': ' label: "Seventh"', 'debug_name: "Sqlite"': 'debug_name: "Seventh"'}
# What a new engine may cost in shared files. A number here only goes down.
TARGET = {"enum variant": 2, "dispatch arm": 1, "Core registry line": 1, "Workspace registration": 1,
          "roster row": 1, "module line": 3, "dependency line": 2, "feature line": 2}


class Edit(NamedTuple):
    kind: str
    path: str
    after: str  # The one place in the file that the line goes behind.
    added: str


EDITS = (
    Edit("enum variant", "crates/culprit-core/src/facts/mod.rs", "    Sqlite(SqliteFact),\n",
         "    Seventh(culprit_seventh_knowledge::facts::SeventhFact),\n"),
    Edit("enum variant", "crates/culprit-core/src/facts/mod.rs", "    Sqlite(Discriminant<SqliteFact>),\n",
         "    Seventh(Discriminant<culprit_seventh_knowledge::facts::SeventhFact>),\n"),
    Edit("dispatch arm", "crates/culprit-core/src/facts/ask.rs",
         "(every, $($ask:tt)+) => { ask!(@ [Mssql Postgres Mysql Yugabyte Clickhouse Sqlite", " Seventh"),
    Edit("Core registry line", "crates/culprit-core/src/engines/native/registry.rs",
         "    Registration { spec: &clickhouse::ClickHouse, policy: &clickhouse::ANALYSIS_POLICY },\n",
         "    Registration { spec: &crate::engines::seventh::Seventh, policy: &crate::engines::seventh::ANALYSIS_POLICY },\n"),
    Edit("Workspace registration", "crates/culprit-workspace/src/registry.rs",
         "    (engine_ids::SQLITE, culprit_sqlite_provider::sources::ALL, sqlite_registration),\n",
         '    #[cfg(feature = "seventh")]\n'
         "    (culprit_seventh_provider::ID, culprit_seventh_provider::SOURCES, seventh::registration),\n"),
    Edit("roster row", "crates/culprit-portable-roster/engines.toml", 'products = ["clickhouse"]\n', """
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
"""),
    Edit("module line", "crates/culprit-core/src/facts/mod.rs", "\npub mod sqlite;\n", "mod seventh;\n"),
    Edit("module line", "crates/culprit-core/src/engines/mod.rs", "\nmod postgres_family;\n", "mod seventh;\n"),
    Edit("module line", "crates/culprit-workspace/src/registry.rs", "\nmod sqlite;\n",
         '#[cfg(feature = "seventh")]\nmod seventh;\n'),
    Edit("dependency line", "crates/culprit-core/Cargo.toml", "\n[dependencies]\n",
         'culprit-seventh-knowledge = { path = "../engines/seventh/knowledge" }\n'),
    Edit("dependency line", "crates/culprit-workspace/Cargo.toml", "\n[dependencies]\n",
         'culprit-seventh-provider = { path = "../engines/seventh/provider", optional = true }\n'),
    Edit("feature line", "crates/culprit-workspace/Cargo.toml", '\nsqlite = ["dep:culprit-sqlite-provider"]\n',
         'seventh = ["dep:culprit-seventh-provider"]\n'),
    Edit("feature line", "crates/culprit-workspace/Cargo.toml",
         '\ndefault = ["mssql", "postgres", "yugabyte", "mysql", "sqlite", "clickhouse",', ' "seventh",'),
)


def over_target(edits):
    return [f"{count} edits of the kind '{kind}', and the target is {TARGET.get(kind, 0)}"
            for kind, count in Counter(edit.kind for edit in edits).items() if count > TARGET.get(kind, 0)]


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


def apply(tree, edits):
    """Every file that the trial touches, with these edits. A file that stays the same isn't written again."""
    for name in dict.fromkeys(edit.path for edit in EDITS):
        text = (ROOT / name).read_text(encoding="utf-8")
        for edit in edits:
            if edit.path == name:
                if text.count(edit.after) != 1:
                    sys.exit(f"{name} should have one {edit.after.strip()!r}: move this edit in {Path(__file__).name}")
                text = text.replace(edit.after, edit.after + edit.added)
        if (tree / name).read_text(encoding="utf-8") != text:
            (tree / name).write_text(text, encoding="utf-8")
    for generator in ("engine-roster.py", "dependency_page.py"):
        subprocess.run([sys.executable, "-B", f"dev/{generator}", "--write"], cwd=tree, check=True, capture_output=True)


def unnoticed(tree, offline, environment):
    """The edits that can be left out without any of CI's checks failing."""
    checks = {"Clippy": ["cargo", "clippy", *offline, "-p", "culprit-core", "-p", "culprit-workspace",
                         "-p", "culprit-seventh-*", "--lib", "--", "-D", "warnings"],
              "boundaries": [sys.executable, "-B", "dev/check-boundaries.py"],
              "registry tests": ["cargo", "test", *offline, "-p", "culprit-workspace", "--lib", "registry::tests::"]}
    silent = []
    without = [("nothing", ())] + [(f"{edit.kind} in {edit.path}", (edit,)) for edit in EDITS] + [("every edit", EDITS)]
    for left_out, edits in without:
        apply(tree, [edit for edit in EDITS if edit not in edits])
        noticed = None
        for name, command in checks.items():
            done = subprocess.run(command, cwd=tree, env=environment, capture_output=True, text=True)
            if done.returncode:
                output = done.stderr + done.stdout
                reasons = [line.strip() for line in output.splitlines()
                           if line.startswith("error") or "seventh" in line and "warning" not in line]
                noticed = f"{name}: {reasons[0] if reasons else output[-200:]}"
                break
        print(f"  without {left_out}: {noticed or 'nothing fails'}", flush=True)
        if edits and not noticed:
            silent.append(left_out)
        elif noticed and not edits:
            sys.exit(f"The whole engine should pass these checks:\n{output[-3000:]}")
    return silent


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--offline", action="store_true", help="use only the packages that Cargo already has")
    parser.add_argument("--steps", action="store_true", help="also leave out one edit after the other")
    options = parser.parse_args()
    if problems := over_target(EDITS):
        sys.exit("\n".join(problems))
    tree = options.scratch.resolve() / "tree"
    shutil.rmtree(tree, ignore_errors=True)
    copy_checkout(ROOT, tree)
    shutil.copytree(ENGINE, tree, dirs_exist_ok=True)
    copy_policies(tree)
    apply(tree, EDITS)
    # The lock file gains the engine's packages, so this can't be a locked build.
    offline = ["--offline"] if options.offline else []
    environment = {**os.environ, "CARGO_TARGET_DIR": str(tree.with_name("target"))}
    done = subprocess.run(["cargo", "test", *offline, "-p", "culprit-workspace", "--lib", "registry::seventh::"],
                          cwd=tree, stdout=subprocess.PIPE, text=True, env=environment)
    print(done.stdout)
    if done.returncode or "registry::seventh::" not in done.stdout:
        sys.exit("A new engine needs more than the edits listed here, or its scan no longer becomes a report. Give the"
                 " shared code a default for engines it doesn't know, or move the answer to the engine's own files.")
    print(", ".join(f"{count} {kind}" for kind, count in Counter(edit.kind for edit in EDITS).items()))
    if options.steps and (silent := unnoticed(tree, offline, environment)):
        sys.exit("Nothing notices when these are forgotten: " + ", ".join(silent))


if __name__ == "__main__":
    main()
