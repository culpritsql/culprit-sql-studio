#!/usr/bin/env python3
"""Add a real SQL Server read to a scratch copy, count its hand edits and find the forgotten steps nobody notices.

    python3 -B dev/captured_read_trial.py <scratch folder>          only the guards that need no compiler
    python3 -B dev/captured_read_trial.py <scratch folder> --full   also compile, and run the engine's tests

The read is only captured: no scan, check or report shows it. `captured_read_trial/trial.toml` lists the steps, and
`shared_check_trial.py` says how a trial works.
"""
from shared_check_trial import FAST, PYTHON, ROOT, Addition, main

CAPTURED_READ = Addition("a captured SQL Server read", ROOT / "dev/captured_read_trial", FAST, {
    "compiler": ("cargo", "clippy", "--locked", "-p", "culprit-mssql-portable", "-p", "culprit-mssql", "-p",
                 "culprit-mssql-provider", "-p", "culprit-core", "-p", "culprit-mssql-host", "-p", "culprit-provider-roster", "--lib", "--no-deps", "--",
                 "-D", "warnings"),
    "engine's tests": ("cargo", "test", "--locked", "-p", "culprit-mssql", "-p", "culprit-mssql-provider", "--lib"),
    "type bindings": (*PYTHON, "dev/generated_bindings.py", "--write"),
    "boundaries": (*PYTHON, "dev/check-boundaries.py", "--source-only"),
})

if __name__ == "__main__":
    main(CAPTURED_READ, __doc__)
