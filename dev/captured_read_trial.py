#!/usr/bin/env python3
"""Add a real SQL Server read to a scratch copy, count its hand edits and find the forgotten steps nobody notices.

    python3 -B dev/captured_read_trial.py <scratch folder>

The read is only captured: no scan, check or report shows it. `captured_read_trial/trial.toml` lists the steps, and
`shared_check_trial.py` says how a trial works. Knowledge's own tests compile the same read.
"""
from shared_check_trial import FAST, ROOT, Addition, main

CAPTURED_READ = Addition("a captured SQL Server read", ROOT / "dev/captured_read_trial", FAST)

if __name__ == "__main__":
    main(CAPTURED_READ, __doc__)
