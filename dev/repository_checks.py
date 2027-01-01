#!/usr/bin/env python3
"""Run every Python test and every check of the repository side by side, and name each one that fails.

    python3 -B dev/repository_checks.py                       # all of them, as guards.yml does
    python3 -B dev/repository_checks.py budgets test_catalog  # only those with one of these texts in their name

It finds the tests itself: every class of every test_*.py that Git would commit gets a process of its own. So a new
file needs no line anywhere, and a class that another file imports still runs only once.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, contextmanager, suppress
import importlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from signature_probes import run_child

ROOT = Path(__file__).resolve().parent.parent
PYTHON = (sys.executable, "-B")
LONGEST = 900  # In seconds. Then the job still has time to say what hangs.
SCRATCH = "SCRATCH"  # Stands for a folder outside the checkout.
# This test compiles Core. So it starts before all others, or the rest of the machine would wait for it at the end.
FIRST = "test_signature_probes.SignatureProbeTests"
# The slowest come first here too.
CHECKS = {
    "forgotten steps of a new SQL Server read":
        (*PYTHON, "dev/shared_check_trial.py", SCRATCH, "--of", "captured_read_trial"),
    "forgotten steps of a new SQLite read":
        (*PYTHON, "dev/shared_check_trial.py", SCRATCH, "--of", "captured_read_trial/sqlite"),
    "forgotten steps of a new incident for one engine":
        (*PYTHON, "dev/shared_check_trial.py", SCRATCH, "--of", "new_incident_trial/one_engine"),
    "forgotten steps of a new incident for all engines":
        (*PYTHON, "dev/shared_check_trial.py", SCRATCH, "--of", "new_incident_trial/all_engines"),
    "package boundaries": (*PYTHON, "dev/check-boundaries.py"),
    "forgotten steps of a new shared check": (*PYTHON, "dev/shared_check_trial.py", SCRATCH),
    "code format": ("cargo", "fmt", "--all", "--check"),
    "tables of reads": (*PYTHON, "dev/declared_reads.py"),
    "budgets only go down": (*PYTHON, "dev/budgets.py"),
    "every test runs in some job": (*PYTHON, "dev/gated_tests.py"),
    "warehouse reads": (*PYTHON, "dev/warehouse-read-boundary.py", "--self-test"),
    "dependency page": (*PYTHON, "dev/dependency_page.py", "--check"),
    "fresh translations": (*PYTHON, "dev/catalog.py", "stale", "--check"),
    "catalog ownership": (*PYTHON, "dev/catalog.py", "ownership", "--check"),
}


def test_files(root):
    listed = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "test_*.py", "*/test_*.py"],
                            cwd=root, check=True, capture_output=True, encoding="utf-8").stdout
    return [root / name for name in sorted(listed.splitlines()) if (root / name).is_file()]


def tests(root):
    """The command for each test class, by its name. A file that can't be loaded runs whole, so that it says why."""
    found, path = {}, list(sys.path)
    for file in test_files(root):
        folder, module = file.parent.relative_to(root).as_posix(), file.stem
        discover = (*PYTHON, "-m", "unittest", "discover", "-s", folder, "-p", file.name)
        sys.path[:0] = [str(file.parent), str(root)]  # Where discovery looks too.
        try:
            suites = [list(suite) for suite in unittest.TestLoader().loadTestsFromModule(importlib.import_module(module))]
        except Exception:
            found[f"{folder}/{module}"] = discover
            continue
        finally:
            sys.path[:] = path
        for name in (type(suite[0]).__qualname__ for suite in suites if suite and type(suite[0]).__module__ == module):
            found[f"{folder}/{module}.{name}"] = (*discover, "-k", f"{module}.{name}.*")
    return found


@contextmanager
def scratch_folder():
    """A folder for everything that the checks write. A run that is killed can't delete its own, so the next one does."""
    with suppress(ImportError):  # Windows has no such lock.
        import fcntl
        for lock in Path(tempfile.gettempdir()).glob("culprit-checks-*/in-use"):
            with suppress(OSError), lock.open() as free:
                fcntl.flock(free, fcntl.LOCK_EX | fcntl.LOCK_NB)
                shutil.rmtree(lock.parent, ignore_errors=True)
    with tempfile.TemporaryDirectory(prefix="culprit-checks-") as scratch, Path(scratch, "starts").open("w") as held:
        with suppress(ImportError):
            import fcntl
            fcntl.flock(held, fcntl.LOCK_EX)
            Path(scratch, "starts").rename(Path(scratch, "in-use"))  # Before that, no other run can find it.
        yield scratch


def run(command, root, scratch):
    started = time.monotonic()
    try:
        done = run_child([scratch if word == SCRATCH else word for word in command], cwd=root, timeout=LONGEST,
                         env=os.environ | {"TMPDIR": scratch})
    except TimeoutError as late:
        return 1, LONGEST, str(late)
    return done.returncode, time.monotonic() - started, done.stdout + done.stderr


def run_all(commands, root, at_once):
    """Print each result as it comes. What failed is printed again at the end, where people look first."""
    failed = {}
    with scratch_folder() as scratch, ThreadPoolExecutor(at_once) as pool, ExitStack() as stop:
        stop.callback(pool.shutdown, cancel_futures=True)  # After Ctrl-C, start nothing more.
        started = {pool.submit(run, command, root, scratch): name for name, command in commands.items()}
        for done in as_completed(started):
            name, (status, seconds, output) = started[done], done.result()
            print(f"{'FAILED' if status else 'ok':6} {seconds:4.0f} s  {name}", flush=True)
            if status:
                failed[name] = output
            elif name in CHECKS:
                print(output, end="", flush=True)
    for name, output in failed.items():
        print(f"\n=== {name}\n{output}")
    print(f"\n{len(failed)} of {len(commands)} failed: {', '.join(failed)}" if failed else f"\nAll {len(commands)} passed.")
    return bool(failed)


def main(arguments=None, root=ROOT, checks=CHECKS):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("only", nargs="*", help="run only what has one of these texts in its name")
    parser.add_argument("--at-once", type=int, default=os.cpu_count(), help="how many run at a time (default: one for each core)")
    parser.add_argument("--list", action="store_true", help="print the names and run nothing")
    options = parser.parse_args(arguments)
    found = {**checks, **tests(root)}
    commands = {name: found[name] for name in sorted(found, key=lambda name: FIRST not in name)
                if not options.only or any(text in name for text in options.only)}
    if not commands:
        parser.error("nothing has such a name")
    if options.list:
        print(*commands, sep="\n")
        return False
    return run_all(commands, root, options.at_once)


if __name__ == "__main__":
    sys.exit(main())
