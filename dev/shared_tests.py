#!/usr/bin/env python3
"""Compiles test programs once for everything that starts them, so that one push doesn't compile them in every job.

    python3 -B dev/shared_tests.py build FOLDER ARGUMENTS   # what `cargo test ARGUMENTS` compiles; FOLDER gets the list
    python3 -B dev/shared_tests.py pack FOLDER ARGUMENTS    # the same with a small copy of each program, for another job
    python3 -B dev/shared_tests.py run ARGUMENTS            # like `cargo test ARGUMENTS`, with the programs of that folder

`run`, the live scripts and dev/generated_bindings.py find the folder in CULPRIT_TEST_PROGRAMS. Without it they compile.
"""
from functools import partial
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from side_by_side import Group, side_by_side
from telemetry_fixture import EVERY_TARGET, ROOT, SHARED, SHARED_LIST, chooses, selection, test_programs

# It starts first, so that the others run beside it. After it come the largest programs, most of which also take long.
LONGEST = "culprit-native-collector", "lib"


def build(folder, arguments, *, copies):
    if SHARED in os.environ:
        raise RuntimeError(f"{SHARED} names finished programs, so there is nothing to compile")
    folder.mkdir(parents=True, exist_ok=True)
    listed = []
    for (package, target), program in sorted(test_programs(arguments).items()):
        path = program.path
        if copies:
            path = f"{package}-{target}"
            shutil.copy2(program.path, folder / path)
            # What only a debugger reads is most of the file.
            subprocess.run(["strip", folder / path], check=True)
        listed.append((package, target, path, str(program.folder.relative_to(ROOT))))
    (folder / SHARED_LIST).write_text(json.dumps({"arguments": arguments, "programs": listed}, indent=1), encoding="utf-8")
    print(f"{len(listed)} test programs", flush=True)


def rust_libraries():
    """The test program of a macro package loads Rust's own library, and `cargo test` tells it where that is."""
    folder = subprocess.run(["rustc", "--print", "target-libdir"], cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()
    name = "DYLD_FALLBACK_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
    return {name: os.pathsep.join(filter(None, (folder, os.environ.get(name))))}


def start(name, program, options, environment):
    """Starts one program where `cargo test` would start it."""
    environment = {**environment, "CARGO_MANIFEST_DIR": str(program.folder)}
    before = sum(os.times()[2:4]), time.monotonic()  # The processor time of the programs that have ended.
    code = subprocess.run([program.path, *options], cwd=program.folder, env=environment).returncode
    busy, seconds = (after - start for after, start in zip((sum(os.times()[2:4]), time.monotonic()), before))
    print(f"     {name}: {seconds:.0f} s with {busy / max(seconds, .01) / os.cpu_count():.0%} of the processor", flush=True)
    if code:
        raise RuntimeError(f"{name} ended with {code}")


def run(arguments):
    """Starts every chosen program, also after one has failed. Two at once, because many tests wait more than they compute."""
    own, options = arguments, []
    if "--" in arguments:
        own, options = arguments[:arguments.index("--")], arguments[arguments.index("--") + 1:]
    programs, chosen = test_programs(own), selection(own)
    # A job that only gets copies of programs may have no Rust.
    copies = all(Path(program.path).parent == Path(os.environ.get(SHARED, "")).resolve() for program in programs.values())
    environment = {**os.environ, **({} if copies else rust_libraries())}
    # Two that write the same contract need their own folders.
    groups = [
        Group(name, 0, partial(start, name, program, options, {"TS_RS_EXPORT_DIR": str(ROOT / "target/bindings" / name), **environment}))
        for (package, target), program in sorted(programs.items(), key=lambda each: (each[0] != LONGEST, -Path(each[1].path).stat().st_size))
        if chooses(chosen, package) and chosen["targets"] & {target, EVERY_TARGET} and (name := f"{package} {target}")
    ]
    if failed := side_by_side(groups, min(2, len(groups))):
        raise RuntimeError("Failed: " + ", ".join(failed))


def main(arguments):
    match arguments:
        case ["build" | "pack" as task, folder, *selected] if selected:
            build(Path(folder).resolve(), selected, copies=task == "pack")
        case ["run", *selected] if selected:
            run(selected)
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
