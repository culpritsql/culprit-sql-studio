#!/usr/bin/env python3
"""What the tests exercise: line and function coverage of the backend's tests (LLVM source-based coverage, per crate)
and of the UI's (bun), with the UI files no test loads counted as uncovered, since bun leaves them out.

Needs the llvm-tools rustup component (`rustup component add llvm-tools`). The instrumented build lives in
target/coverage, so the regular build in target/debug stays as it is. Writes target/coverage/rust.lcov,
target/coverage/ui/lcov.info and target/coverage/summary.md, and prints the summary.

    python3 dev/coverage.py            # backend and UI
    python3 dev/coverage.py --ui-only  # just the UI (no Cargo)
"""
import glob
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from boundary_cargo import Workspace
from coverage_summary import render, rust_by_package, ui_by_area
from test_workspace import launcher

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "target", "coverage")
# Test code, generated bindings and dependencies aren't what the tests are meant to cover.
IGNORE = r"(/\.cargo/registry/|/rustc/|/tests/|/tests\.rs$|_tests\.rs$|/examples/)"


def run(cmd, **kw):
    print("$", " ".join(cmd), file=sys.stderr)
    return subprocess.run(cmd, check=True, cwd=kw.pop("cwd", ROOT), **kw)


def rust():
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    host = re.search(r"^host: (.+)$", subprocess.check_output(["rustc", "-vV"], text=True), re.M).group(1)
    tools = os.path.join(sysroot, "lib", "rustlib", host, "bin")
    if not os.path.exists(os.path.join(tools, "llvm-cov")):
        sys.exit("llvm-cov not found: rustup component add llvm-tools")
    raw = os.path.join(OUT, "profraw")
    for f in glob.glob(os.path.join(raw, "*.profraw")):
        os.remove(f)
    os.makedirs(raw, exist_ok=True)
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=OUT,
        RUSTFLAGS="-C instrument-coverage",
        LLVM_PROFILE_FILE=os.path.join(raw, "%p-%m.profraw"),
    )
    with launcher() as isolated:
        test = [isolated, "cargo", "test", "--locked", "--workspace", "--exclude", "culprit-app"]
        run(test, env=env)
        built = subprocess.run(test + ["--no-run", "--message-format=json"], cwd=ROOT, env=env, check=True,
                               capture_output=True, text=True).stdout
    objects = sorted({m["executable"] for m in map(json.loads, built.splitlines())
                      if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]})
    profdata = os.path.join(OUT, "tests.profdata")
    run([os.path.join(tools, "llvm-profdata"), "merge", "-sparse", *glob.glob(os.path.join(raw, "*.profraw")),
         "-o", profdata])
    # Merged: the raw profiles (one per test process) are only disk space now.
    for f in glob.glob(os.path.join(raw, "*.profraw")):
        os.remove(f)
    args = [f"--instr-profile={profdata}", f"--ignore-filename-regex={IGNORE}"]
    for o in objects[1:]:
        args += ["-object", o]
    llvm_cov = os.path.join(tools, "llvm-cov")
    with open(os.path.join(OUT, "rust.lcov"), "w") as f:
        run([llvm_cov, "export", "-format=lcov", *args, objects[0]], stdout=f)
    exported = json.loads(subprocess.check_output([llvm_cov, "export", "-summary-only", *args, objects[0]], cwd=ROOT))
    return rust_by_package(exported["data"][0]["files"], Workspace(Path(ROOT)))


def ui():
    out = Path(OUT) / "ui"
    app = Path(ROOT) / "app"
    out.mkdir(parents=True, exist_ok=True)
    run(["bun", "test", "src", "--coverage", "--coverage-reporter=lcov", f"--coverage-dir={out}"],
        cwd=app, stdout=subprocess.DEVNULL)
    return ui_by_area(app, (out / "lcov.info").read_text(encoding="utf-8"))


def main():
    backend = None if "--ui-only" in sys.argv else rust()
    summary = render(backend, ui())
    (Path(OUT) / "summary.md").write_text(summary, encoding="utf-8")
    print(summary)


if __name__ == "__main__":
    main()
