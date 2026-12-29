"""Type-check external owner-walk fixtures against the exact artifacts checked by Cargo."""

import argparse
import json
import re
import runpy
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import sys

FIXTURES = Path(__file__).with_name("fixtures")
LIBRARIES = ("culprit_model", "serde", "serde_json")
CASES = {
    "unsupported_field": ("E0277", "Unsupported"),
    "omitted_variant": ("E0004", "AdditionalFormat"),
    "recursive": None,
    "json_projection": ("E0277", "Value"),
    "hand_projection": ("E0277", "ProjectedReply"),
}


def compile_fixture(source, arguments):
    with TemporaryDirectory() as output:
        return subprocess.run(
            ["rustc", "--edition=2024", "--emit=metadata", "--error-format=json",
             "--out-dir", output, *arguments, str(source)],
            text=True, capture_output=True, check=False,
        )


def check_diagnostics(source, result, expected):
    if expected is None:
        if result.returncode:
            raise SystemExit(result.stderr)
        return

    code, subject = expected
    marked = [number for number, line in enumerate(source.read_text().splitlines(), 1)
              if line.endswith("//~ ERROR")]
    diagnostics = [json.loads(line) for line in result.stderr.splitlines() if line.startswith("{")]
    errors = [d for d in diagnostics if d["level"] == "error" and d.get("code")]
    found = sorted(span["line_start"] for error in errors for span in error["spans"]
                   if span["is_primary"] and Path(span["file_name"]) == source)
    if (not result.returncode or not marked or found != marked
            or any(error["code"]["code"] != code or subject not in error["message"] for error in errors)):
        rendered = "".join(d.get("rendered") or "" for d in diagnostics)
        raise SystemExit(f"{source.name}: expected {expected} on lines {marked}, found {found}\n"
                         f"{rendered or result.stderr}")


def audit_manual_walks():
    # The compiler checks derived fields. This source audit inventories the deliberate exceptions.
    root = Path(__file__).resolve().parents[4]
    sys.path.insert(0, str(root / "dev"))
    from boundary_rust import RustSources, production_source

    boundary = runpy.run_path(root / "dev/check-boundaries.py")
    boundary["verify_engine_owner_implementations"](root, RustSources(root))
    for path in sorted((root / "crates").rglob("*.rs")):
        source = path.read_text()
        if "engine_owners(ignore" not in source:
            continue
        production = production_source(source)
        relative = path.relative_to(root)
        for match in re.finditer(r'#\[engine_owners\(ignore = "([^"]+)"\)\]', production):
            line = production.count("\n", 0, match.start()) + 1
            print(f"{relative}:{line}: {match[1]}")


def compiler_arguments(artifact_log):
    artifacts = {}
    directories = set()
    for line in artifact_log.read_text().splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event["reason"] != "compiler-artifact":
            continue
        name = event["target"]["name"]
        paths = [Path(filename).resolve() for filename in event["filenames"]]
        directories.update(path.parent for path in paths)
        # Cargo compiles a library once more, to an .rlib, for build scripts and procedural macros.
        checked = [path.suffix for path in paths] == [".rmeta"] and not event["profile"]["test"]
        if name in LIBRARIES and checked:
            artifacts[name] = paths[0]
    missing = set(LIBRARIES) - artifacts.keys()
    if missing:
        raise SystemExit(f"missing Cargo artifacts: {sorted(missing)}")
    dependencies = [arg for path in sorted(directories) for arg in ("-L", f"dependency={path}")]
    externs = [arg for name in LIBRARIES for arg in ("--extern", f"{name}={artifacts[name]}")]
    return dependencies + externs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, help="JSON messages from cargo clippy or cargo check with culprit-model")
    arguments = compiler_arguments(parser.parse_args().artifacts)
    for name, expected in CASES.items():
        source = FIXTURES / f"{name}.rs"
        check_diagnostics(source, compile_fixture(source, arguments), expected)
        print(f"{name}: passed")
    audit_manual_walks()


if __name__ == "__main__":
    main()
