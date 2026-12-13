"""Type-check external owner-walk fixtures against the exact artifacts built by Cargo."""

import argparse
import json
import re
import runpy
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import sys

FIXTURES = Path(__file__).with_name("fixtures")
MODEL_CASES = {
    "unsupported_field": ("E0277", "Unsupported"),
    "omitted_variant": ("E0004", "AdditionalFormat"),
    "recursive": None,
}
CORE_CASES = {
    "json_projection": ("E0277", "Value"),
    "hand_projection": ("E0277", "ProjectedReply"),
}


def check(cases, externs, dependencies):
    for name, expected in cases.items():
        source = FIXTURES / f"{name}.rs"
        if not source.is_file():
            raise SystemExit(f"missing compiler fixture {source}")
        with TemporaryDirectory() as output:
            result = subprocess.run(
                ["rustc", "--edition=2024", "--emit=metadata", "--error-format=json",
                 "--out-dir", output, *dependencies,
                 *externs, str(source)],
                text=True, capture_output=True, check=False,
            )
        errors = [json.loads(line) for line in result.stderr.splitlines() if line.startswith("{")]
        if expected is None:
            if result.returncode:
                raise SystemExit(result.stderr)
        elif not result.returncode or not any(
            error.get("code") and error["code"]["code"] == expected[0] and expected[1] in error["message"]
            for error in errors
        ):
            raise SystemExit(f"{name}: expected {expected}\n{result.stderr}")
        if name == "unsupported_field":
            spans = (span for error in errors if (error.get("code") or {}).get("code") == expected[0]
                     for span in error["spans"] if span["is_primary"])
            if not any("hidden:" in line["text"] for span in spans for line in span["text"]):
                raise SystemExit(f"{name}: expected the primary diagnostic on the hidden field\n{result.stderr}")
        print(f"{name}: passed")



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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, help="output of cargo build --message-format=json --locked")
    parser.add_argument("--core", action="store_true", help="also check cutover cases against culprit-core")
    args = parser.parse_args()
    artifacts = {}
    directories = set()
    for line in args.artifacts.read_text().splitlines():
        if line.startswith("{"):
            event = json.loads(line)
            if event["reason"] == "compiler-artifact":
                for filename in event["filenames"]:
                    directory = Path(filename).parent.resolve()
                    directories.add(directory)
                    name = event["target"]["name"]
                    if filename.endswith(".rlib") and (
                        Path(filename).name == f"lib{name}.rlib" or name in {"serde", "serde_json"}
                    ):
                        artifacts[name] = Path(filename).resolve()
    dependencies = [arg for path in sorted(directories) for arg in ("-L", f"dependency={path}")]
    def externs(*names):
        return [arg for name in names for arg in ("--extern", f"{name}={artifacts[name]}")]

    check(MODEL_CASES, externs("culprit_model"), dependencies)
    if args.core:
        check(CORE_CASES, externs("culprit_model", "serde", "serde_json"), dependencies)
        audit_manual_walks()


if __name__ == "__main__":
    main()
