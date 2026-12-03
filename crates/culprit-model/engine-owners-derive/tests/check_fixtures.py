"""Type-check external owner-walk fixtures against the exact artifacts built by Cargo."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).with_name("fixtures")
CASES = {
    "unsupported_field": ("E0277", "Unsupported"),
    "omitted_variant": ("E0004", "AdditionalFormat"),
    "recursive": None,
}


def check(crate, artifacts, dependencies):
    for name, expected in CASES.items():
        source = FIXTURES / f"{name}.rs"
        if not source.is_file():
            raise SystemExit(f"missing compiler fixture {source}")
        with TemporaryDirectory() as output:
            result = subprocess.run(
                ["rustc", "--edition=2024", "--emit=metadata", "--error-format=json",
                 "--out-dir", output, *dependencies,
                 "--extern", f"{crate.replace('-', '_')}={artifacts[crate]}", str(source)],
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
        print(f"{name}: passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, help="output of cargo build --message-format=json --locked")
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
                    if filename.endswith(".rlib") and Path(filename).name == f"lib{event['target']['name']}.rlib":
                        artifacts[event["target"]["name"].replace("_", "-")] = Path(filename).resolve()
    dependencies = [arg for path in sorted(directories) for arg in ("-L", f"dependency={path}")]
    check("culprit-model", artifacts, dependencies)


if __name__ == "__main__":
    main()
