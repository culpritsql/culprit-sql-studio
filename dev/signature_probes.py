"""Check that an external Rust call fails at its marked argument for the expected reason."""

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import time_ns


@dataclass(frozen=True)
class Probe:
    name: str
    source: str
    code: str = "E0308"


def dependencies(events, crate, *, checked_since=None, features=None):
    """Use Cargo's normal library artifact, including its feature-resolved dependencies."""
    if not events.is_file():
        raise ValueError(f"missing Cargo artifact log: {events}")
    if checked_since is not None and events.stat().st_mtime_ns < checked_since:
        raise ValueError(f"stale Cargo artifact log: {events}")
    directories, libraries = set(), set()
    completed = False
    for line in events.read_text().splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("reason") == "build-finished":
            completed = event["success"]
        if event.get("reason") != "compiler-artifact":
            continue
        for filename in event["filenames"]:
            path = Path(filename).resolve()
            directories.add(path.parent)
            if event["target"]["name"] == crate and not event["profile"]["test"]:
                if path.suffix in (".rmeta", ".rlib"):
                    if features is not None and (
                        set(event["features"]) != features or event["profile"]["opt_level"] != "0"
                        or not event["profile"]["debug_assertions"] or path.suffix != ".rmeta"
                    ):
                        raise ValueError(f"{crate} artifact is not from the required dev check and features")
                    libraries.add(path)
    if not completed:
        raise ValueError(f"no successful Cargo build in {events}")
    library = {path for path in libraries if path.suffix == ".rmeta"} or libraries
    if len(library) != 1:
        raise ValueError(f"expected one normal {crate} artifact, found {sorted(library)}")
    artifact = library.pop()
    if not artifact.is_file():
        raise ValueError(f"missing {crate} artifact: {artifact}")
    arguments = ["--extern", f"{crate}={artifact}"]
    for path in sorted(directories):
        arguments.extend(("-L", f"dependency={path}"))
    return arguments


def current_check_dependencies(package, crate, features):
    """Check the requested library in this checkout and use only that invocation's log."""
    root = Path(__file__).resolve().parent.parent
    command = ["cargo", "check", "--locked", "-p", package, "--lib", "--profile", "dev", "--message-format=json"]
    with TemporaryDirectory(prefix="culprit-signature-cargo-") as temporary:
        log = Path(temporary) / "artifacts.jsonl"
        started = time_ns()
        with log.open("x", encoding="utf-8") as output:
            result = subprocess.run(command, cwd=root, stdout=output, check=False)
        if result.returncode:
            for line in log.read_text().splitlines():
                event = json.loads(line)
                if event.get("reason") == "compiler-message" and event["message"]["level"] == "error":
                    print(event["message"]["rendered"])
            raise RuntimeError(f"{package}: Cargo check failed with exit {result.returncode}")
        return dependencies(log, crate, checked_since=started, features=features)


def argument_span(source):
    text = source.encode()
    start_marker, end_marker = b"/*arg*/", b"/*end*/"
    if text.count(start_marker) != 1 or text.count(end_marker) != 1:
        raise ValueError("mark exactly one argument with /*arg*/ and /*end*/")
    start = text.index(start_marker) + len(start_marker)
    end = text.index(end_marker)
    argument = text[start:end]
    if not argument.strip():
        raise ValueError("mark a nonempty argument")
    return start + len(argument) - len(argument.lstrip()), start + len(argument.rstrip())


def check(probe, compiler_args=()):
    start, end = argument_span(probe.source)
    with TemporaryDirectory(prefix="culprit-signature-") as temporary:
        path = Path(temporary) / "probe.rs"
        path.write_text(probe.source, encoding="utf-8")
        result = subprocess.run(
            ["rustc", "--crate-type=lib", "--edition=2024", "--emit=metadata", "--error-format=json",
             "--out-dir", temporary, *compiler_args, str(path)],
            text=True, capture_output=True, check=False,
        )
        errors = []
        for line in result.stderr.splitlines():
            item = json.loads(line)
            if item.get("level") != "error" or item["message"].startswith("aborting due to"):
                continue
            errors.append(item)
        if result.returncode and len(errors) == 1:
            error = errors[0]
            if (error.get("code") or {}).get("code") == probe.code and any(
                span["is_primary"] and span["file_name"] == str(path)
                and (span["byte_start"], span["byte_end"]) == (start, end)
                for span in error["spans"]
            ):
                return
        raise AssertionError(f"{probe.name}: expected only {probe.code} at the marked argument\n{result.stderr}")
