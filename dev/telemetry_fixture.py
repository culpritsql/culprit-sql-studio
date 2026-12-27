"""Shared compilation and process checks for owned telemetry correctness fixtures."""
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def command(arguments, *, timeout=120, **kwargs):
    result = subprocess.run(arguments, cwd=ROOT, check=False, timeout=timeout, **kwargs)
    if result.returncode and result.stdout:
        print(result.stdout, end="" if isinstance(result.stdout, str) else None)
    result.check_returncode()
    return result


def container_name(kind):
    """On a shared machine CULPRIT_FIXTURE_PREFIX says whose container it is. Without it Docker chooses a name."""
    prefix = os.environ.get("CULPRIT_FIXTURE_PREFIX")
    return ["--name", f"{prefix}-{kind}"] if prefix else []


def remove(container):
    """With its data. The image of a server puts that into a volume, which Docker keeps unless somebody asks for it."""
    command(["docker", "rm", "--force", "--volumes", container], timeout=30, stdout=subprocess.DEVNULL)


def test_binary(package, *, integration=None, features=()):
    selection = ["--test", integration] if integration else ["--lib"]
    if features:
        selection += ["--features", ",".join(features)]
    build = command(["cargo", "test", "--locked", "-p", package, *selection, "--no-run", "--message-format=json"],
                    timeout=1200, text=True, stdout=subprocess.PIPE)
    artifacts = [json.loads(line) for line in build.stdout.splitlines() if line.startswith("{")]
    target = integration or package.replace("-", "_")
    binaries = [item["executable"] for item in artifacts if item.get("reason") == "compiler-artifact"
                and item.get("target", {}).get("name") == target and item.get("executable")]
    if len(binaries) != 1:
        raise RuntimeError(f"Expected one compiled {package} test binary")
    return binaries[0]


def run_test(binary, test, environment):
    result = command([binary, "--ignored", "--exact", test, "--nocapture"], timeout=600, text=True,
                     env={**os.environ, **environment}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="")
    if "1 passed; 0 failed" not in result.stdout:
        raise RuntimeError(f"The intended native correctness test did not execute: {test}")
