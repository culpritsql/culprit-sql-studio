"""Run development commands with the same test-workspace launcher as Rust tests."""
import contextlib
import os
from pathlib import Path
import subprocess
import tempfile


@contextlib.contextmanager
def launcher():
    source = Path(__file__).with_name("test_workspace_runner.rs")
    with tempfile.TemporaryDirectory(prefix="culprit-test-launcher-") as directory:
        directory = Path(directory)
        (directory / "workspace").mkdir(mode=0o700)
        program = directory / ("launcher.exe" if os.name == "nt" else "launcher")
        subprocess.run(["rustc", "--edition", "2024", "-o", str(program), str(source)], check=True)
        yield str(program)
