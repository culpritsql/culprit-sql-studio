#!/usr/bin/env python3
"""Run the check_browser_surface CLI from the repository's browser tooling package."""
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    cli = Path(__file__).resolve().parents[2] / "dev/browser_cli.py"
    os.execv(sys.executable, [sys.executable, "-B", str(cli), "check_browser_surface", *sys.argv[1:]])
