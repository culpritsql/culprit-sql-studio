"""Publish the common browser repository layout and dispatch staging commands."""

import argparse
from collections.abc import Callable, Iterable, Sequence
import json
from pathlib import Path
import shutil

from .browser_release import has_meaningful_changes, has_pkg_changes, resolve_staged_release


def prepare_repository(
    destination: Path,
    *,
    package_dir: Path,
    template_dir: Path,
    public_manifest: dict[str, object],
    sources: Iterable[Path | str],
    include_workflows: bool,
) -> None:
    """Copy the declared source files and shared public repository scaffolding."""
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)

    (destination / "package.json").write_text(json.dumps(public_manifest, indent=2) + "\n")
    (destination / ".gitignore").write_text("node_modules/\n*.tgz\n")
    shutil.copyfile(package_dir / "LICENSE", destination / "LICENSE")
    shutil.copyfile(template_dir / "README.md", destination / "README.md")
    shutil.copyfile(template_dir / ".gitattributes", destination / ".gitattributes")

    assets_src = template_dir / "assets"
    if assets_src.is_dir():
        shutil.copytree(assets_src, destination / "assets")

    for relative in sources:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(package_dir / relative, target)

    (destination / "test").mkdir(exist_ok=True)
    smoke_target = destination / "test/smoke.mjs"
    shutil.copyfile(template_dir / "smoke.mjs", smoke_target)
    smoke_target.chmod(0o755)

    if include_workflows:
        workflows_dir = destination / ".github/workflows"
        workflows_dir.mkdir(parents=True, exist_ok=True)
        for workflow_name in ("ci.yml", "publish.yml"):
            shutil.copyfile(template_dir / "workflows" / workflow_name, workflows_dir / workflow_name)


def run_stage_command(
    stage_repository: Callable[..., dict[str, object]],
    description: str | None,
    argv: Sequence[str] | None = None,
) -> None:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("destination", type=Path, help="Directory for staged repo (or left side of comparison)")
    parser.add_argument("--seed-only", action="store_true", help="Omit pkg/ when creating the initial repository seed")
    parser.add_argument("--omit-workflows", action="store_true", help="Omit .github/workflows when syncing via token")
    parser.add_argument("--compare-sync", type=Path, help="Compare staged dir against target checkout (ignores build-report.json)")
    parser.add_argument("--compare-pkg", type=Path, help="Compare staged pkg/ against previous release checkout")
    parser.add_argument("--resolve-release", type=Path, help="Resolve monotonic version against target git repo tags and update staged package.json")
    parser.add_argument("--receipt", type=json.loads, help="Pre-consumer candidate digest and published baseline")
    args = parser.parse_args(argv)
    if args.resolve_release is not None:
        if args.receipt is None:
            parser.error("--resolve-release requires --receipt from the compatibility check")
        print(json.dumps(resolve_staged_release(args.destination, args.resolve_release, args.receipt)))
        return
    if args.compare_sync is not None:
        print(json.dumps(has_meaningful_changes(args.destination, args.compare_sync)))
        return
    if args.compare_pkg is not None:
        print(json.dumps(has_pkg_changes(args.destination, args.compare_pkg)))
        return
    summary = stage_repository(
        args.destination,
        include_pkg=not args.seed_only,
        include_workflows=not args.omit_workflows,
    )
    print(json.dumps(summary, indent=2))
