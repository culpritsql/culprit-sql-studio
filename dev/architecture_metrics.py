#!/usr/bin/env python3
"""Measure the architecture from source, optional locked Cargo receipts and a comparison atlas."""

import argparse
from collections import Counter, defaultdict
from itertools import chain
import json
from pathlib import Path
import runpy
import subprocess
import sys

from boundary_rust import RustSources, mask_tokens, without_doc_attributes
from boundary_typescript import TypeScriptSource
from dependency_atlas import measured_snapshot, measured_totals, read_atlas, refresh_atlas
from dependency_page import PAGE, ROOT, Workspace, dependency_graph, render


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def revision(name):
    return git("rev-parse", "--verify", "--end-of-options", f"{name}^{{commit}}")


def changed_files(commit):
    sha = revision(commit)
    paths = git("diff", "--name-only", "-z", "--no-renames", sha + "^", sha)
    files = sorted(filter(None, paths.split("\0")))
    return {"revision": sha, "file_count": len(files), "files": files}


def workspace_counts(graph):
    required = sum(len(package.required) for package in graph.values())
    optional = sum(len(package.optional) for package in graph.values())
    return {
        "packages": len(graph),
        "normal_or_build_pairs": required + optional,
        "optional_only_pairs": optional,
    }


def possible_rebuilds(graph, package):
    """Include optional and platform-specific consumers regardless of active Cargo features."""
    if package not in graph:
        raise ValueError(f"unknown workspace member {package}")
    consumers = defaultdict(set)
    for name, spec in graph.items():
        for owner in spec.required | spec.optional:
            consumers[owner].add(name)
    pending = {package}
    reached = set()
    while pending:
        owner = pending.pop()
        reached.add(owner)
        pending.update(consumers[owner] - reached)
    return reached


def rust_sources(root, graph):
    """Follow Cargo targets with the boundary checker's cfg and module selection."""
    rust = RustSources(root, strict=True)
    for name, package in graph.items():
        if package.manifest.is_relative_to("crates/engines"):
            continue
        crate = root / package.manifest.parent
        rust.load_crate(crate)
        files = {module.path for (owner, _), modules in rust.target_modules.items()
                 if owner == crate for module in modules}
        for path in sorted(files):
            area = "production"
            if path.is_relative_to(crate / "examples"):
                area = "examples"
            elif path.is_relative_to(crate / "tests"):
                area = "fixture_support"
            yield area, name, path, without_doc_attributes(rust.read(path).code)


def browser_sources(root, typescript_files):
    for directory in (root / "app/src", *sorted((root / "packages").glob("*/src"))):
        for path in typescript_files(directory):
            if {"gen", "test"} & set(path.relative_to(directory).parts):
                continue
            name = directory.parent.name
            yield "typescript", name, path, TypeScriptSource(path.read_text(encoding="utf-8")).without_comments


def source_inventory(root, sources, pattern, include_paths):
    def counts():
        return {"scanned": 0, "files_with_matches": 0, "occurrences": 0, "files_by_spelling": Counter()}

    by_area = defaultdict(lambda: defaultdict(counts))
    for area, name, path, code in sources:
        totals = by_area[area][name]
        totals["scanned"] += 1
        if area == "production":
            syntax = mask_tokens(code, literals=True)
            lines = sum(bool(line.strip()) for line in syntax.splitlines())
            totals["code_lines"] = totals.get("code_lines", 0) + lines
            if include_paths:
                totals.setdefault("code_lines_by_path", {})[path.relative_to(root).as_posix()] = lines
        hits = Counter(match[0].casefold() for match in pattern.finditer(code))
        if hits:
            totals["files_with_matches"] += 1
            totals["occurrences"] += hits.total()
            totals["files_by_spelling"].update(hits.keys())
            if include_paths:
                totals.setdefault("matched_paths", {})[path.relative_to(root).as_posix()] = hits
    return by_area


def cargo_artifacts(path):
    """Count compiler targets independently of scheduling order and repeated package names."""
    targets = Counter()
    rebuilt = set()
    finished = False
    with path.open(encoding="utf-8") as lines:
        for index, line in enumerate(lines, start=1):
            event = json.loads(line)
            if finished:
                raise ValueError(f"{path}:{index} contains more than one Cargo run")
            if event["reason"] == "build-finished":
                if event["success"] is not True:
                    raise ValueError(f"{path} records a failed build")
                finished = True
            elif event["reason"] == "compiler-artifact":
                key = {key: event[key] for key in ("package_id", "manifest_path", "target", "profile", "features")}
                if type(event["fresh"]) is not bool:
                    raise ValueError(f"{path}:{index} contains invalid Cargo freshness evidence")
                key["features"] = sorted(key["features"])
                targets[json.dumps(key, sort_keys=True)] += 1
                if not event["fresh"]:
                    rebuilt.add(Path(event["manifest_path"]))
    if not finished or not targets:
        raise ValueError(f"{path} lacks a complete Cargo build with compiler artifacts")
    return targets, rebuilt


def rebuild_measurement(graph, package, baseline, edited):
    expected = possible_rebuilds(graph, package)
    targets, cold = cargo_artifacts(baseline)
    if cold:
        raise ValueError("the baseline still rebuilt packages, run the unchanged check again")
    after, changed = cargo_artifacts(edited)
    if after != targets:
        raise ValueError("the two checks selected different packages, targets, profiles or features")
    # Receipts may come from another checkout. Anchor every package to its edited owner.
    manifest = graph[package].manifest
    roots = [path.parents[len(manifest.parts) - 1] for path in changed
             if path.parts[-len(manifest.parts):] == manifest.parts]
    if len(roots) != 1:
        raise ValueError(f"the edited check did not rebuild one copy of {package}")
    workspace = {roots[0] / spec.manifest: name for name, spec in graph.items()}
    if unexpected := changed - workspace.keys():
        raise ValueError(f"unexpected rebuilt dependencies {sorted(unexpected)}")
    rebuilt = {workspace[path] for path in changed}
    if extra := rebuilt - expected:
        raise ValueError(f"rebuild escaped the reverse dependency graph: {sorted(extra)}")
    return {
        "edited_package": package,
        "compiler_artifacts_per_run": targets.total(),
        "baseline_rebuilds": 0,
        "rebuilt_packages": sorted(rebuilt),
        "possible_consumers_including_optional_targets": sorted(expected - {package}),
    }


def metadata_measurement(args, graph):
    sha = revision(args.metadata_revision)
    if git("diff", "--name-only", sha, "--", "Cargo.lock", "Cargo.toml", ":(glob)**/Cargo.toml"):
        raise ValueError("workspace manifests or the lockfile differ from the metadata revision")
    template = args.atlas_template.read_text(encoding="utf-8") if args.atlas_template else None
    baseline = read_atlas(template)["staging"]["nodes"] if template is not None else ()
    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    snapshot = measured_snapshot(metadata, sha, graph, baseline=baseline)
    if template is not None:
        refreshed = refresh_atlas(template, snapshot)
        if args.atlas_output:
            if args.atlas_output.resolve() in (args.atlas_template.resolve(), args.metadata.resolve()):
                raise ValueError("choose a separate preview path for --atlas-output")
            args.atlas_output.write_text(refreshed, encoding="utf-8")
        elif refreshed != template:
            raise ValueError("dependency atlas differs from the measured revision")
    return measured_totals(snapshot)


def report(args):
    graph = dependency_graph(Workspace(ROOT))
    if (ROOT / PAGE).read_text(encoding="utf-8") != render(ROOT):
        raise ValueError(f"{PAGE} is stale, regenerate with dev/dependency_page.py")
    boundaries = runpy.run_path(str(ROOT / "dev/check-boundaries.py"))
    sources = chain(rust_sources(ROOT, graph), browser_sources(ROOT, boundaries["legacy_typescript_files"]))
    result = {
        "source_revision": revision("HEAD"),
        "tracked_changes": bool(git("status", "--porcelain", "--untracked-files=no")),
        "workspace": workspace_counts(graph),
        "outside_engine_directories": source_inventory(
            ROOT, sources, boundaries["NATIVE_ENGINE_OR_PRODUCT"], args.include_paths
        ),
    }
    for kind in ("read_probe", "store_probe"):
        if commit := getattr(args, kind):
            result[kind] = changed_files(commit)
    if args.rebuild:
        package, baseline, edited = args.rebuild
        result["rebuild"] = rebuild_measurement(graph, package, Path(baseline), Path(edited))
    if args.metadata:
        result["cargo_metadata"] = metadata_measurement(args, graph)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include-paths", action="store_true", help="list files matching engine names")
    parser.add_argument("--read-probe", help="revision adding one read")
    parser.add_argument("--store-probe", help="revision adding one store")
    parser.add_argument("--rebuild", nargs=3, metavar=("PACKAGE", "WARM.jsonl", "EDITED.jsonl"))
    parser.add_argument("--metadata", type=Path, help="locked all-features Cargo metadata JSON")
    parser.add_argument("--metadata-revision", help="revision used to produce Cargo metadata (default HEAD)")
    parser.add_argument("--atlas-template", type=Path, help="verify this atlas or use it to create a fresh preview")
    parser.add_argument("--atlas-output", type=Path, help="write a refreshed comparison to a separate file")
    args = parser.parse_args()
    if args.atlas_output and not args.atlas_template:
        parser.error("--atlas-output requires --atlas-template")
    if (args.atlas_template or args.metadata_revision) and not args.metadata:
        parser.error("--atlas-template and --metadata-revision require --metadata")
    args.metadata_revision = args.metadata_revision or "HEAD"
    try:
        print(json.dumps(report(args), indent=2, sort_keys=True))
    except (OSError, KeyError, RuntimeError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"architecture measurements failed ({error})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
