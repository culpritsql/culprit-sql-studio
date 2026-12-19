#!/usr/bin/env python3
"""Stage the public @culpritsql/plan-viewer repository (culpritsql/culprit-plan-viewer) from the monorepo."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil

from .browser_release import ROOT
from .inputs import BrowserInputs
from .staging import prepare_repository, run_stage_command

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
DESCRIPTION = (
    "Interactive React execution plan diagram, structural plan diff, deadlock cycle graph, and Extended Events (.xel) components "
    "for SQL Server, PostgreSQL, MySQL, MariaDB, YugabyteDB, and SQLite."
)
REPOSITORY_URL = "git+https://github.com/culpritsql/culprit-plan-viewer.git"
HOMEPAGE_URL = "https://culpritsql.com"
BUGS_URL = "https://github.com/culpritsql/culprit-plan-viewer/issues"
KEYWORDS = [
    "react",
    "sql",
    "execution-plan",
    "query-plan",
    "explain",
    "explain-analyze",
    "showplan",
    "sqlplan",
    "deadlock",
    "xel",
    "extended-events",
    "plan-viewer",
    "postgres",
    "postgresql",
    "mssql",
    "sql-server",
    "mysql",
    "mariadb",
    "yugabytedb",
    "sqlite",
]
REQUIRED_PKG = {
    "index.js",
    "index.d.ts",
    "styles.css",
    "PlanViewer.js",
    "PlanViewer.d.ts",
    "PlanDiffViewer.js",
    "PlanDiffViewer.d.ts",
    "DeadlockViewer.js",
    "DeadlockViewer.d.ts",
    "build-report.json",
    "THIRD-PARTY-LICENSES.txt",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_public_manifest(source_manifest: dict[str, object]) -> dict[str, object]:
    if source_manifest.get("name") != "@culpritsql/plan-viewer":
        raise RuntimeError(f"unexpected package name: {source_manifest.get('name')}")
    version = source_manifest.get("version")
    if not isinstance(version, str) or not SEMVER_RE.fullmatch(version):
        raise RuntimeError(f"invalid semver in packages/culprit-plan-viewer/package.json: {version!r}")
    return {
        "name": source_manifest["name"],
        "version": version,
        "description": DESCRIPTION,
        "license": source_manifest["license"],
        "type": source_manifest["type"],
        "sideEffects": source_manifest["sideEffects"],
        "files": source_manifest["files"],
        "exports": source_manifest["exports"],
        "dependencies": source_manifest["dependencies"],
        "peerDependencies": source_manifest["peerDependencies"],
        "repository": {
            "type": "git",
            "url": REPOSITORY_URL,
        },
        "homepage": HOMEPAGE_URL,
        "bugs": {
            "url": BUGS_URL,
        },
        "publishConfig": {
            "access": "public",
            "provenance": True,
        },
        "keywords": KEYWORDS,
    }


def sanitize_build_report(report: dict[str, object]) -> dict[str, object]:
    tools = report.get("tools")
    if not isinstance(tools, dict):
        raise RuntimeError("build-report.json is missing tools metadata")
    sanitized = dict(report)
    sanitized["tools"] = {
        "typescript_version": tools["typescript_version"],
        "lucide_react_version": tools["lucide_react_version"],
    }
    encoded = json.dumps(sanitized)
    if "/Users/" in encoded or "/home/" in encoded:
        raise RuntimeError("sanitized build-report.json still contains host path metadata")
    return sanitized


def copy_verified_pkg(package_dir: Path, destination_pkg: Path, modules: tuple[Path, ...]) -> None:
    source_pkg = package_dir / "pkg"
    if source_pkg.is_symlink() or not source_pkg.is_dir():
        raise RuntimeError("packages/culprit-plan-viewer/pkg is missing; run python3 dev/build-plan-viewer.py first")
    required = REQUIRED_PKG | {
        module.with_suffix(suffix).as_posix() for module in modules for suffix in (".js", ".d.ts")
    }
    discovered: dict[str, Path] = {}
    for entry in sorted(source_pkg.rglob("*")):
        if entry.is_symlink():
            raise RuntimeError(f"refusing symlinked plan-viewer artifact: {entry}")
        if entry.is_file():
            rel = entry.relative_to(source_pkg).as_posix()
            is_model = bool(re.fullmatch(r"models/[A-Za-z_][A-Za-z_0-9]*\.d\.ts", rel))
            if rel not in required and not is_model:
                raise RuntimeError(f"unexpected artifact in packages/culprit-plan-viewer/pkg/: {rel}")
            discovered[rel] = entry

    if not required <= discovered.keys():
        missing = sorted(required - discovered.keys())
        raise RuntimeError(f"pkg/ is missing required artifacts: {', '.join(missing)}")

    report = json.loads(discovered["build-report.json"].read_text())
    artifacts = report.get("artifacts", {})
    shipped = {name for name in discovered if name.endswith((".js", ".css"))}
    if set(artifacts) != shipped:
        raise RuntimeError("build-report.json artifact inventory does not match pkg/")
    for name in sorted(shipped):
        raw = discovered[name].read_bytes()
        if artifacts[name].get("bytes") != len(raw) or artifacts[name].get("sha256") != sha256_bytes(raw):
            raise RuntimeError(f"artifact digest mismatch while staging: {name}")

    for rel, src in sorted(discovered.items()):
        target = destination_pkg / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if rel == "build-report.json":
            cleaned = sanitize_build_report(report)
            target.write_text(json.dumps(cleaned, indent=2) + "\n")
        else:
            shutil.copyfile(src, target)


def stage_repository(
    destination: Path,
    *,
    root: Path = ROOT,
    include_pkg: bool = True,
    include_workflows: bool = True,
) -> dict[str, object]:
    inputs = BrowserInputs(root)
    package_dir = inputs.path("viewer", "package")
    template_dir = inputs.path("viewer", "template")
    source_manifest = json.loads((package_dir / "package.json").read_text())
    public_manifest = build_public_manifest(source_manifest)
    version = str(public_manifest["version"])

    modules = inputs.viewer_modules()
    sources = (
        *(Path("src") / module for module in modules),
        "src/styles.css",
        "test/contract.tsx",
        "tsconfig.contract.json",
    )
    prepare_repository(
        destination,
        package_dir=package_dir,
        template_dir=template_dir,
        public_manifest=public_manifest,
        sources=sources,
        include_workflows=include_workflows,
    )
    if include_pkg:
        copy_verified_pkg(package_dir, destination / "pkg", modules)

    return {"destination": str(destination), "version": version, "include_pkg": include_pkg}


def main() -> None:
    run_stage_command(stage_repository, __doc__)


if __name__ == "__main__":
    main()
