#!/usr/bin/env python3
"""Stage the public @culpritsql/plans repository (culpritsql/culprit-plans) from the monorepo source of truth."""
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
    "Portable WebAssembly execution plan parser, comparator, deadlock & Extended Events (.xel) parser, and exporter "
    "for SQL Server, PostgreSQL, MySQL, MariaDB, YugabyteDB, and SQLite."
)
REPOSITORY_URL = "git+https://github.com/culpritsql/culprit-plans.git"
HOMEPAGE_URL = "https://culpritsql.com"
BUGS_URL = "https://github.com/culpritsql/culprit-plans/issues"
KEYWORDS = [
    "sql",
    "execution-plan",
    "query-plan",
    "explain",
    "showplan",
    "sqlplan",
    "deadlock",
    "xel",
    "extended-events",
    "wasm",
    "webassembly",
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
    "build-report.json",
    "THIRD-PARTY-LICENSES.txt",
    "native/culprit_wasm.js",
    "native/culprit_wasm.d.ts",
    "native/culprit_wasm_bg.wasm",
}
ALLOWED_PKG = REQUIRED_PKG | {"native/culprit_wasm_bg.wasm.d.ts"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_public_manifest(source_manifest: dict[str, object]) -> dict[str, object]:
    if source_manifest.get("name") != "@culpritsql/plans":
        raise RuntimeError(f"unexpected package name: {source_manifest.get('name')}")
    version = source_manifest.get("version")
    if not isinstance(version, str) or not SEMVER_RE.fullmatch(version):
        raise RuntimeError(f"invalid semver in packages/culprit-wasm/package.json: {version!r}")
    return {
        "name": source_manifest["name"],
        "version": version,
        "description": DESCRIPTION,
        "license": source_manifest["license"],
        "type": source_manifest["type"],
        "sideEffects": source_manifest["sideEffects"],
        "files": source_manifest["files"],
        "exports": source_manifest["exports"],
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
        "locked_bindgen_versions": tools["locked_bindgen_versions"],
        "bindgen_cli_version": tools["bindgen_cli_version"],
    }
    encoded = json.dumps(sanitized)
    if "/Users/" in encoded or "/home/" in encoded or "bindgen_executable" in encoded:
        raise RuntimeError("sanitized build-report.json still contains host path metadata")
    return sanitized


def copy_verified_pkg(package_dir: Path, destination_pkg: Path) -> None:
    source_pkg = package_dir / "pkg"
    if source_pkg.is_symlink() or not source_pkg.is_dir():
        raise RuntimeError("packages/culprit-wasm/pkg is missing; build the Wasm package first")
    discovered: dict[str, Path] = {}
    for entry in sorted(source_pkg.rglob("*")):
        if entry.is_symlink():
            raise RuntimeError(f"refusing symlinked Wasm artifact: {entry}")
        if entry.is_file():
            rel = entry.relative_to(source_pkg).as_posix()
            if rel not in ALLOWED_PKG and not re.fullmatch(r"models/[A-Za-z_][A-Za-z_0-9]*\.d\.ts", rel):
                raise RuntimeError(f"unexpected Wasm artifact in pkg/: {rel}")
            discovered[rel] = entry
    if not REQUIRED_PKG <= discovered.keys():
        missing = sorted(REQUIRED_PKG - discovered.keys())
        raise RuntimeError(f"pkg/ is missing required artifacts: {', '.join(missing)}")

    report = json.loads(discovered["build-report.json"].read_text())
    artifacts = report.get("artifacts", {})
    executables = {name for name in discovered if name.endswith((".js", ".wasm"))}
    if set(artifacts) != executables:
        raise RuntimeError("build-report.json executable inventory does not match pkg/")
    for name in sorted(executables):
        raw = discovered[name].read_bytes()
        if artifacts[name].get("bytes") != len(raw) or artifacts[name].get("sha256") != sha256_bytes(raw):
            raise RuntimeError(f"executable digest mismatch while staging: {name}")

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
    package_dir = inputs.path("wasm", "package")
    template_dir = inputs.path("wasm", "template")
    source_manifest = json.loads((package_dir / "package.json").read_text())
    public_manifest = build_public_manifest(source_manifest)
    version = str(public_manifest["version"])

    sources = ("src/index.ts", "test/contract.ts", "tsconfig.json", "tsconfig.contract.json")
    prepare_repository(
        destination,
        package_dir=package_dir,
        template_dir=template_dir,
        public_manifest=public_manifest,
        sources=sources,
        include_workflows=include_workflows,
    )
    if include_pkg:
        copy_verified_pkg(package_dir, destination / "pkg")

    return {"destination": str(destination), "version": version, "include_pkg": include_pkg}


def main() -> None:
    run_stage_command(stage_repository, __doc__)


if __name__ == "__main__":
    main()
