#!/usr/bin/env python3
"""Build the standalone browser package; model declarations come from the existing ts-rs output."""
from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

from browser_inputs import BrowserInputs
from ts_model_declarations import declaration_closure, digest

ROOT = Path(__file__).resolve().parents[1]
INPUTS = BrowserInputs(ROOT)
PACKAGE = INPUTS.path("wasm", "package")
OUTPUT = PACKAGE / "pkg"
BINDINGS = INPUTS.path("ui", "bindings")
THIRD_PARTY_NOTICES = ROOT / "target/licenses/THIRD-PARTY-LICENSES.txt"
BROWSER_OPT_LEVEL = "s"
PACKAGED_WASM_STACK_BYTES = 32 * 1024 * 1024
SAVED_PLAN_STACK_BYTES = int((INPUTS.path("wasm", "stack_policy")).read_text()) * 1024 * 1024
MODEL_ROOTS = ("Plan", "PlanDiff", "Deadlock", "Engine", "ExportFile", "ExportFormat", "ExportOptions", "PlanFormat", "PlanRule", "ExtendedEventsBatch", "ExtendedEventsFormat", "NativeLogLimits", "Error", "TablePreviewOptions", "PreparedEditorSql", "CapturedEditorQuery", "EditorPreview")


def run(*args: str, capture: bool = False, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=ROOT, text=True, check=True, capture_output=capture, env=env)


def prerequisites(bindgen: str) -> dict[str, object]:
    required = ("cargo", "rustc", "node")
    missing = [name for name in required if shutil.which(name) is None]
    bindgen_path = shutil.which(bindgen)
    if bindgen_path is None:
        missing.append(f"wasm-bindgen executable {bindgen}")
    # Ask the compiler Cargo will use. Another toolchain on this machine may have the target when this one doesn't.
    rustc = shutil.which(os.environ.get("RUSTC", "rustc"))
    library = run(rustc, "--print", "target-libdir", "--target", "wasm32-unknown-unknown", capture=True).stdout.strip() if rustc else ""
    if rustc and not Path(library).is_dir():
        missing.append(f"rust target wasm32-unknown-unknown for {rustc}")
    compiler = INPUTS.node_modules / "typescript/bin/tsc"
    if not compiler.is_file():
        missing.append("existing app TypeScript installation")
    if not THIRD_PARTY_NOTICES.is_file() or THIRD_PARTY_NOTICES.stat().st_size == 0:
        missing.append("shared third-party notices: python3 dev/licenses.py")
    lock = tomllib.loads((INPUTS.path("cargo", "lock")).read_text())
    versions = sorted({p["version"] for p in lock["package"] if p["name"] == "wasm-bindgen"})
    actual = run(bindgen, "--version", capture=True).stdout.strip().split()[-1] if bindgen_path else None
    if actual is not None and versions != [actual]:
        missing.append(f"wasm-bindgen CLI matching the single locked version {versions}")
    return {"missing": missing, "rustc_version": run(rustc, "--version", capture=True).stdout.strip() if rustc else None, "locked_bindgen_versions": versions, "bindgen_cli_version": actual, "bindgen_executable": bindgen_path}


def publish_engine_types(output: Path) -> None:
    """Inline only verified model re-exports. No engine modules execute in the browser."""
    entry = output / "index.d.ts"
    marker = 'export type * from "./engines/index.js";'
    declaration = entry.read_text()
    if declaration.count(marker) != 1:
        raise ValueError("the browser entry must forward the native model exports exactly once")

    owners = output / "engines"
    exports = []
    for line in (owners / "index.d.ts").read_text().splitlines():
        owner = re.fullmatch(r'export type \* from "\./([a-z0-9-]+)/types\.js";', line)
        if not owner:
            raise ValueError(f"unexpected native model registration: {line}")
        for item in (owners / owner[1] / "types.d.ts").read_text().splitlines():
            model = re.fullmatch(r'export type \{ (\w+) \} from "\.\./\.\./models/\1\.js";', item)
            if not model or not (output / "models" / f"{model[1]}.d.ts").is_file():
                raise ValueError(f"unexpected native model export: {item}")
            exports.append(f'export type {{ {model[1]} }} from "./models/{model[1]}.js";')

    if not exports or len(set(exports)) != len(exports):
        raise ValueError("native model exports must be nonempty and unique")
    for module in owners.rglob("*"):
        if module.is_dir() or module.name.endswith(".d.ts"):
            continue
        if module.suffix != ".js" or module.read_text().strip() != "export {};":
            raise ValueError(f"unexpected native model artifact: {module.name}")
    entry.write_text(declaration.replace(marker, "\n".join(exports)))
    # These are empty TypeScript module markers and the inlined declarations.
    shutil.rmtree(owners)


def sizes() -> dict[str, object]:
    result = {}
    for path in sorted(OUTPUT.rglob("*")):
        if path.suffix not in (".wasm", ".js"):
            continue
        value = path.read_bytes()
        script = 'import {brotliCompressSync,constants} from "node:zlib";import {readFileSync} from "node:fs";process.stdout.write(String(brotliCompressSync(readFileSync(process.argv[1]),{params:{[constants.BROTLI_PARAM_QUALITY]:11}}).length));'
        brotli = int(run("node", "--input-type=module", "-e", script, str(path), capture=True).stdout)
        result[str(path.relative_to(OUTPUT))] = {"bytes": len(value), "gzip_bytes": len(gzip.compress(value, compresslevel=9, mtime=0)), "brotli_bytes": brotli, "sha256": digest(path)}
    return result


def build(bindgen: str) -> None:
    if PACKAGED_WASM_STACK_BYTES < SAVED_PLAN_STACK_BYTES:
        raise ValueError("the packaged stack is smaller than the saved-plan decoder requires")
    available = prerequisites(bindgen)
    if available["missing"]:
        raise RuntimeError(json.dumps(available, indent=2))
    # Only disposable output is recreated. The existing Cargo cache/target/toolchain stays in place.
    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    native = OUTPUT / "native"
    native.mkdir(parents=True)
    shutil.copyfile(THIRD_PARTY_NOTICES, OUTPUT / THIRD_PARTY_NOTICES.name)
    # Optimize the full standalone dependency graph for download size. Only the
    # final module needs the linear stack reserve for the XML depth limit.
    run("cargo", "rustc", "--locked", "-p", "culprit-wasm", "--lib", "--no-default-features",
        "--target", "wasm32-unknown-unknown", "--release", "--", "-C", f"link-arg=-zstack-size={PACKAGED_WASM_STACK_BYTES}",
        env={**os.environ, "CARGO_PROFILE_RELEASE_OPT_LEVEL": BROWSER_OPT_LEVEL})
    run(bindgen, str(ROOT / "target/wasm32-unknown-unknown/release/culprit_wasm.wasm"), "--target", "web", "--typescript", "--out-name", "culprit_wasm", "--out-dir", str(native))
    models = declaration_closure(MODEL_ROOTS, OUTPUT / "models", BINDINGS)
    run("node", str(INPUTS.node_modules / "typescript/bin/tsc"), "--project", str(PACKAGE / "tsconfig.json"))
    publish_engine_types(OUTPUT)
    run("node", str(INPUTS.node_modules / "typescript/bin/tsc"), "--project", str(PACKAGE / "tsconfig.contract.json"))
    report = {"target": "wasm32-unknown-unknown", "profile": "release", "opt_level": BROWSER_OPT_LEVEL, "stack_policy": {"linear_stack_bytes": PACKAGED_WASM_STACK_BYTES, "scope": "final wasm crate only", "vm_call_stack": "requires actual browser acceptance"}, "tools": available, "cargo_lock_sha256": digest(INPUTS.path("cargo", "lock")), "models": models, "catalog": {name: digest(INPUTS.path("catalog", name)) for name in INPUTS.groups["catalog"]}, "compression": {"gzip_level":9,"brotli_quality":11}, "artifacts": sizes(), "native_or_database_work": False}
    (OUTPUT / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"package": str(PACKAGE), "models": len(models), "artifacts": report["artifacts"]}, indent=2))


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--check-prerequisites", action="store_true")
    args.add_argument("--bindgen", default="wasm-bindgen", help="Matching official wasm-bindgen executable; no global installation is required")
    options = args.parse_args()
    if options.check_prerequisites:
        available = prerequisites(options.bindgen)
        print(json.dumps(available, indent=2))
        raise SystemExit(bool(available["missing"]))
    build(options.bindgen)


if __name__ == "__main__":
    main()
