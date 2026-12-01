#!/usr/bin/env python3
"""Verify resolved normal/build graphs; test/dev dependency composition is deliberately separate."""
import argparse
import ast
import hashlib
import json
import re
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
def source_packages(root):
    manifests = sorted((root / "crates/providers").glob("*/Cargo.toml"))
    if not manifests:
        raise RuntimeError("no source-provider manifests found")
    return {tomllib.loads(path.read_text())["package"]["name"] for path in manifests}


SOURCES = source_packages(ROOT)
PGWIRE_SHARED = {"culprit-pgwire"}
PGWIRE_CONSUMERS = {"culprit-postgres", "culprit-yugabyte"}
STORES = {"culprit-store-adx", "culprit-store-clickhouse"}
AUTHENTICATION = {"culprit-auth-azure", "culprit-auth-aws"}
RECOVERY = {"culprit-blob-azure", "culprit-blob-s3"}
CLOUD = {"culprit-cloud"}
NOTIFICATIONS = {
    "culprit-notify",
    "culprit-notify-slack",
    "culprit-notify-teams",
    "culprit-notify-pagerduty",
    "culprit-notify-webhook",
    "culprit-notify-github",
}
FLEET = STORES | RECOVERY | {"culprit-collector"}
LOCAL_DATABASE_FILES = {"tempfile", "rusqlite"}
WASM_TARGET = "wasm32-unknown-unknown"
WASM_STACK_BYTES = 32 * 1024 * 1024
PORTABLE_OWNERS = {"culprit-plans": {"culprit-core"}, "culprit-wasm": {"culprit-core", "culprit-plans"}}
DATABASE_DRIVERS = {"tiberius", "tokio-postgres", "postgres-protocol", "postgres-types", "mysql_async",
                    "mysql_common", "sqlx", "sqlx-core", "sqlx-mysql", "sqlx-postgres", "sqlx-sqlite",
                    "rusqlite", "libsqlite3-sys"}
NATIVE_IO = {"tokio", "tokio-util", "reqwest", "hyper", "object_store", "azure_core", "aws-config",
             "aws-sdk-s3", "ssh2", "openssh", "libssh2-sys"}
PORTABLE_FORBIDDEN = (FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES |
                      DATABASE_DRIVERS | NATIVE_IO |
                      {"culprit-auth", "culprit-read", "culprit-evidence", "culprit-synthesis", "culprit-warehouse", "culprit-engine", "culprit-checks"})
WASM_MODEL_ROOTS = {"Plan", "PlanDiff", "Deadlock", "Engine", "CompareContext", "ExportFile", "ExportFormat",
                    "ExportOptions", "ExtendedEventsBatch", "ExtendedEventsFormat", "NativeLogLimits", "Error"}


def tree_output(package, features, output_format, target=None):
    # None proves the shipped default package. An explicit empty selection proves the adapter's read-only build.
    selection = []
    if features is not None:
        selection = ["--no-default-features"]
        if features:
            selection += ["--features", features]
    if target is not None:
        selection += ["--target", target]
    result = subprocess.run(
        ["cargo", "tree", "--locked", "--package", package, "--edges", "normal,build",
         "--prefix", "none", "--format", output_format, *selection], cwd=ROOT, check=True, text=True, capture_output=True)
    return result.stdout.splitlines()


def dependencies(package, features=None, target=None):
    return {line.split()[0] for line in tree_output(package, features, "{p}", target) if line.strip()} - {package}


def feature_names(enabled):
    return {feature.strip() for feature in enabled.split(",") if feature.strip()}


def verify_read_features(package, features=None):
    for line in tree_output(package, features, "{p}|{f}"):
        identity, _, enabled = line.partition("|")
        if not identity.strip():
            continue
        adapter = identity.split()[0]
        if adapter in STORES | RECOVERY and {"default", "write"} & feature_names(enabled):
            raise RuntimeError(f"{package} enables ingestion features on {adapter}: {enabled}")
    print(f"{package}: warehouse and recovery adapters have read-only features")


def default_rules():
    lower_than_synthesis = {"culprit-engine", "culprit-warehouse", "culprit-synthesis"}
    archive_host_forbidden = {"culprit-engine", "culprit-collector", "culprit-querylog", "keyring", "dirs", "toml"}
    rules = {
        "culprit-mcp": FLEET | NOTIFICATIONS | {"culprit-warehouse"},
        "culprit-app": {"culprit-collector"} | NOTIFICATIONS,
        "culprit-archive-web": archive_host_forbidden | CLOUD | SOURCES | PGWIRE_SHARED | LOCAL_DATABASE_FILES | DATABASE_DRIVERS | NOTIFICATIONS,
        "culprit-warehouse": archive_host_forbidden | {"process-wrap"} | CLOUD | SOURCES | PGWIRE_SHARED | LOCAL_DATABASE_FILES | DATABASE_DRIVERS | NOTIFICATIONS,
        "culprit-pgwire": SOURCES | FLEET | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis,
        "culprit-synthesis": (
            FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES |
            DATABASE_DRIVERS | {"reqwest", "hyper", "object_store", "azure_core", "aws-config", "aws-sdk-s3",
                                "ssh2", "openssh", "libssh2-sys", "keyring", "process-wrap", "ureq",
                                "culprit-auth", "culprit-warehouse", "culprit-engine"}
        ),
    }
    for package in SOURCES:
        sibling_sources = SOURCES - {package}
        extra_wire = set() if package in PGWIRE_CONSUMERS else PGWIRE_SHARED
        rules[package] = sibling_sources | extra_wire | FLEET | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis
    rules.update({package: SOURCES | PGWIRE_SHARED | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis for package in STORES | RECOVERY})
    rules.update({package: FLEET | CLOUD | SOURCES | PGWIRE_SHARED | NOTIFICATIONS | {"roxmltree"} | lower_than_synthesis for package in AUTHENTICATION})
    rules.update({package: FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | {"roxmltree"} | lower_than_synthesis
                  for package in ["culprit-read", "culprit-core"]})
    rules["culprit-checks"] = FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | lower_than_synthesis
    rules["culprit-auth"] = FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | {"roxmltree"} | lower_than_synthesis
    rules["culprit-collector"] = STORES | RECOVERY | CLOUD | SOURCES | PGWIRE_SHARED | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis
    rules["culprit-cloud"] = FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis
    rules["culprit-evidence"] = FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES | {"culprit-auth"} | lower_than_synthesis
    notify_forbidden = (FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | LOCAL_DATABASE_FILES | DATABASE_DRIVERS |
                        {"culprit-evidence", "culprit-checks", "ureq", "reqwest", "hyper", "roxmltree"} | lower_than_synthesis)
    for package in NOTIFICATIONS:
        sibling_sinks = NOTIFICATIONS - {"culprit-notify", package}
        rules[package] = notify_forbidden | sibling_sinks
    return rules


def engine_compositions():
    read_only = {"culprit-collector"} | SOURCES | PGWIRE_SHARED | AUTHENTICATION | LOCAL_DATABASE_FILES | NOTIFICATIONS
    return [
        ("store-clickhouse,recovery-s3", {"culprit-store-adx", "culprit-blob-azure"} | NOTIFICATIONS),
        ("store-adx,recovery-azure", {"culprit-store-clickhouse", "culprit-blob-s3"} | NOTIFICATIONS),
        ("warehouse-clickhouse,evidence-s3", read_only | {"culprit-store-adx", "culprit-blob-azure"}),
        ("warehouse-adx,evidence-azure", read_only | {"culprit-store-clickhouse", "culprit-blob-s3"}),
    ]


def read_adapter_rules():
    forbidden = {"culprit-collector", "culprit-engine"} | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES
    return {package: forbidden | ((STORES | RECOVERY) - {package}) for package in STORES | RECOVERY}


def verify(package, features, forbidden, *, target=None, allowed_workspace=None):
    actual = dependencies(package, features) if target is None else dependencies(package, features, target)
    leaked = actual & forbidden
    if allowed_workspace is not None:
        leaked |= {name for name in actual if name.startswith("culprit-") and name not in allowed_workspace}
    selection = "default" if features is None else features or "read-only adapter"
    if target is not None:
        selection += f", {target}"
    if leaked:
        raise RuntimeError(f"{package} [{selection}] includes forbidden build dependencies: {', '.join(sorted(leaked))}")
    print(f"{package} [{selection}]: normal/build dependency boundary verified")


def verify_no_telemetry_feature(package, features=None, target=None):
    for line in tree_output(package, features, "{p}|{f}", target):
        identity, _, enabled = line.partition("|")
        if identity.split() and identity.split()[0] in {"culprit-core", "culprit-plans", "culprit-read", "culprit-wasm"}:
            if "telemetry" in feature_names(enabled):
                selection = "default" if features is None else features or "no-default-features"
                raise RuntimeError(f"{package} [{selection}] enables telemetry feature on {identity.split()[0]}: {enabled}")


def verify_english_wasm(features, target=None):
    for line in tree_output("culprit-wasm", features, "{p}|{f}", target):
        identity, _, enabled = line.partition("|")
        if identity.split() and identity.split()[0] in {"culprit-core", "culprit-plans", "culprit-wasm"}:
            if "locales" in feature_names(enabled):
                raise RuntimeError("standalone culprit-wasm enables non-English catalogs")
            if "telemetry" in feature_names(enabled):
                raise RuntimeError(f"standalone culprit-wasm enables telemetry feature on {identity.split()[0]}")


def verify_wasm_build_selection(root=ROOT):
    module = ast.parse((root / "dev/build-wasm.py").read_text())
    calls = [node for node in ast.walk(module) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name) and node.func.id == "run" and node.args
             and isinstance(node.args[0], ast.Constant) and node.args[0].value == "cargo"]
    expected = ["cargo", "rustc", "--locked", "-p", "culprit-wasm", "--lib", "--no-default-features",
                "--target", WASM_TARGET, "--release", "--", "-C"]
    if len(calls) != 1:
        raise RuntimeError("standalone Wasm build must have one selected final-crate Cargo command")
    arguments = calls[0].args
    prefix = [node.value if isinstance(node, ast.Constant) else None for node in arguments[:-1]]
    if prefix != expected or len(arguments) != len(expected) + 1:
        raise RuntimeError("standalone Wasm build changed its package/target/features or final-crate linker boundary")
    stack = arguments[-1]
    if not (isinstance(stack, ast.JoinedStr) and len(stack.values) == 2
            and isinstance(stack.values[0], ast.Constant) and stack.values[0].value == "link-arg=-zstack-size="
            and isinstance(stack.values[1], ast.FormattedValue)
            and isinstance(stack.values[1].value, ast.Name)
            and stack.values[1].value.id == "PACKAGED_WASM_STACK_BYTES"):
        raise RuntimeError("standalone Wasm stack policy must apply only to the selected final crate")


def verify_portable_graphs():
    for package, allowed in PORTABLE_OWNERS.items():
        verify(package, None, PORTABLE_FORBIDDEN, allowed_workspace=allowed)
        verify(package, "", PORTABLE_FORBIDDEN, target=WASM_TARGET, allowed_workspace=allowed)
    verify_no_telemetry_feature("culprit-plans", "", WASM_TARGET)
    verify_english_wasm(None)
    verify_english_wasm("", WASM_TARGET)
    verify_wasm_build_selection()


def wasm_package_files(package):
    output = package / "pkg"
    required = {"index.js", "index.d.ts", "build-report.json", "THIRD-PARTY-LICENSES.txt", "native/culprit_wasm.js",
                "native/culprit_wasm.d.ts", "native/culprit_wasm_bg.wasm"}
    allowed = required | {"native/culprit_wasm_bg.wasm.d.ts"}
    files = {}
    if output.is_symlink() or not output.is_dir():
        raise RuntimeError("Wasm output must be an owned package directory")
    for path in output.rglob("*"):
        if path.is_symlink():
            raise RuntimeError("Wasm distribution cannot include symlinked files")
        if path.is_file():
            relative = path.relative_to(output).as_posix()
            if relative not in allowed and not re.fullmatch(r"models/[A-Za-z_][A-Za-z_0-9]*\.d\.ts", relative):
                raise RuntimeError(f"unexpected Wasm distribution artifact: {relative}")
            files[relative] = path
    if not required <= files.keys():
        raise RuntimeError("Wasm distribution is missing required executable/declaration/report artifacts")
    return files


def verify_wasm_report(root, files):
    report = json.loads(files["build-report.json"].read_text())
    if (report.get("target") != WASM_TARGET or report.get("profile") != "release"
            or report.get("native_or_database_work") is not False
            or report.get("stack_policy", {}).get("linear_stack_bytes") != WASM_STACK_BYTES):
        raise RuntimeError("Wasm report changed target/profile/source-free or bounded stack policy")
    lock = root / "Cargo.lock"
    if report.get("cargo_lock_sha256") != hashlib.sha256(lock.read_bytes()).hexdigest():
        raise RuntimeError("Wasm artifacts do not match the selected lockfile")
    versions = sorted({row["version"] for row in tomllib.loads(lock.read_text())["package"]
                       if row["name"] == "wasm-bindgen"})
    tools = report.get("tools", {})
    if len(versions) != 1 or tools.get("locked_bindgen_versions") != versions or tools.get("bindgen_cli_version") != versions[0]:
        raise RuntimeError("Wasm artifacts require the exact locked wasm-bindgen CLI version")
    executable = {name for name in files if name.endswith((".js", ".wasm"))}
    if set(report.get("artifacts", {})) != executable:
        raise RuntimeError("Wasm artifact report must cover every executable file exactly")
    for name in executable:
        body = files[name].read_bytes()
        if (report["artifacts"][name].get("bytes") != len(body)
                or report["artifacts"][name].get("sha256") != hashlib.sha256(body).hexdigest()):
            raise RuntimeError(f"Wasm executable/report digest mismatch: {name}")
    models = report.get("models", [])
    names = [row["name"] for row in models]
    if (not WASM_MODEL_ROOTS <= set(names) or len(names) != len(set(names))
            or {f"models/{name}.d.ts" for name in names} != {name for name in files if name.startswith("models/")}):
        raise RuntimeError("Wasm model declarations must match the closed generated declaration manifest")
    for row in models:
        source = root / "app/src/gen" / f"{row['name']}.ts"
        if (not source.is_file() or row.get("source_sha256") != hashlib.sha256(source.read_bytes()).hexdigest()
                or row.get("package_sha256") != hashlib.sha256(files[f"models/{row['name']}.d.ts"].read_bytes()).hexdigest()):
            raise RuntimeError("Wasm declaration/source digest mismatch")


def verify_wasm_artifacts(root=ROOT):
    package = root / "packages/culprit-wasm"
    manifest = json.loads((package / "package.json").read_text())
    exports = {".": {"types": "./pkg/index.d.ts", "import": "./pkg/index.js"}}
    if (manifest.get("type") != "module" or manifest.get("private") is not True
            or manifest.get("files") != ["pkg"] or manifest.get("exports") != exports
            or any(manifest.get(name) for name in ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"])):
        raise RuntimeError("Wasm package must expose only its standalone typed ESM entry without runtime packages")
    files = wasm_package_files(package)
    notices = root / "target/licenses/THIRD-PARTY-LICENSES.txt"
    if (not notices.is_file() or notices.stat().st_size == 0
            or notices.read_bytes() != files["THIRD-PARTY-LICENSES.txt"].read_bytes()):
        raise RuntimeError("Wasm distribution must retain the exact shared third-party notices")
    verify_wasm_report(root, files)
    print("culprit-wasm: closed standalone package, generated models and executable digests verified")


def verify_plan_viewer_artifacts(root=ROOT):
    package = root / "packages/culprit-plan-viewer"
    manifest = json.loads((package / "package.json").read_text())
    exports = {
        ".": {"types": "./pkg/index.d.ts", "import": "./pkg/index.js"},
        "./styles.css": "./pkg/styles.css",
    }
    if (manifest.get("type") != "module" or manifest.get("private") is not True
            or manifest.get("files") != ["pkg"] or manifest.get("exports") != exports
            or set(manifest.get("dependencies", {})) != {"lucide-react"}
            or set(manifest.get("peerDependencies", {})) != {"react"}
            or any(manifest.get(name) for name in ["optionalDependencies", "devDependencies"])):
        raise RuntimeError("plan-viewer package manifest changed its closed React/lucide dependency boundary")
    output = package / "pkg"
    if output.is_symlink() or not output.is_dir():
        raise RuntimeError("plan-viewer output must be an owned package directory")
    files = {}
    for path in output.rglob("*"):
        if path.is_symlink():
            raise RuntimeError("plan-viewer distribution cannot include symlinked files")
        if path.is_file():
            files[path.relative_to(output).as_posix()] = path
    required = {"index.js", "index.d.ts", "styles.css", "build-report.json", "THIRD-PARTY-LICENSES.txt"}
    if not required <= files.keys():
        raise RuntimeError("plan-viewer distribution is missing required artifacts")
    notices = root / "target/licenses/THIRD-PARTY-LICENSES.txt"
    if (not notices.is_file() or notices.stat().st_size == 0
            or notices.read_bytes() != files["THIRD-PARTY-LICENSES.txt"].read_bytes()):
        raise RuntimeError("plan-viewer distribution must retain the exact shared third-party notices")
    report_raw = files["build-report.json"].read_text()
    if "/Users/" in report_raw or "/home/" in report_raw:
        raise RuntimeError("plan-viewer build-report.json contains host path metadata")
    report = json.loads(report_raw)
    if report.get("target") != "es2022-react-esm" or report.get("native_or_database_work") is not False:
        raise RuntimeError("plan-viewer report changed target or source-free boundary")
    shipped = {name for name in files if name.endswith((".js", ".css"))}
    if set(report.get("artifacts", {})) != shipped:
        raise RuntimeError("plan-viewer artifact report must cover every .js and .css file exactly")
    for name in shipped:
        body = files[name].read_bytes()
        if (report["artifacts"][name].get("bytes") != len(body)
                or report["artifacts"][name].get("sha256") != hashlib.sha256(body).hexdigest()):
            raise RuntimeError(f"plan-viewer artifact digest mismatch: {name}")
    models = report.get("models", [])
    names = [row["name"] for row in models]
    if (len(names) != len(set(names))
            or {f"models/{name}.d.ts" for name in names} != {name for name in files if name.startswith("models/")}):
        raise RuntimeError("plan-viewer model declarations must match the closed generated declaration manifest")
    for row in models:
        source = root / "app/src/gen" / f"{row['name']}.ts"
        if (not source.is_file() or row.get("source_sha256") != hashlib.sha256(source.read_bytes()).hexdigest()
                or row.get("package_sha256") != hashlib.sha256(files[f"models/{row['name']}.d.ts"].read_bytes()).hexdigest()):
            raise RuntimeError("plan-viewer declaration/source digest mismatch")
    print("culprit-plan-viewer: closed standalone package, generated models and artifact digests verified")


FORBIDDEN_SOURCE_LITERALS = (
    '"postgres-cleanup"',
    '"mysql-global-status"',
    '"ysql-operational-"',
    '"memory-failures"',
    '"suspect-pages"',
    '"database-properties"',
    '"performance-counters"',
    '"configured-log-rates"',
    '"connection-outcomes"',
)

ENGINE_DIRS = {"mssql", "postgres", "mysql", "yugabyte", "clickhouse", "sqlite"}
ENGINE_FACT_TOKENS = {
    "mssql": ("MssqlFact", "EngineFact::Mssql", "facts::mssql"),
    "postgres": ("PostgresFact", "EngineFact::Postgres", "facts::postgres"),
    "mysql": ("MysqlFact", "EngineFact::Mysql", "facts::mysql"),
    "yugabyte": ("YugabyteFact", "EngineFact::Yugabyte", "facts::yugabyte"),
    "clickhouse": ("ClickhouseFact", "EngineFact::Clickhouse", "facts::clickhouse"),
    "sqlite": ("SqliteFact", "EngineFact::Sqlite", "facts::sqlite"),
}
PORTABLE_OBSERVATION_BODIES = {
    "CatalogCounters",
    "Counter",
    "CounterSample",
    "CounterSet",
    "DiagnosticRevision",
    "Engine",
    "IndexUsageScope",
    "LogFailure",
    "OperationalSpace",
    "Posture",
    "ProviderAcquisition",
    "RuntimeDistribution",
    "Sequence",
    "SourceAcquisition",
    "Space",
    "StatementCounters",
    "StatementWork",
}
STRUCTURAL_SOURCE_OBSERVATIONS = {
    "Activity",
    "CollectorConnection",
    "DerivedDiagnosis",
    "Diagnostics",
    "EventHistory",
    "PagedSnapshot",
    "QueryHistory",
    "SampleHistory",
    "Snapshot",
}
STRUCTURAL_OBSERVATION_ENVELOPES = {
    "Activity",
    "CollectorConnection",
    "DerivedDiagnosis",
    "Diagnostics",
    "EventHistory",
    "PagedSnapshot",
    "QueryHistory",
    "SampleHistory",
    "StateSnapshot",
}
STRUCTURAL_COLLECTION_SELECTIONS = {
    "Activity",
    "CollectorConnection",
    "DeadlockHistory",
    "DerivedDiagnosis",
    "Diagnostics",
    "QueryHistory",
    "ResourceHistory",
    "Snapshot",
    "SourceRead",
}
STRUCTURAL_RECIPE_SELECTORS = {"Collection", "Focused", "Source"}
SOURCE_READ_ENGINES = {"Mssql", "Mysql", "Postgres", "Clickhouse", "Sqlite", "Yugabyte"}
STRUCTURAL_SOURCE_COMPLETIONS = {"Changed", "QueryHistory", "Snapshot", "Verified"}
FRONTEND_ENGINE_SWITCH_CEILINGS: dict[str, int] = {}
CHECKS_VIEW_ENGINE_CEILINGS: dict[str, int] = {}
RETIRED_MODEL_TYPES = (
    "OperationalStats",
    "OperationalFact",
    "OperationalObservation",
    "MssqlOperationalFact",
    "PostgresOperationalFact",
    "MysqlOperationalFact",
    "YugabyteOperationalFact",
    "ClickHouseOperationalFact",
    "MssqlSourceObservation",
    "PostgresSourceObservation",
    "MysqlSourceObservation",
    "ClickHouseSourceObservation",
    "JobsSnapshot",
    "NativeFailureRecord",
    "NativeFailureSnapshot",
    "MemoryFailureRecord",
    "DatabasePropertiesProfile",
    "MssqlCommitPipelineFact",
    "ReadableSecondaryRecoveryNative",
    "ReadableSecondaryRecoveryPoint",
    "CurrentRequestWorkNative",
    "CurrentRequestWorkObservation",
    "MaintenanceProgressWork",
    "MaintenanceProgressObservation",
)
RETIRED_MODEL_RE = re.compile(r"\b(?:" + "|".join(RETIRED_MODEL_TYPES) + r")\b")
CHAR_LITERAL_RE = re.compile(r"b?'(?:\\.|[^'\\\n])'")


def _strip_rust_test_tail(text: str) -> str:
    """Blank `#[cfg(...test...)]` items (both `mod tests;` and `{ ... }`) while preserving exact line numbers."""
    out = list(text)
    n = len(text)
    i = 0

    def skip_comment_or_literal(pos: int) -> int:
        if text.startswith("//", pos):
            nl = text.find("\n", pos)
            return n if nl == -1 else nl + 1
        if text.startswith("/*", pos):
            depth = 1
            pos += 2
            while pos < n and depth > 0:
                if text.startswith("/*", pos):
                    depth += 1
                    pos += 2
                elif text.startswith("*/", pos):
                    depth -= 1
                    pos += 2
                else:
                    pos += 1
            return pos
        char_match = CHAR_LITERAL_RE.match(text, pos)
        if char_match:
            return char_match.end()
        if text[pos] == '"':
            pos += 1
            while pos < n:
                if text[pos] == "\\":
                    pos += 2
                elif text[pos] == '"':
                    return pos + 1
                else:
                    pos += 1
            return pos
        if text[pos] in ("r", "b"):
            p = pos + (2 if text.startswith("br", pos) else 1)
            hashes = 0
            while p < n and text[p] == "#":
                hashes += 1
                p += 1
            if p < n and text[p] == '"':
                p += 1
                closing = '"' + ("#" * hashes)
                end = text.find(closing, p)
                return n if end == -1 else end + len(closing)
        return pos

    def skip_ws_and_comments(pos: int) -> int:
        while pos < n:
            if text[pos].isspace():
                pos += 1
            elif text.startswith("//", pos) or text.startswith("/*", pos):
                pos = skip_comment_or_literal(pos)
            else:
                break
        return pos

    def read_attribute(pos: int) -> int:
        p = pos + 2
        depth = 1
        while p < n and depth > 0:
            nxt = skip_comment_or_literal(p)
            if nxt > p:
                p = nxt
            elif text[p] == "[":
                depth += 1
                p += 1
            elif text[p] == "]":
                depth -= 1
                p += 1
            else:
                p += 1
        return p

    def blank_range(start: int, end: int):
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        nxt = skip_comment_or_literal(i)
        if nxt > i:
            i = nxt
            continue
        if text.startswith("#[", i):
            attr_start = i
            p = read_attribute(i)
            attr_body = text[attr_start + 2 : max(attr_start + 2, p - 1)].strip()
            if (
                attr_body.startswith("cfg(")
                and re.search(r"\btest\b", attr_body)
                and not re.search(r"\bnot\s*\(\s*test\s*\)", attr_body)
            ):
                q = skip_ws_and_comments(p)
                while q < n and text.startswith("#[", q):
                    q = skip_ws_and_comments(read_attribute(q))
                while q < n:
                    lit = skip_comment_or_literal(q)
                    if lit > q:
                        q = lit
                    elif text[q] == ";":
                        q += 1
                        blank_range(attr_start, q)
                        i = q
                        break
                    elif text[q] == "{":
                        brace_depth = 1
                        q += 1
                        while q < n and brace_depth > 0:
                            inner = skip_comment_or_literal(q)
                            if inner > q:
                                q = inner
                            elif text[q] == "{":
                                brace_depth += 1
                                q += 1
                            elif text[q] == "}":
                                brace_depth -= 1
                                q += 1
                            else:
                                q += 1
                        blank_range(attr_start, q)
                        i = q
                        break
                    else:
                        q += 1
                else:
                    i = p
                continue
            i = p
            continue
        i += 1
    return "".join(out)


def _extract_pub_enum_variants(text: str, enum_name: str) -> set[str] | None:
    match = re.search(rf"\bpub\s+enum\s+{enum_name}\b(?:\s*<[^>]*>)?\s*\{{", text)
    if not match:
        return None
    pos = match.end()
    depth = 1
    body_chars = []
    while pos < len(text) and depth > 0:
        ch = text[pos]
        if ch == "{":
            depth += 1
            body_chars.append(" ")
        elif ch == "}":
            depth -= 1
            if depth > 0:
                body_chars.append(" ")
        else:
            body_chars.append(ch if depth == 1 else " ")
        pos += 1
    top = re.sub(r"//[^\n]*", "", "".join(body_chars))
    top = re.sub(r"#\[[^\]]*\]", "", top)
    out = []
    pdepth = 0
    for ch in top:
        if ch == "(":
            pdepth += 1
        elif ch == ")":
            pdepth -= 1
        elif pdepth == 0:
            out.append(ch)
    return set(re.findall(r"\b([A-Z][A-Za-z0-9_]*)\b", "".join(out)))


def _iter_non_test_rust(directory: Path):
    if not directory.is_dir():
        return
    for path in sorted(directory.rglob("*.rs")):
        if any(re.search(r"(?:^|_)tests?(?:_|$)", Path(part).stem) for part in path.relative_to(directory).parts):
            continue
        if path.name == "words.rs" and "checks" in path.parts and "views" not in path.parts:
            continue
        yield path, _strip_rust_test_tail(path.read_text())


DATASET_EMISSION = re.compile(
    r'(?:\bdataset:\s*|(?:TelemetryCollection::Snapshot|plain_snapshot)\(\s*|=>\s*'
    r'|(?:streamed|state)!\(\s*"[^"]+",\s*)SnapshotDataset::(\w+)'
)


def verify_dataset_owners(root):
    model = root / "crates/culprit-core/src/telemetry/state.rs"
    if not model.is_file():
        return
    variants = _extract_pub_enum_variants(model.read_text(), "SnapshotDataset") or set()
    portable = {variant for variant in variants if variant.lower() not in ENGINE_DIRS}
    owners = {variant: set() for variant in portable}
    providers = root / "crates/providers"
    for provider in providers.glob("culprit-*"):
        engine = provider.name.removeprefix("culprit-")
        for _, body in _iter_non_test_rust(provider / "src"):
            for name in DATASET_EMISSION.findall(re.sub(r"//[^\n]*", "", body)):
                if name in owners:
                    owners[name].add(engine)
    for name, engines in sorted(owners.items()):
        if len(engines) < 2:
            raise RuntimeError(f"shared SnapshotDataset::{name} needs two provider owners, found {sorted(engines)}")


def verify_semantic_boundaries(root=ROOT):
    verify_dataset_owners(root)

    # 1. Forbid check-ID string comparisons in refine/ and views/ (must use FindingFacts).
    check_id_switch = re.compile(r"\.check\s*(?:==|!=|\.as_str\(\))")
    for rel_dir in ("crates/culprit-checks/src/refine", "crates/culprit-checks/src/views"):
        for path, body in _iter_non_test_rust(root / rel_dir):
            for lineno, line in enumerate(body.splitlines(), 1):
                if check_id_switch.search(line.split("//")[0]):
                    rel = path.relative_to(root).as_posix()
                    raise RuntimeError(f"check-ID string switch forbidden in {rel}:{lineno}; use FindingFacts")

    # 2. Forbid raw provider source-ID literals in core diagnostics, dashboard views, and UI views/components.
    for rel_dir in ("crates/culprit-core/src/telemetry/diagnostics", "crates/culprit-checks/src/views/dashboard"):
        for path, body in _iter_non_test_rust(root / rel_dir):
            for lineno, line in enumerate(body.splitlines(), 1):
                code = line.split("//")[0]
                for literal in FORBIDDEN_SOURCE_LITERALS:
                    if literal in code:
                        rel = path.relative_to(root).as_posix()
                        raise RuntimeError(f"raw provider source literal {literal} forbidden in {rel}:{lineno}")
    for rel_dir in ("app/src/components", "app/src/views"):
        target = root / rel_dir
        if target.is_dir():
            for path in sorted(target.rglob("*")):
                if path.suffix not in {".ts", ".tsx"} or ".test." in path.name:
                    continue
                if path.name == "facts.ts" and path.parent.name in ENGINE_DIRS:
                    continue
                for lineno, line in enumerate(path.read_text().splitlines(), 1):
                    code = line.split("//")[0]
                    for literal in FORBIDDEN_SOURCE_LITERALS:
                        if literal in code:
                            rel = path.relative_to(root).as_posix()
                            raise RuntimeError(f"raw provider source literal {literal} forbidden in {rel}:{lineno}")

    # 3. Fail-closed archive-web API & strict script CSP (no demoApi fallback, no inline <script> injection).
    archive_ts = root / "app/src/lib/api/archive-web.ts"
    if archive_ts.is_file():
        archive_code = re.sub(r"/\*.*?\*/", "", archive_ts.read_text(), flags=re.DOTALL)
        archive_code = "\n".join(line.split("//")[0] for line in archive_code.splitlines())
        if "demoApi" in archive_code:
            raise RuntimeError("archive-web.ts must fail closed and cannot delegate to demoApi")
    for path, body in _iter_non_test_rust(root / "crates/culprit-archive-web/src"):
        if "<script" in body or "script-src 'self' 'unsafe-inline'" in body:
            rel = path.relative_to(root).as_posix()
            raise RuntimeError(f"inline script or unsafe-inline script CSP forbidden in {rel}")

    # 4. Zero Engine:: / <Engine>Fact leaks outside <engine>/ directories in culprit-checks, execution, catalog selection, and UI.
    for zero_engine_file in (
        "crates/culprit-engine/src/execution.rs",
        "crates/culprit-synthesis/src/collected_evidence/catalogs/selection.rs",
    ):
        target = root / zero_engine_file
        if target.is_file():
            body = _strip_rust_test_tail(target.read_text())
            for lineno, line in enumerate(body.splitlines(), 1):
                if "Engine::" in line.split("//")[0]:
                    raise RuntimeError(f"Engine:: branch forbidden in {zero_engine_file}:{lineno}; use EngineSpec")

    checks_engine_re = re.compile(r"\bEngine::(?!ALL\b|engines_where\b)[A-Za-z0-9_]+")
    engine_fact_re = re.compile(
        r"\b(?:Mssql|Postgres|Mysql|Yugabyte|Clickhouse|ClickHouse|Sqlite)(?:Fact|OperationalFact|SourceObservation)\b"
        r"|\bEngineFact::(?:Mssql|Postgres|Mysql|Yugabyte|Clickhouse|ClickHouse|Sqlite)\b"
        r"|\bfacts::(?:mssql|postgres|mysql|yugabyte|clickhouse|sqlite)\b"
    )
    other_engine_fact_res = {
        owner: re.compile(
            r"\b(?:"
            + "|".join(re.escape(tok) for other, toks in ENGINE_FACT_TOKENS.items() if other != owner for tok in toks)
            + r")\b"
        )
        for owner in ENGINE_DIRS
    }
    checks_src = root / "crates/culprit-checks/src"
    for path, body in _iter_non_test_rust(checks_src):
        rel_checks = path.relative_to(checks_src)
        rel = path.relative_to(root).as_posix()
        owners = [part for part in rel_checks.parts if part in ENGINE_DIRS]
        if path.stem in ENGINE_DIRS:
            owners.append(path.stem)
        if owners:
            foreign_re = other_engine_fact_res[owners[-1]]
            for lineno, line in enumerate(body.splitlines(), 1):
                match = foreign_re.search(line.split("//")[0])
                if match:
                    raise RuntimeError(
                        f"{rel}:{lineno} ({owners[-1]}) references foreign engine fact {match.group(0)}"
                    )
            continue
        for lineno, line in enumerate(body.splitlines(), 1):
            code = line.split("//")[0]
            if checks_engine_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references Engine:: outside <engine>/; use EngineSpec or move to <engine>/")
            if engine_fact_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references engine-specific facts outside <engine>/; move to <engine>/")

    # Hosts may enumerate engine catalogs. Native variants and their aliases belong to their engine.
    engine_name = r"(Mssql|Mysql|Postgres|Yugabyte|Clickhouse|Sqlite)"
    catalog_name = (r"(Question|Prerequisite|Answer|Dataset|DiagnosticFocus|FocusedRecipeKind|"
                    r"CaptureAnalysis|CapturedAnalysis|SnapshotReport)")
    native_variant = re.compile(
        rf"\b{engine_name}{catalog_name}\s*(?:::\s*(?!ALL\b)(?=[A-Z{{*])|as\b)"
    )
    native_alias = re.compile(rf"\btype\s+\w+\s*=\s*(?:\w+::)*{engine_name}{catalog_name}\b")
    native_fact = re.compile(r"\b(Mssql|Mysql|Postgres|Yugabyte|Clickhouse|Sqlite)(Fact)\b")
    for crate in ("culprit-core", "culprit-checks", "culprit-evidence", "culprit-collector",
                  "culprit-synthesis", "culprit-warehouse", "culprit-cli", "culprit-mcp", "culprit-engine"):
        source = root / "crates" / crate / "src"
        # Core and Checks also enforce their own model and check-registration constraints below.
        patterns = [native_variant, native_alias]
        if crate not in ("culprit-core", "culprit-checks"):
            patterns.append(native_fact)
        for path, body in _iter_non_test_rust(source):
            relative = path.relative_to(source)
            owners = [name for name in (*relative.parts[:-1], path.stem) if name in ENGINE_DIRS]
            owner = owners[-1] if owners else None
            production = re.sub(r"//[^\n]*", "", body)
            for pattern in patterns:
                for match in pattern.finditer(production):
                    engine, kind = (part.lower() for part in match.groups())
                    if engine != owner:
                        line_number = production.count("\n", 0, match.start()) + 1
                        raise RuntimeError(f"{path.relative_to(root)}:{line_number} inspects {engine} {kind} outside {engine}/")

    core_src = root / "crates/culprit-core/src"
    fact_variant_re = re.compile(r"\b(?:Mssql|Postgres|Mysql|Yugabyte|Clickhouse|Sqlite)Fact::")
    for path, body in _iter_non_test_rust(core_src):
        rel_core = path.relative_to(core_src)
        rel = path.relative_to(root).as_posix()
        owners = [part for part in rel_core.parts if part in ENGINE_DIRS]
        if path.stem in ENGINE_DIRS:
            owners.append(path.stem)
        if owners:
            foreign_re = other_engine_fact_res[owners[-1]]
            for lineno, line in enumerate(body.splitlines(), 1):
                match = foreign_re.search(line.split("//")[0])
                if match:
                    raise RuntimeError(
                        f"{rel}:{lineno} ({owners[-1]}) references foreign engine fact {match.group(0)}"
                    )
            continue
        if rel == "crates/culprit-core/src/engines/mod.rs":
            for lineno, line in enumerate(body.splitlines(), 1):
                if engine_fact_re.search(line.split("//")[0]):
                    raise RuntimeError(f"{rel}:{lineno} references engine-specific facts in Engine::spec dispatcher")
            continue
        if rel == "crates/culprit-core/src/facts/mod.rs":
            for lineno, line in enumerate(body.splitlines(), 1):
                if fact_variant_re.search(line.split("//")[0]):
                    raise RuntimeError(
                        f"{rel}:{lineno} inspects <Engine>Fact variants directly; delegate to facts/<engine>/"
                    )
            continue
        for lineno, line in enumerate(body.splitlines(), 1):
            code = line.split("//")[0]
            if checks_engine_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references Engine:: outside <engine>/; use EngineSpec or move to <engine>/")
            if engine_fact_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references engine-specific facts outside <engine>/; move to <engine>/")

    for path, body in _iter_non_test_rust(root / "crates"):
        rel = path.relative_to(root).as_posix()
        if rel != "crates/culprit-pgwire/src/connect.rs" and "connect_unsettled_for_test" in body:
            raise RuntimeError(f"connect_unsettled_for_test forbidden in production code ({rel}); use connect_settled")
        for lineno, line in enumerate(body.splitlines(), 1):
            match = RETIRED_MODEL_RE.search(line.split("//")[0])
            if match:
                raise RuntimeError(f"{match.group(0)} is retired ({rel}:{lineno}); use Observation and <Engine>Fact")

    facts_dir = root / "crates/culprit-core/src/facts"
    if facts_dir.is_dir():
        pub_enum_re = re.compile(r"^\s*pub\s+enum\s+([A-Za-z0-9_]+)", re.MULTILINE)
        for engine in sorted(ENGINE_DIRS):
            fact_file = facts_dir / f"{engine}.rs"
            if fact_file.is_file():
                enums = pub_enum_re.findall(_strip_rust_test_tail(fact_file.read_text()))
                if len(enums) != 1:
                    raise RuntimeError(
                        f"crates/culprit-core/src/facts/{engine}.rs must define exactly one pub enum (<Engine>Fact), found: {enums}"
                    )

    for enum_rel, enum_name, allowed_variants in (
        ("crates/culprit-core/src/observation.rs", "ObservationBody", PORTABLE_OBSERVATION_BODIES),
        ("crates/culprit-core/src/telemetry/observation.rs", "SourceObservation", STRUCTURAL_SOURCE_OBSERVATIONS),
        (
            "crates/culprit-core/src/telemetry/observation.rs",
            "SourceObservationEnvelope",
            STRUCTURAL_OBSERVATION_ENVELOPES,
        ),
        (
            "crates/culprit-core/src/telemetry/observation.rs",
            "CollectionSelection",
            STRUCTURAL_COLLECTION_SELECTIONS,
        ),
        ("crates/culprit-core/src/telemetry/recipes.rs", "RecipeSelector", STRUCTURAL_RECIPE_SELECTORS),
        ("crates/culprit-core/src/telemetry/source_read/question.rs", "SourceReadQuestion",
         SOURCE_READ_ENGINES | {"ReadableSecondaryRecovery"}),
        ("crates/culprit-core/src/telemetry/source_read.rs", "SourceReadPrerequisite",
         SOURCE_READ_ENGINES | {"ObservedReadableSecondaryReader"}),
        ("crates/culprit-core/src/telemetry/source_read/answer.rs", "SourceReadAnswer",
         SOURCE_READ_ENGINES | {"ReadableSecondaryRecovery"}),
        ("crates/culprit-core/src/telemetry/focus/question.rs", "DiagnosticFocus",
         {"RecordedExecution", "SourceRead", "CurrentRequestWork", "Blocking"} | SOURCE_READ_ENGINES),
        ("crates/culprit-core/src/telemetry/recipes.rs", "FocusedRecipeKind",
         {"RecordedExecution", "MaintenanceProgress", "CurrentRequestWork", "Blocking"} | SOURCE_READ_ENGINES),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalCaptureAnalysisKind",
         {"IncidentHistory", "SourceOverhead", "QueryWaitFragments", "RuntimeFragments", "ConnectionOutcomes",
          "Jobs", "Replication", "CurrentRequestWork", "StatementWork", "MaintenanceProgress", "Storage",
          "Blocking", "SessionCensus"} | SOURCE_READ_ENGINES),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalCaptureReadPlan",
         {"IncidentHistory", "SourceOverhead", "ResourceSamples", "Replication", "Activity", "QueryRuntime",
          "QueryWaits", "Snapshot", "Blocking"}),
        ("crates/culprit-engine/src/local_captures.rs", "LocalCapturedAnalysis",
         {"IncidentHistory", "SourceOverhead", "QueryWaitFragments", "RuntimeFragments", "Replication",
          "Snapshot", "Blocking", "SessionCensus"} | SOURCE_READ_ENGINES),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalSnapshotReport",
         {"ConnectionOutcomes", "Jobs", "CurrentRequestWork", "StatementWork", "MaintenanceProgress",
          "Storage"} | SOURCE_READ_ENGINES),
        ("crates/culprit-core/src/telemetry/mod.rs", "SourceCompletion", STRUCTURAL_SOURCE_COMPLETIONS),
    ):
        enum_file = root / enum_rel
        if enum_file.is_file():
            variants = _extract_pub_enum_variants(_strip_rust_test_tail(enum_file.read_text()), enum_name)
            if variants is not None and not (variants <= allowed_variants):
                extra = sorted(variants - allowed_variants)
                raise RuntimeError(
                    f"{enum_rel} adds non-portable variant(s) to {enum_name}: {extra}; move engine specifics to EngineFact"
                )

    for tagged_rel in (
        "crates/culprit-core/src/observation.rs",
        "crates/culprit-core/src/telemetry/observation.rs",
        "crates/culprit-core/src/telemetry/observations.rs",
        "crates/culprit-core/src/telemetry/record.rs",
    ):
        tagged_file = root / tagged_rel
        if tagged_file.is_file() and "serde(untagged)" in _strip_rust_test_tail(tagged_file.read_text()):
            raise RuntimeError(f"serde(untagged) forbidden in {tagged_rel}; keep observation/telemetry catalogs explicitly tagged")
    if facts_dir.is_dir():
        for path, body in _iter_non_test_rust(facts_dir):
            if "serde(untagged)" in body:
                rel = path.relative_to(root).as_posix()
                raise RuntimeError(f"serde(untagged) forbidden in {rel}; keep EngineFact catalogs explicitly tagged")

    ui_engine_switch = re.compile(r"\bengine\b\s*(?:===|!==)\s*['\"]")
    ui_engine_fact = re.compile(
        r"\b(?:Mssql|Postgres|Mysql|Yugabyte|Clickhouse|ClickHouse|Sqlite)(?:Fact|OperationalFact|SourceObservation)\b"
        r"|fact\??\.kind\s*(?:===|!==)\s*['\"](?:mssql-|postgres-|mysql-|timescale-|mariadb-|hyperscale-)"
    )
    app_shared_engine_type = re.compile(
        r"\b(?:Mssql|Postgres|PostgreSql|Timescale|Mysql|Mariadb|Galera|Yugabyte|Ysql|Docdb|ClickHouse|Clickhouse|Sqlite)[A-Za-z0-9_]+\b"
    )
    for rel_dir in ("app/src", "packages/culprit-plan-viewer/src"):
        target = root / rel_dir
        if not target.is_dir():
            continue
        for path in sorted(target.rglob("*")):
            if path.suffix not in {".ts", ".tsx"} or ".test." in path.name or "gen" in path.parts or "test" in path.parts:
                continue
            rel = path.relative_to(root).as_posix()
            text = path.read_text()
            if "snapshot.operations" in text:
                raise RuntimeError(f"{rel} references retired snapshot.operations; use observations.ts")
            for lineno, line in enumerate(text.splitlines(), 1):
                retired_match = RETIRED_MODEL_RE.search(line.split("//")[0])
                if retired_match:
                    raise RuntimeError(f"{rel}:{lineno} references retired {retired_match.group(0)}; use Observation and EngineFact")
            in_engine_view = (
                rel_dir == "app/src"
                and len(path.relative_to(target).parts) >= 2
                and path.relative_to(target).parts[0] == "views"
                and path.relative_to(target).parts[1] in ENGINE_DIRS
            )
            if in_engine_view:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                code = line.split("//")[0]
                if ui_engine_switch.search(code):
                    raise RuntimeError(f"{rel}:{lineno} has engine === switch outside views/<engine>/; use can()/EngineFacts")
                if ui_engine_fact.search(code):
                    raise RuntimeError(f"{rel}:{lineno} matches engine-specific facts outside views/<engine>/; use engine-registry")
                if rel_dir == "app/src" and app_shared_engine_type.search(code):
                    raise RuntimeError(f"{rel}:{lineno} references engine-prefixed type outside views/<engine>/; move to views/<engine>/")
    # 5. Cargo < 1.86 compatibility (used by cargo-deny-action): member manifests cannot set
    # `workspace = true, default-features = false` unless `[workspace.dependencies]` also sets `default-features = false`.
    root_toml = root / "Cargo.toml"
    if root_toml.is_file():
        ws_deps = tomllib.loads(root_toml.read_text()).get("workspace", {}).get("dependencies", {})
        for manifest_path in sorted(root.rglob("Cargo.toml")):
            if manifest_path == root_toml or "target" in manifest_path.parts or "node_modules" in manifest_path.parts:
                continue
            manifest = tomllib.loads(manifest_path.read_text())
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                for dep, spec in manifest.get(section, {}).items():
                    if isinstance(spec, dict) and spec.get("workspace") is True and spec.get("default-features") is False:
                        ws_spec = ws_deps.get(dep)
                        if not (isinstance(ws_spec, dict) and ws_spec.get("default-features") is False):
                            rel = manifest_path.relative_to(root).as_posix()
                            raise RuntimeError(
                                f"{rel} [{section}.{dep}] sets workspace=true with default-features=false while "
                                f"[workspace.dependencies.{dep}] enables default features; use an explicit path dependency"
                            )
    print("semantic boundaries: FindingFacts, source-IDs, fail-closed archive-web, and EngineSpec ratchets verified")


def main():
    verify_semantic_boundaries()
    for package, forbidden in sorted(default_rules().items()):
        verify(package, None, forbidden)
    for features, forbidden in engine_compositions():
        verify("culprit-engine", features, forbidden)
        if features.startswith("warehouse-"):
            verify_read_features("culprit-engine", features)
    for package, forbidden in sorted(read_adapter_rules().items()):
        verify(package, "", forbidden)
        verify_read_features(package, "")
    verify_read_features("culprit-app")
    verify_read_features("culprit-archive-web")
    verify(
        "culprit-archive-web",
        "",
        {"culprit-engine", "culprit-collector", "culprit-querylog", "keyring", "process-wrap", "dirs", "toml"}
        | CLOUD | SOURCES | PGWIRE_SHARED | AUTHENTICATION | LOCAL_DATABASE_FILES | DATABASE_DRIVERS,
    )
    verify_read_features("culprit-archive-web", "")
    verify_no_telemetry_feature("culprit-read", "")
    verify("culprit-read", "", {"roxmltree"})
    verify("culprit-core", "", {"roxmltree"})
    for package in sorted({"culprit-auth"} | AUTHENTICATION | NOTIFICATIONS):
        verify_no_telemetry_feature(package)
    verify_portable_graphs()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--portable", action="store_true", help="Check only pure Plans/Wasm normal/build graphs and standalone selection")
    mode.add_argument("--wasm-artifacts", action="store_true", help="Verify the actual built standalone browser distribution")
    mode.add_argument("--plan-viewer-artifacts", action="store_true", help="Verify the built @culpritsql/plan-viewer React distribution")
    options = parser.parse_args()
    if options.wasm_artifacts:
        verify_wasm_artifacts()
    elif options.plan_viewer_artifacts:
        verify_plan_viewer_artifacts()
    elif options.portable:
        verify_portable_graphs()
    else:
        main()
