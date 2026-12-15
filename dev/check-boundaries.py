#!/usr/bin/env python3
"""Verify resolved normal/build graphs; test/dev dependency composition is deliberately separate."""
import argparse
import ast
import hashlib
import json
import posixpath
import re
import runpy
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import NamedTuple

from boundary_driver_reads import verify_driver_reads
from boundary_pgwire import verify_pgwire_drivers
from boundary_rust import (
    ATTR, BRACES, BRACKETS, DECL, FOLLOWING_ATTRIBUTE, MOD, PARENTHESES, PATH, PATH_ATTR, RUST_TOKENS, TEST_ATTR, USE,
    RustNames, RustSources, after_balanced, blank_ranges, cfg_without_tests, comma_separated, containing_block,
    import_paths, item_end, manifest_site, mask_tokens, module_item_surface, module_surface, modules_in_file,
    path_parts, production_source, rust_ascii_string, rust_string_literals, without_doc_attributes,
)
from boundary_secrets import ACCESS_METHODS, GRAPH_LIMIT, secret_access_ceilings, verify_secret_holders
from boundary_test_home import verify_test_workspaces
from boundary_typescript import TypeScriptSource
from browser_inputs import BrowserInputs, export_map
from catalog import BROWSER_CATALOG_RAW, browser_catalog_source_dirs
import catalog_ownership
import driver_safety_inputs

ROOT = Path(__file__).resolve().parent.parent


def source_packages(root):
    stranded = next((root / "crates/providers").rglob("*.rs"), None)
    if stranded:
        raise RuntimeError(f"{stranded.relative_to(root)} has no engine provider owner")
    providers = set()
    for manifest in (root / "crates").rglob("Cargo.toml"):
        name = tomllib.loads(manifest.read_text()).get("package", {}).get("name", "")
        path = manifest.relative_to(root)
        if path.match("crates/engines/*/provider/Cargo.toml"):
            expected = f"culprit-{manifest.parents[1].name}-provider"
            if name != expected:
                raise RuntimeError(f"{path} must declare package {expected}")
            providers.add(name)
        elif name.startswith("culprit-") and name.endswith("-provider"):
            engine = name.removeprefix("culprit-").removesuffix("-provider")
            raise RuntimeError(f"{name} must live at crates/engines/{engine}/provider/Cargo.toml")
    if not providers:
        raise RuntimeError("no source-provider manifests found")
    return providers


ROSTER_GENERATOR = runpy.run_path(str(ROOT / "dev/engine-roster.py"))
ROSTER_PATH = Path("crates/culprit-portable-roster")
ROSTER_PACKAGE = "culprit-portable-roster"
FAMILY_PACKAGE = "culprit-postgres-family-portable"
FAMILY_PATH = Path("crates/engines/postgres-family/portable")
FAMILY_CLIENTS = {"postgres", "yugabyte"}
MODEL_PACKAGE = "culprit-model"


def roster_manifest(root):
    path = root / ROSTER_PATH / "engines.toml"
    try:
        return ROSTER_GENERATOR["parse_manifest"](tomllib.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as error:
        raise RuntimeError(f"{path}: {error}") from error


BUILTIN_MANIFEST = roster_manifest(ROOT)
PORTABLE_ENGINE_PACKAGES = {owner.package for owner in BUILTIN_MANIFEST.owners} | {FAMILY_PACKAGE}

SOURCES = source_packages(ROOT)
PGWIRE_SHARED = {"culprit-pgwire", "culprit-pgwire-host"}
PGWIRE_CONSUMERS = {"culprit-postgres-provider", "culprit-yugabyte-provider"}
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
WAREHOUSE_FORBIDDEN_ADAPTERS = STORES | RECOVERY | AUTHENTICATION | NOTIFICATIONS
# Replay receives the registered projection from its caller. It must not run a separate check registry.
SYNTHESIS_FORBIDDEN_CHECKS = {"culprit-checks", "culprit-check-kit"}
COLLECTION_HOSTS = {"culprit-collector", "culprit-collector-host"}
FLEET = STORES | RECOVERY | COLLECTION_HOSTS
LOCAL_DATABASE_FILES = {"tempfile", "rusqlite"}
WASM_TARGET = "wasm32-unknown-unknown"
WASM_STACK_BYTES = 32 * 1024 * 1024
# The browser catalog package has about 25,000 bytes of headroom.
# Raw executable bytes, including all six engines. Allow compiler variation
# without losing the saving from the streaming plan reader.
WASM_MAX_BYTES = 3_200_000
# These connection-only strings were linked when a plan parser used PROFILE.
WASM_CONNECTION_MARKERS = (b"trustServerCertificateCA", b"hostNameInCertificate",
                           b"Enterprise Edition: Core-based Licensing (64-bit)")
PORTABLE_OWNERS = {
    "culprit-plans": {MODEL_PACKAGE},
    "culprit-wasm": {MODEL_PACKAGE, "culprit-plans", ROSTER_PACKAGE} | PORTABLE_ENGINE_PACKAGES,
}
DATABASE_DRIVERS = {"tiberius", "tokio-postgres", "postgres-protocol", "postgres-types", "mysql_async",
                    "mysql_common", "sqlx", "sqlx-core", "sqlx-mysql", "sqlx-postgres", "sqlx-sqlite",
                    "rusqlite", "libsqlite3-sys"}
NATIVE_IO = {"tokio", "tokio-util", "reqwest", "hyper", "object_store", "azure_core", "aws-config",
             "aws-sdk-s3", "ssh2", "openssh", "libssh2-sys"}
PROCESS_HELPER_CRATES = {"duct", "xshell", "async-process", "cmd_lib"}
DRIVER_STREAM = "culprit-driver-stream"
PORTABLE_FORBIDDEN = ({DRIVER_STREAM} | FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES |
                      DATABASE_DRIVERS | NATIVE_IO | PROCESS_HELPER_CRATES |
                      {"culprit-core", "culprit-auth", "culprit-http", "culprit-process", "process-wrap", "culprit-read", "culprit-admission", "culprit-evidence", "culprit-synthesis", "culprit-warehouse", "culprit-workspace", "culprit-checks"})
WASM_MODEL_ROOTS = {"Plan", "PlanDiff", "Deadlock", "Engine", "ExportFile", "ExportFormat",
                    "ExportOptions", "ExtendedEventsBatch", "ExtendedEventsFormat", "NativeLogLimits", "Error",
                    "PlanFormat", "PlanRule", "PortablePlan", "AnyNativePlan",
                    "TablePreviewOptions", "PreparedEditorSql", "CapturedEditorQuery", "EditorPreview"}
FOUNDATION_LAYERS = {
    "culprit-model": {"culprit-engine-owners-derive"},
    "culprit-http": {"culprit-model"},
    "culprit-process": {"culprit-model", "culprit-protocol", "culprit-auth"},
    "culprit-protocol": {"culprit-model"},
    "culprit-read": {"culprit-model", "culprit-protocol"},
    DRIVER_STREAM: {"culprit-model", "culprit-protocol", "culprit-read"},
    "culprit-pgwire": {"culprit-model", "culprit-protocol", "culprit-read"},
    "culprit-admission": {"culprit-model", "culprit-protocol"},
    "culprit-check-kit": {"culprit-model", "culprit-plans", "culprit-protocol"},
    "culprit-mssql": {"culprit-model", "culprit-plans", "culprit-protocol", "culprit-check-kit"},
}
MSSQL_KNOWLEDGE_SCOPE = "engines/mssql/knowledge"
KNOWLEDGE_IO = DATABASE_DRIVERS | NATIVE_IO | LOCAL_DATABASE_FILES | {"dirs", "same-file", "ureq", "walkdir", "culprit-process", "process-wrap"}
ALL_FEATURES = object()

FINAL_SERVICES = COLLECTION_HOSTS | {"culprit-evidence", "culprit-checks", "culprit-synthesis", "culprit-warehouse"}
FINAL_LOWER = {DRIVER_STREAM, "culprit-http", "culprit-process", "culprit-read", "culprit-admission", "culprit-auth", "culprit-check-kit", "culprit-protocol"} | AUTHENTICATION
ENGINE_NEUTRAL_ROOTS = FINAL_SERVICES | FINAL_LOWER | {"culprit-querylog"}
# Model and Plans have dedicated source rules. Their dependency graphs must
# also stay independent of any installed engine, including optional codecs.
ENGINE_NEUTRAL_GRAPHS = ENGINE_NEUTRAL_ROOTS | {MODEL_PACKAGE, "culprit-plans"}
# Cloud adapters map actual vendor product identifiers to portable engine IDs.
FINAL_ROOTS = ENGINE_NEUTRAL_GRAPHS | CLOUD
ISOLATED_PROVIDERS = {
    "culprit-clickhouse-provider": {
        "culprit-clickhouse-knowledge", "culprit-clickhouse-portable",
        "culprit-check-kit", "culprit-http", "culprit-model", "culprit-protocol", "culprit-read",
    },
    "culprit-sqlite-provider": {
        "culprit-sqlite-knowledge", "culprit-sqlite-portable",
        "culprit-check-kit", "culprit-model", "culprit-protocol", "culprit-read",
    },
}
ISOLATED_PROVIDERS["culprit-mssql-provider"] = {
    "culprit-mssql", "culprit-mssql-portable", "culprit-admission",
    "culprit-check-kit", "culprit-model", "culprit-plans", "culprit-protocol", "culprit-read",
}
ISOLATED_PROVIDERS["culprit-mysql-provider"] = {
    "culprit-mysql-knowledge", "culprit-mysql-portable", "culprit-admission",
    "culprit-check-kit", "culprit-model", "culprit-plans", "culprit-protocol", "culprit-read",
}
ISOLATED_PROVIDERS["culprit-yugabyte-provider"] = {
    "culprit-yugabyte-knowledge", "culprit-yugabyte-portable", "culprit-postgres-family-knowledge",
    "culprit-postgres-family-portable", "culprit-pgwire-host", "culprit-pgwire", "culprit-plans",
    "culprit-check-kit", "culprit-model", "culprit-protocol", "culprit-read",
}
ISOLATED_PROVIDERS["culprit-postgres-provider"] = {
    "culprit-postgres-knowledge", "culprit-postgres-portable", "culprit-postgres-family-knowledge",
    "culprit-postgres-family-portable", "culprit-pgwire-host", "culprit-pgwire", "culprit-plans",
    "culprit-check-kit", "culprit-model", "culprit-protocol", "culprit-read",
}
PGWIRE_HOST = "culprit-pgwire-host"
STREAM_CONSUMERS = {"culprit-mssql-provider", "culprit-mysql-provider", PGWIRE_HOST}
# PostgreSQL and YugabyteDB reach the channel through their host. Only the
# host owns row delivery on their behalf.
for provider in (STREAM_CONSUMERS - {PGWIRE_HOST}) | PGWIRE_CONSUMERS:
    ISOLATED_PROVIDERS[provider].add(DRIVER_STREAM)
PGWIRE_HOST_TEST_OWNERS = {"culprit-postgres-portable", "culprit-yugabyte-portable", "culprit-postgres-family-portable"}
ISOLATED_SOURCE_DEPENDENCIES = {
    **ISOLATED_PROVIDERS,
    PGWIRE_HOST: {DRIVER_STREAM, "culprit-pgwire", "culprit-read", "culprit-model", "culprit-protocol"},
}
FINAL_SELECTIONS = ((None, None), ("", None), (ALL_FEATURES, None), (ALL_FEATURES, "all"))
WAREHOUSE_TARGETS = ("aarch64-apple-darwin", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu")
WAREHOUSE_GUARD = ROOT / "dev/warehouse-read-boundary.py"
WAREHOUSE_READER_BASE = {"culprit-evidence", "culprit-synthesis", "culprit-read"}


def tree_output(package, features, output_format, target=None, *, incoming=False, edges="normal,build"):
    # None proves the shipped default package. An explicit empty selection proves the adapter's read-only build.
    selection = []
    if features is ALL_FEATURES:
        selection = ["--all-features"]
    elif features is not None:
        selection = ["--no-default-features"]
        if features:
            selection += ["--features", features]
    if target is not None:
        selection += ["--target", target]
    scope = ["--workspace", "--invert", package, "--depth", "1"] if incoming else ["--package", package]
    result = subprocess.run(
        ["cargo", "tree", "--color", "never", "--locked", *scope, "--edges", edges,
         "--prefix", "none", "--format", output_format, *selection], cwd=ROOT, check=True, text=True, capture_output=True)
    return result.stdout.splitlines()


def package_names(lines):
    return {line.split()[0] for line in lines if line.strip()}


def dependencies(package, features=None, target=None, *, edges="normal,build"):
    return package_names(tree_output(package, features, "{p}", target, edges=edges)) - {package}


def feature_names(enabled):
    # Cargo marks repeated nodes after the format string, including after {f}, and CARGO_TERM_COLOR=always wraps (*) in ANSI SGR codes.
    clean = re.sub(r"\x1b\[[0-9;]*m", "", enabled)
    features = clean.strip().removesuffix("(*)")
    return {feature.strip() for feature in features.split(",") if feature.strip()}


def adapter_features(graph):
    result = {}
    for line in graph:
        identity, _, enabled = line.partition("|")
        if identity.strip() and (adapter := identity.split()[0]) in STORES | RECOVERY:
            result.setdefault(adapter, set()).update(feature_names(enabled))
    return result


def verify_runtime_features(package):
    # External crates can activate Tokio features beyond the workspace's direct requests.
    for line in tree_output(package, ALL_FEATURES, "{p}|{f}", "all"):
        identity, _, enabled = line.partition("|")
        if identity.split()[:1] == ["tokio"]:
            for feature in sorted(feature_names(enabled) & {"net", "rt-multi-thread", "process"}):
                raise RuntimeError(f"{package} enables tokio/{feature} through its resolved dependencies")


def verify_read_features(package, features=None, *, target=None, graph=None):
    if graph is None:
        graph = tree_output(package, features, "{p}|{f}", target)
    for adapter, enabled in adapter_features(graph).items():
        if leaks := {"default", "write"} & enabled:
            raise RuntimeError(f"{package} enables ingestion features on {adapter}: {', '.join(sorted(leaks))}")
    print(f"{package}: warehouse and recovery adapters have read-only features")


def default_rules():
    lower_than_synthesis = {"culprit-workspace", "culprit-warehouse", "culprit-synthesis"}
    archive_host_forbidden = COLLECTION_HOSTS | {"culprit-read", DRIVER_STREAM, "culprit-workspace", "culprit-querylog", "keyring", "dirs", "toml"}
    rules = {
        "culprit-mcp": FLEET | NOTIFICATIONS | {"culprit-warehouse"},
        "culprit-app": COLLECTION_HOSTS | NOTIFICATIONS,
        "culprit-archive-web": archive_host_forbidden | CLOUD | SOURCES | PGWIRE_SHARED | LOCAL_DATABASE_FILES | DATABASE_DRIVERS | NOTIFICATIONS,
        "culprit-warehouse": archive_host_forbidden | {"culprit-process", "process-wrap"} | CLOUD | SOURCES | PGWIRE_SHARED | LOCAL_DATABASE_FILES | DATABASE_DRIVERS | WAREHOUSE_FORBIDDEN_ADAPTERS,
        "culprit-pgwire": SOURCES | FLEET | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis,
        "culprit-pgwire-host": SOURCES | FLEET | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis,
        "culprit-synthesis": (
            SYNTHESIS_FORBIDDEN_CHECKS | FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES |
            DATABASE_DRIVERS | {"reqwest", "hyper", "object_store", "azure_core", "aws-config", "aws-sdk-s3",
                                "ssh2", "openssh", "libssh2-sys", "keyring", "culprit-process", "process-wrap", "ureq",
                                "culprit-auth", "culprit-warehouse", "culprit-workspace"}
        ),
    }
    for package in SOURCES:
        sibling_sources = SOURCES - {package}
        extra_wire = set() if package in PGWIRE_CONSUMERS else PGWIRE_SHARED
        rules[package] = sibling_sources | extra_wire | FLEET | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis
    rules.update({package: SOURCES | PGWIRE_SHARED | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis for package in STORES | RECOVERY})
    rules.update({package: FLEET | CLOUD | SOURCES | PGWIRE_SHARED | NOTIFICATIONS | {"roxmltree", "culprit-process", "process-wrap"} | lower_than_synthesis for package in AUTHENTICATION})
    rules.update({package: FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | {"roxmltree", "culprit-process", "process-wrap"} | lower_than_synthesis
                  for package in ("culprit-read", DRIVER_STREAM)})
    rules["culprit-core"] = (
        FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES | DATABASE_DRIVERS
        | {"culprit-read", DRIVER_STREAM, "roxmltree", "culprit-process", "process-wrap"} | lower_than_synthesis
    )
    rules["culprit-checks"] = (
        FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | lower_than_synthesis
        | {"culprit-core", "culprit-mssql", "culprit-process", "process-wrap"}
        | {f"culprit-{owner}-knowledge" for owner in (*ENGINE_DIRS, "postgres-family")}
    )
    rules["culprit-auth"] = FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | {"roxmltree", "culprit-process", "process-wrap"} | lower_than_synthesis
    rules["culprit-http"] = (
        FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES |
        DATABASE_DRIVERS | {"roxmltree", "culprit-auth", "culprit-process", "process-wrap", "culprit-evidence", "culprit-checks", "culprit-read", "culprit-core"}
        | lower_than_synthesis
    )
    rules["culprit-process"] = (
        FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES |
        DATABASE_DRIVERS | {"roxmltree", "ureq", "culprit-http", "culprit-evidence", "culprit-checks", "culprit-read", "culprit-core"}
        | lower_than_synthesis
    )
    collector_forbidden = (
        STORES | RECOVERY | CLOUD | SOURCES | PGWIRE_SHARED | AUTHENTICATION | NOTIFICATIONS
        | lower_than_synthesis | {"culprit-core", "culprit-portable-roster", "culprit-process", "process-wrap"}
    )
    rules["culprit-collector"] = collector_forbidden | {"culprit-collector-host"}
    rules["culprit-collector-host"] = collector_forbidden
    discovery_forbidden = FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis | {"culprit-core"}
    rules["culprit-cloud"] = discovery_forbidden
    rules["culprit-querylog"] = discovery_forbidden | CLOUD | {"culprit-auth", "culprit-process", "process-wrap"}
    rules["culprit-evidence"] = FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES | {"culprit-auth", "culprit-http", "culprit-process", "process-wrap"} | lower_than_synthesis
    notify_forbidden = (FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | LOCAL_DATABASE_FILES | DATABASE_DRIVERS |
                        {"culprit-evidence", "culprit-checks", "culprit-http", "culprit-process", "process-wrap", "ureq", "reqwest", "hyper", "roxmltree"} | lower_than_synthesis)
    for package in NOTIFICATIONS:
        sibling_sinks = NOTIFICATIONS - {"culprit-notify", package}
        rules[package] = notify_forbidden | sibling_sinks
    # On Linux, keyring's Secret Service D-Bus backend (zbus) pulls async-process into workspace front doors;
    # verify_process_spawn_boundary still forbids direct/workspace declarations of async-process everywhere.
    keychain_front_doors = {"culprit-app", "culprit-mcp"}
    for package in list(rules):
        forbidden_helpers = (
            PROCESS_HELPER_CRATES - {"async-process"} if package in keychain_front_doors else PROCESS_HELPER_CRATES
        )
        rules[package] = rules[package] | forbidden_helpers
    return rules


def engine_compositions():
    read_only = COLLECTION_HOSTS | SOURCES | PGWIRE_SHARED | AUTHENTICATION | LOCAL_DATABASE_FILES | NOTIFICATIONS
    return [
        ("store-clickhouse,recovery-s3", {"culprit-store-adx", "culprit-blob-azure"} | NOTIFICATIONS),
        ("store-adx,recovery-azure", {"culprit-store-clickhouse", "culprit-blob-s3"} | NOTIFICATIONS),
        ("warehouse-clickhouse,evidence-s3", read_only | {"culprit-store-adx", "culprit-blob-azure"}),
        ("warehouse-adx,evidence-azure", read_only | {"culprit-store-clickhouse", "culprit-blob-s3"}),
    ]


def read_adapter_rules():
    forbidden = (
        COLLECTION_HOSTS | {"culprit-read", DRIVER_STREAM, "culprit-workspace"}
        | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES
    )
    return {package: forbidden | ((STORES | RECOVERY) - {package}) for package in STORES | RECOVERY}


def verify(package, features, forbidden, *, target=None, allowed_workspace=None, edges="normal,build"):
    actual = (dependencies(package, features, target, edges=edges)
              if edges != "normal,build" else dependencies(package, features, target))
    leaked = actual & forbidden
    if allowed_workspace is not None:
        # The model's host-only derive is also present in its consumers' Cargo trees.
        if "culprit-model" in allowed_workspace:
            allowed_workspace = allowed_workspace | FOUNDATION_LAYERS["culprit-model"]
        leaked |= {name for name in actual if name.startswith("culprit-") and name not in allowed_workspace}
    if features is ALL_FEATURES:
        selection = "all features"
    else:
        selection = "default" if features is None else features or "read-only adapter"
    if target is not None:
        selection += f", {target}"
    if leaked:
        raise RuntimeError(f"{package} [{selection}] includes forbidden build dependencies: {', '.join(sorted(leaked))}")
    print(f"{package} [{selection}]: {edges} dependency boundary verified")


def verify_foundation_dependencies(*, include_knowledge=True):
    verify("culprit-engine-owners-derive", ALL_FEATURES, set(), target="all", allowed_workspace=set())
    for package, allowed in FOUNDATION_LAYERS.items():
        if package == "culprit-mssql" and not include_knowledge:
            continue
        forbidden = KNOWLEDGE_IO if package in {"culprit-mssql", MODEL_PACKAGE, "culprit-protocol"} else set()
        if package == "culprit-protocol":
            forbidden |= {"keyring", "process-wrap", "ring"}
        edges = "normal,build,dev" if package in LOWER_TRANSPORT else "normal,build"
        verify(package, ALL_FEATURES, forbidden, target="all", allowed_workspace=allowed, edges=edges)
    verify("culprit-check-kit", ALL_FEATURES, PORTABLE_FORBIDDEN, target="all", edges="normal,build,dev")

    if include_knowledge:
        verify_knowledge_consumers("culprit-mssql", {"culprit-core", "culprit-mssql-provider"})


def verify_knowledge_consumers(package, allowed):
    # Check direct consumers. A front door may reach knowledge through Core or its provider.
    consumers = package_names(tree_output(package, ALL_FEATURES, "{p}", "all", incoming=True)) - {package}
    if forbidden := consumers - allowed:
        raise RuntimeError(f"{package} has forbidden direct normal/build consumers: {', '.join(sorted(forbidden))}")
    print(f"{package}: direct normal/build consumer boundary verified")


def final_knowledge_rules(root):
    knowledge = root / "crates/engines"
    owners = roster_manifest(root).owners
    scopes = {owner.tag: owner.package for owner in owners}
    scopes[FAMILY_PATH.parent.name] = FAMILY_PACKAGE
    packages = {}
    for owner in sorted(scopes):
        manifest = knowledge / owner / "knowledge/Cargo.toml"
        if not manifest.is_file():
            raise RuntimeError(f"missing final knowledge manifest: {manifest.relative_to(root)}")
        packages[owner] = tomllib.loads(manifest.read_text())["package"]["name"]
    if len(set(packages.values())) != len(packages):
        raise RuntimeError("final knowledge package names must be distinct")
    family = FAMILY_PATH.parent.name
    for owner, package in packages.items():
        allowed = {"culprit-model", "culprit-plans", "culprit-protocol", "culprit-check-kit", scopes[owner]}
        if owner == family:
            consumers = {packages[client] for client in FAMILY_CLIENTS}
        else:
            consumers = {"culprit-core", f"culprit-{owner}-provider"}
            if owner in FAMILY_CLIENTS:
                allowed |= {packages[family], scopes[family]}
        yield owner, package, allowed, consumers


# Concrete adapters link at composition roots. Archive Web shares Workspace's
# store registry, which alone also composes readers and their authentication.
STORE_REGISTRY = "culprit-store-registry"
READER_ADAPTER_PREFIXES = ("culprit-store-", "culprit-blob-", "culprit-auth-")


# Only applications that run live scans may pull in Workspace and its installed providers.
# CLI also embeds MCP. A relay at any of these edges would reach every installed driver.
NATIVE_APPLICATIONS = frozenset({"culprit-app", "culprit-cli", "culprit-mcp"})


def verify_direct_owner_dependencies(workspace, knowledge_rules):
    allowed_consumers = {package: consumers for _, package, _, consumers in knowledge_rules}
    # Native paging and connection lifecycle belong to live readers. Cancellation
    # alone must never make evidence, notifications or storage import those readers.
    allowed_consumers["culprit-read"] = SOURCES | {"culprit-workspace", "culprit-pgwire", PGWIRE_HOST, DRIVER_STREAM}
    allowed_consumers[DRIVER_STREAM] = STREAM_CONSUMERS
    allowed_consumers["culprit-workspace"] = NATIVE_APPLICATIONS
    for application in NATIVE_APPLICATIONS:
        allowed_consumers[application] = {"culprit-cli"} if application == "culprit-mcp" else set()
    for owner in workspace.packages:
        if owner in SOURCES or owner.startswith("culprit-notify-"):
            allowed_consumers[owner] = {"culprit-workspace"}
        elif owner != STORE_REGISTRY and owner.startswith(READER_ADAPTER_PREFIXES):
            allowed_consumers[owner] = {"culprit-workspace", STORE_REGISTRY}
    for consumer in workspace.packages:
        for alias, declarations in workspace.dependencies(consumer).items():
            for dependency in declarations:
                owner = dependency.get("package", alias)
                if owner in allowed_consumers and consumer not in allowed_consumers[owner]:
                    raise RuntimeError(f"{consumer} directly depends on {owner} outside its composition boundary")
    if "culprit-core" in workspace.packages:
        for alias, declarations in workspace.dependencies("culprit-core", include_dev=True).items():
            for dependency in declarations:
                owner = dependency.get("package", alias)
                if owner in {"culprit-read", DRIVER_STREAM}:
                    raise RuntimeError(f"culprit-core directly depends on {owner} outside its composition boundary")


PROCESS_FORBIDDEN_PACKAGES = {
    "culprit-warehouse", "culprit-auth", "culprit-http", "culprit-evidence",
    "culprit-synthesis", "culprit-read", DRIVER_STREAM, "culprit-checks",
} | AUTHENTICATION | COLLECTION_HOSTS


def final_forbidden_dependencies(package, knowledge_rules):
    forbidden = {"culprit-core"}
    if package not in {"culprit-read", DRIVER_STREAM}:
        forbidden.add("culprit-read")
    if package != DRIVER_STREAM:
        forbidden.add(DRIVER_STREAM)
    if package == "culprit-protocol":
        forbidden |= KNOWLEDGE_IO | {"keyring", "process-wrap", "ring"}
    if package in ENGINE_NEUTRAL_GRAPHS:
        forbidden |= SOURCES | PORTABLE_ENGINE_PACKAGES | {ROSTER_PACKAGE}
        forbidden.update(owner for _, owner, _, _ in knowledge_rules)
    if package == "culprit-warehouse":
        forbidden |= WAREHOUSE_FORBIDDEN_ADAPTERS
    if package == "culprit-synthesis":
        forbidden |= SYNTHESIS_FORBIDDEN_CHECKS
    if package in COLLECTION_HOSTS:
        forbidden.add("culprit-workspace")
    if package in PROCESS_FORBIDDEN_PACKAGES:
        forbidden |= {"culprit-process", "process-wrap"}
    return forbidden


# Some of these packages remain reachable through legitimate transitive consumers.
# Check the direct edge under the feature that actually uses it.
FEATURE_OWNED_DEPENDENCIES = {
    "culprit-postgres-portable": {"plan-codecs": {"serde_json"}},
    "culprit-yugabyte-portable": {"plan-codecs": {"serde_json"}},
    "culprit-yugabyte-provider": {"native-test-support": {"culprit-pgwire"}},
    "culprit-mssql-provider": {"native-test-support": {"culprit-plans", "serde"}},
    "culprit-workspace": {"clickhouse": {"culprit-clickhouse-portable"}},
}


def notification_selections():
    yield "notify", {"culprit-notify"}
    for sink in sorted(NOTIFICATIONS - {"culprit-notify"}):
        yield sink.removeprefix("culprit-"), {"culprit-notify", sink}
    yield "notify-all", NOTIFICATIONS


def verify_notification_selection(selected, actual, expected):
    stores = {STORE_REGISTRY, "culprit-warehouse", "culprit-synthesis"} | STORES | RECOVERY
    if leaked := actual & stores:
        raise RuntimeError(f"culprit-workspace {selected} includes unrequested storage: {sorted(leaked)}")
    adapters = {name for name in actual if name == "culprit-notify" or name.startswith("culprit-notify-")}
    if adapters != expected:
        raise RuntimeError(f"culprit-workspace {selected} notification adapters {sorted(adapters)}, expected {sorted(expected)}")


def verify_feature_dependencies(workspace):
    for package, rules in FEATURE_OWNED_DEPENDENCIES.items():
        if package not in workspace.packages:
            continue
        # Cargo features are additive. A normal edge has either an unconditional declaration
        # or a single enabling feature, even when it is hidden behind an alias or a relay.
        selections = [()] + [(feature,) for feature in workspace.all_features(package)]
        for selected in selections:
            enabled, direct = workspace.direct_requests(package, selected)
            for owner, dependencies in rules.items():
                if owner not in enabled and (leaked := dependencies & direct.keys()):
                    raise RuntimeError(f"{package} {selected} directly requests {sorted(leaked)} without {owner}")

    if "culprit-workspace" in workspace.packages and "notify" in workspace.all_features("culprit-workspace"):
        for feature, expected in notification_selections():
            for selected in ((feature,), ("default", feature)):
                verify_notification_selection(selected, workspace.closure(selected).keys(), expected)


def verify_final_manifest_graphs(workspace, roots, knowledge_rules):
    for package in sorted(roots | {package for _, package, _, _ in knowledge_rules}):
        if package not in workspace.packages:
            raise RuntimeError(f"missing final package: {package}")
        forbidden = final_forbidden_dependencies(package, knowledge_rules)
        for features in ((), ("default",), workspace.all_features(package)):
            workspace.reject_dependencies(package, features, forbidden)
    rules = default_rules()
    for package in ("culprit-core", "culprit-archive-web"):
        if package in workspace.packages:
            all_features = workspace.all_features(package)
            selections = [(), ("default",), all_features]
            if package == "culprit-core" and "native-plan-codecs" in all_features:
                selections.append(tuple(feature for feature in all_features if feature != "native-plan-codecs"))
            for features in selections:
                forbidden = rules[package] - (
                    {"roxmltree"} if package == "culprit-core" and "native-plan-codecs" in features else set()
                )
                workspace.reject_dependencies(package, features, forbidden)
    verify_direct_owner_dependencies(workspace, knowledge_rules)
    verify_feature_dependencies(workspace)


def verify_sqlite_knowledge_manifests(workspace, knowledge_rules):
    _, package, allowed, _ = next(rule for rule in knowledge_rules if rule[0] == "sqlite")
    allowed = allowed | {package} | FOUNDATION_LAYERS[MODEL_PACKAGE]
    for features in ((), ("default",), workspace.all_features(package)):
        closure = workspace.closure(features, package=package)
        forbidden = set(closure) & KNOWLEDGE_IO
        forbidden |= {name for name in closure if name.startswith("culprit-") and name not in allowed}
        if forbidden:
            raise RuntimeError(f"{package} {features}: forbidden manifest dependencies {', '.join(sorted(forbidden))}")


def verify_isolated_source_manifests(workspace):
    for package, dependencies in ISOLATED_SOURCE_DEPENDENCIES.items():
        if package not in workspace.packages:
            raise RuntimeError(f"missing isolated source package: {package}")
        allowed = dependencies | {package} | FOUNDATION_LAYERS[MODEL_PACKAGE]
        for features in ((), ("default",), workspace.all_features(package)):
            closure = workspace.closure(features, package=package)
            leaked = {name for name in closure if name.startswith("culprit-") and name not in allowed}
            if leaked:
                raise RuntimeError(f"{package} {features}: forbidden manifest dependencies {', '.join(sorted(leaked))}")


def verify_provider_graphs(root):
    for manifest in sorted(root.glob("crates/engines/*/provider/Cargo.toml")):
        package = tomllib.loads(manifest.read_text())["package"]["name"]
        for features, target in FINAL_SELECTIONS:
            verify(package, features, {"culprit-core", "culprit-portable-roster"}, target=target,
                   allowed_workspace=ISOLATED_PROVIDERS.get(package), edges="normal,build,dev")


def verify_final_graphs(root=ROOT):
    knowledge_rules = list(final_knowledge_rules(root))
    workspace_guard = runpy.run_path(str(root / "dev/warehouse-read-boundary.py"))
    workspace = workspace_guard["Workspace"](root)
    verify_final_manifest_graphs(workspace, FINAL_ROOTS | STORES | RECOVERY, knowledge_rules)
    verify_isolated_source_manifests(workspace)
    verify_sqlite_knowledge_manifests(workspace, knowledge_rules)
    verify_warehouse_reader_manifests(workspace_guard, workspace)
    verify_provider_graphs(root)
    for features, target in FINAL_SELECTIONS:
        transport = ISOLATED_SOURCE_DEPENDENCIES[PGWIRE_HOST]
        verify(PGWIRE_HOST, features, set(), target=target, allowed_workspace=transport)
        verify(PGWIRE_HOST, features, set(), target=target, allowed_workspace=transport | PGWIRE_HOST_TEST_OWNERS,
               edges="normal,build,dev")
    for package in sorted(FINAL_ROOTS):
        forbidden = final_forbidden_dependencies(package, knowledge_rules)
        for features, target in FINAL_SELECTIONS:
            verify(package, features, forbidden, target=target)
            if package == "culprit-warehouse":
                verify_read_features(package, features, target=target)
    rules = default_rules()
    for package in ("culprit-core", "culprit-archive-web"):
        for features, target in FINAL_SELECTIONS:
            forbidden = rules[package] - (
                {"roxmltree"} if package == "culprit-core" and features is ALL_FEATURES else set()
            )
            verify(package, features, forbidden, target=target)
            if package == "culprit-archive-web":
                verify_read_features(package, features, target=target)
    adapter_rules = read_adapter_rules()
    for package in sorted(STORES | RECOVERY):
        verify(package, "", adapter_rules[package] | {"culprit-core"}, target="all")
        verify_read_features(package, "", target="all")
    verify_warehouse_compositions(workspace_guard)
    for package in workspace_guard["RUNTIME_CONSUMERS"]:
        verify_runtime_features(package)
    for feature, expected in notification_selections():
        verify_notification_selection(feature, dependencies("culprit-workspace", feature), expected)
    for _, package, allowed, consumers in knowledge_rules:
        for features, target in FINAL_SELECTIONS:
            verify(package, features, KNOWLEDGE_IO | {"culprit-core"}, target=target, allowed_workspace=allowed)
        verify_knowledge_consumers(package, consumers)
    verify_final_source(root, RustSources(root, strict=True), knowledge_rules)


def verify_final_source(root, rust, knowledge_rules):
    for owner, _, _, _ in knowledge_rules:
        accepted = FAMILY_CLIENTS if owner == FAMILY_PATH.parent.name else {owner}
        directory = root / "crates/engines" / owner / "knowledge"
        if sites := list(foundation_engine_sites(root, directory, rust, owners=accepted)):
            raise RuntimeError("\n".join(sites))
    verify_final_engine_sources(root, rust)


def verify_warehouse_compositions(guard):
    # Check shipped targets separately. Cargo's all-target graph can join mutually
    # exclusive edges, such as a Unix keyring backend and its Windows socket adapter.
    for target in WAREHOUSE_TARGETS:
        verify_warehouse_target(guard, target)


def require_warehouse_reader_packages(features, packages, adapters, graph):
    if missing := (WAREHOUSE_READER_BASE | adapters) - packages:
        raise RuntimeError(f"{features} [{graph}]: missing read dependencies: {', '.join(sorted(missing))}")


def verify_warehouse_reader_manifests(guard, workspace):
    for selected in guard["READ_FEATURES"]:
        require_warehouse_reader_packages(
            ",".join(selected), workspace.closure(selected).keys(), guard["selected_adapters"](selected), "manifest",
        )


def verify_warehouse_target(guard, target):
    for selected in guard["READ_FEATURES"]:
        features = ",".join(selected)
        graph = tree_output("culprit-workspace", features, "{p}|{f}", target)
        packages = package_names(line.partition("|")[0] for line in graph)
        adapters = guard["selected_adapters"](selected)
        forbidden = guard["FORBIDDEN"] | ((STORES | RECOVERY) - adapters)
        if leaks := packages & forbidden:
            raise RuntimeError(f"{features} [{target}]: forbidden read dependencies: {', '.join(sorted(leaks))}")
        require_warehouse_reader_packages(features, packages, adapters, target)
        verify_read_features("culprit-workspace", features, target=target, graph=graph)
    for selected, store, recovery in guard["WRITER_FEATURES"]:
        features = ",".join(selected)
        graph = tree_output("culprit-workspace", features, "{p}|{f}", target)
        packages = package_names(line.partition("|")[0] for line in graph)
        enabled = adapter_features(graph)
        if "culprit-collector" not in packages or any("write" not in enabled.get(name, ()) for name in (store, recovery)):
            raise RuntimeError(f"{features} [{target}]: missing resolved collector or writer adapter features")
        if set(enabled) - {store, recovery}:
            raise RuntimeError(f"{features} [{target}]: unexpected resolved writer adapters")


def verify_final_engine_sources(root, rust):
    for path in sorted((root / "crates").rglob("Cargo.toml")):
        manifest = tomllib.loads(path.read_text())
        if manifest.get("package", {}).get("name") in ENGINE_NEUTRAL_ROOTS | {"culprit-plans"}:
            if sites := list(foundation_engine_sites(root, path.parent, rust)):
                raise RuntimeError("\n".join(sites))


def verify_owner_derive_target(root=ROOT):
    derive = "culprit-engine-owners-derive"
    manifest = root / "crates/culprit-model/engine-owners-derive/Cargo.toml"
    if tomllib.loads(manifest.read_text()).get("lib", {}).get("proc-macro") is not True:
        raise RuntimeError(f"{derive} must be a host proc-macro target")
    consumers = package_names(tree_output(derive, ALL_FEATURES, "{p}", "all", incoming=True)) - {derive}
    if consumers != {"culprit-model"}:
        raise RuntimeError(f"{derive} must have only culprit-model as its direct normal/build consumer: {sorted(consumers)}")


ENGINE_OWNER_IMPL = re.compile(r"\bimpl\s*")
OWNER_IMPL_ANGLES = re.compile(r"<|(?<!-)>")


def owner_impl_types(module):
    syntax = module.syntax
    for implementation in ENGINE_OWNER_IMPL.finditer(syntax):
        start = implementation.end()
        if syntax[start:start + 1] == "<":
            start = after_balanced(syntax, start + 1, OWNER_IMPL_ANGLES, "<")
        start = len(syntax) - len(syntax[start:].lstrip())
        if syntax[start:start + 2] == "::":
            start = len(syntax) - len(syntax[start + 2:].lstrip())
        trait = PATH.match(syntax, start)
        if not trait:
            continue
        end = len(syntax) - len(syntax[trait.end():].lstrip())
        if syntax[end:end + 1] == "<":
            end = after_balanced(syntax, end + 1, OWNER_IMPL_ANGLES, "<")
        for_item = re.match(r"\s*for\s+([A-Za-z_]\w*)", syntax[end:])
        if for_item:
            yield implementation.start(), path_parts(trait[0]), for_item[1]


PLAN_OWNER_TYPES = {
    "crates/culprit-model/src/plan/wire.rs": "PlanWire",
    "crates/culprit-model/src/plan/portable.rs": "PortablePlan",
    "crates/culprit-core/src/model/workload/native.rs": "PlanAttachment",
}


def verify_plan_owner_scopes(relative, module, rust):
    """Only independent plans may introduce a second engine inside an admitted snapshot."""
    path = relative.as_posix()
    if path == "crates/culprit-model/engine-owners-derive/src/lib.rs":
        return
    scope = re.compile(r"\bengine_owners\s*\([^)]*\battachment\s*=[^)]*\)|(?:\.|::)\s*in_attachment\b")
    for marker in scope.finditer(module.syntax):
        if marker[0].startswith("engine_owners") and path in PLAN_OWNER_TYPES:
            declaration = re.match(
                r"\s*\]\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+(\w+)",
                module.syntax[marker.end():],
            )
            if declaration and declaration[1] == PLAN_OWNER_TYPES[path]:
                continue
        raise RuntimeError(location(relative, rust.read(module.path).code, module.offset + marker.start(),
                                    "only a typed plan attachment can declare an independent plan owner"))


def verify_engine_owner_implementations(root, rust):
    # The model's scalar and container implementations are infrastructure. Its ID leaf claims itself.
    # This walk covers ordinary handwritten item headers. The derive's expanded fields are checked by rustc.
    for crate in sorted({manifest.parent for manifest in (root / "crates").rglob("Cargo.toml")}
                        | {root / "app/src-tauri"}):
        manifest = crate / "Cargo.toml"
        if not manifest.is_file():
            continue
        rust.load_crate(crate)
        for (loaded, _), modules in rust.target_modules.items():
            if loaded != crate:
                continue
            imports = set()
            for module in modules:
                for use in USE.finditer(module.syntax):
                    end = module.syntax.index(";", use.end())
                    imports.update((path[-1], visible) for path, visible in import_paths(module.syntax[use.end():end])
                                   if path and visible != "*")
            # Reserve the trait's name and follow use aliases, including local imports and reexports in this target.
            # This conservative scan does not expand user-defined macros or resolve other crates' reexport aliases.
            owners = {"EngineOwners"}
            while added := {alias for name, alias in imports if name in owners} - owners:
                owners.update(added)
            for module in modules:
                relative = module.path.relative_to(root)
                verify_plan_owner_scopes(relative, module, rust)
                for offset, path, item in owner_impl_types(module):
                    if path[-1] not in owners:
                        continue
                    if relative.as_posix() == "crates/culprit-model/src/engine_owners.rs":
                        continue
                    if relative.as_posix() == "crates/culprit-model/src/engine.rs" and item == "EngineId":
                        continue
                    raise RuntimeError(location(relative, rust.read(module.path).code, module.offset + offset,
                                                f"handwritten EngineOwners implementation for {item}; derive it instead"))


def verify_retired_telemetry_feature(root=ROOT):
    """Refuse the retired switch in manifests and Rust cfg, including unused declarations."""
    paths = [root / "Cargo.toml", *sorted((root / "crates").rglob("Cargo.toml")),
             root / "app/src-tauri/Cargo.toml"]
    for path in paths:
        if not path.is_file():
            continue
        manifest = tomllib.loads(path.read_text())
        features = manifest.get("features", {})
        requested = [value for entries in features.values() for value in entries]
        entries = list(dependency_entries(manifest))
        # Cargo suppresses an optional dependency's implicit feature when a feature uses dep:alias.
        implicit_telemetry = "dep:telemetry" not in requested and any(
            alias == "telemetry" and isinstance(spec, dict) and spec.get("optional") is True
            for _, _, alias, spec in entries
        )
        dependencies = [spec for _, _, _, spec in entries]
        dependencies.extend(manifest.get("workspace", {}).get("dependencies", {}).values())
        for spec in dependencies:
            if isinstance(spec, dict):
                requested.extend(spec.get("features", ()))
        if ("telemetry" in features or implicit_telemetry
                or any(name == "telemetry" or name.endswith("/telemetry") for name in requested)):
            raise RuntimeError(f"{path.relative_to(root)}: retired telemetry Cargo feature")

    cfg = re.compile(r"\bcfg(?:_attr)?\s*!?\s*\(")
    property_name = re.compile(r"\bfeature\s*=")
    for path in boundary_source_files(root):
        source = path.read_text()
        if "feature" not in source or "cfg" not in source:
            continue
        code = mask_tokens(source)
        syntax = mask_tokens(code, literals=True)
        for attribute in cfg.finditer(syntax):
            end = after_balanced(syntax, attribute.end(), PARENTHESES, "(")
            for prop in property_name.finditer(syntax, attribute.end(), end):
                start = prop.end()
                while start < end and code[start].isspace():
                    start += 1
                value = RUST_TOKENS.match(code, start, end)
                if value and value[0].startswith(('"', 'r')) and rust_ascii_string(value[0]) == "telemetry":
                    raise RuntimeError(location(path.relative_to(root), source, start, "retired telemetry cfg"))


def verify_english_wasm(features, target=None):
    browser_model = False
    for line in tree_output("culprit-wasm", features, "{p}|{f}", target):
        identity, _, enabled = line.partition("|")
        if identity.split() and identity.split()[0] in PORTABLE_OWNERS["culprit-wasm"] | {"culprit-wasm"}:
            if "locales" in feature_names(enabled):
                raise RuntimeError("standalone culprit-wasm enables non-English catalogs")
            if "native-profile" in feature_names(enabled):
                raise RuntimeError(f"standalone culprit-wasm enables native-profile on {identity.split()[0]}")
            if identity.split()[0] == "culprit-model":
                browser_model = "browser-catalog" in feature_names(enabled)
    if browser_model != (target == WASM_TARGET):
        raise RuntimeError("standalone Wasm must select its subset only on the browser target")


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


def browser_crate_paths(root):
    # The same allowlist as the Cargo graph check; locate each member by its manifest name.
    owners = PORTABLE_OWNERS["culprit-wasm"] | {"culprit-wasm"}
    paths = {}
    for manifest in BrowserInputs(root).workspace_manifests():
        name = tomllib.loads(manifest.read_text())["package"]["name"]
        if name in owners:
            paths[name] = manifest.parent.relative_to(root).as_posix() + "/**"
    if missing := owners - paths.keys():
        raise RuntimeError(f"missing browser workspace manifests for {', '.join(sorted(missing))}")
    return set(paths.values())


def compiled_browser_inputs(root):
    root = root.resolve()
    depfile = root / f"target/{WASM_TARGET}/release/culprit_wasm.d"
    _, separator, prerequisites = depfile.read_text().strip().partition(": ")
    if not separator or not prerequisites:
        raise RuntimeError(f"missing build prerequisites in {depfile}")
    inputs = set()
    # Cargo's Make dep-info escapes spaces. Normalize paths through crate-relative include!s.
    for token in re.findall(r"(?:\\ |[^ ])+", prerequisites):
        path = (root / token.replace("\\ ", " ")).resolve()
        if not path.is_relative_to(root) or path.is_relative_to(root / "target") or path.is_dir():
            continue
        if not path.is_file():
            raise RuntimeError(f"missing compiler input {path}")
        inputs.add(path.relative_to(root).as_posix())
    if not inputs:
        raise RuntimeError(f"no workspace source inputs in {depfile}")
    return inputs


def verify_browser_filters(root=ROOT, *, compiled=False):
    required = BrowserInputs(root).filter_inputs() | browser_crate_paths(root)
    if compiled:
        required.update(compiled_browser_inputs(root))
    for workflow in ("wasm-sync.yml", "plan-viewer-sync.yml"):
        path = root / ".github/workflows" / workflow
        if not path.is_file():
            raise RuntimeError(f"missing browser publishing workflow {path}")
        query = "console.log(JSON.stringify(Bun.YAML.parse(await Bun.file(Bun.argv[1]).text()).on?.push?.paths ?? null))"
        filters = json.loads(subprocess.check_output(["bun", "-e", query, str(path)], text=True))
        if not isinstance(filters, list) or any(p.startswith("!") for p in filters):
            raise RuntimeError(f"{workflow}: expected additive on.push.paths for browser inputs")
        # Directory requirements must cover the entire subtree. Match concrete file paths
        # (including workspace notices manifests) with slash-aware globstar semantics.
        match = """
          const [paths, patterns] = JSON.parse(await Bun.stdin.text());
          const globs = patterns.map(pattern => new Bun.Glob(pattern));
          const subtreeRoots = patterns.filter(pattern => pattern.endsWith('/**'))
            .map(pattern => new Bun.Glob(pattern.slice(0, -3)));
          const coversTree = path => {
            const parts = path.slice(0, -3).split('/');
            return parts.some((_, i) => subtreeRoots.some(root => root.match(parts.slice(0, i + 1).join('/'))));
          };
          console.log(JSON.stringify(paths.filter(path => path.endsWith('/**')
            ? !coversTree(path)
            : !globs.some(glob => glob.match(path)))));
        """
        missing = json.loads(subprocess.check_output(["bun", "-e", match], text=True,
                             input=json.dumps([sorted(required), filters])))
        if missing:
            raise RuntimeError(f"{workflow}: on.push.paths missing browser inputs: {', '.join(missing)}")


def verify_portable_graphs():
    verify_retired_telemetry_feature()
    verify_plan_manifests()
    verify_narrow_browser_plan_surface()
    verify_portable_owner_dependencies()
    # Other roots can enable Model's native features without enabling them on a portable owner.
    packages = [MODEL_PACKAGE, *(owner.package for owner in BUILTIN_MANIFEST.owners)]
    subprocess.run(["cargo", "check", "--locked", "--no-default-features", "--features",
                    f"{MODEL_PACKAGE}/native-profile", *(arg for package in packages for arg in ("-p", package))],
                   cwd=ROOT, check=True)
    verify_browser_filters()
    verify_browser_catalog_sources()
    for package, allowed in PORTABLE_OWNERS.items():
        verify(package, ALL_FEATURES, PORTABLE_FORBIDDEN, target="all", allowed_workspace=allowed)
        verify(package, None, PORTABLE_FORBIDDEN, allowed_workspace=allowed)
        verify(package, "", PORTABLE_FORBIDDEN, target=WASM_TARGET, allowed_workspace=allowed)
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


def verify_wasm_model_closure(files, names):
    """Follow the shipped declarations even when every individual digest matches."""
    pending = list(WASM_MODEL_ROOTS)
    reached = set()
    while pending:
        name = pending.pop()
        if name in reached:
            continue
        if name not in names:
            raise RuntimeError(f"missing Wasm model: {name}")
        reached.add(name)
        declaration = files[f"models/{name}.d.ts"].read_text()
        for match in TS_FROM_IMPORT.finditer(declaration):
            dependency = re.fullmatch(r"\./([A-Za-z_][A-Za-z_0-9]*)\.js", match[2])
            if not dependency:
                raise RuntimeError(f"unexpected Wasm model import in {name}: {match[2]}")
            pending.append(dependency[1])
    if extra := names - reached:
        raise RuntimeError(f"unreachable Wasm models: {', '.join(sorted(extra))}")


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
    size = report["artifacts"]["native/culprit_wasm_bg.wasm"]["bytes"]
    if size > WASM_MAX_BYTES:
        raise RuntimeError(f"packaged Wasm is {size} bytes, above the {WASM_MAX_BYTES}-byte budget")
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
    verify_wasm_model_closure(files, set(names))


WASM_CATALOG_MARKER = b"\x1eculprit-browser-catalog.v2\0"


def reject_non_json_constant(spelling):
    raise ValueError(f"{spelling} is not a JSON value")


def unique_json_properties(pairs):
    properties = dict(pairs)
    if len(properties) != len(pairs):
        raise ValueError("duplicate JSON property in browser catalog")
    return properties


def packaged_browser_catalog(wasm):
    frames = list(re.finditer(re.escape(WASM_CATALOG_MARKER) + rb"([0-9]+):", wasm))
    if len(frames) != 1:
        return None
    frame, = frames
    try:
        length = int(frame[1])
        payload = wasm[frame.end():frame.end() + length]
        if len(payload) == length:
            return json.loads(payload.decode("utf-8"), parse_constant=reject_non_json_constant,
                              object_pairs_hook=unique_json_properties)
    except ValueError:
        return None
    return None


def verify_wasm_catalog(root, wasm):
    inputs = BrowserInputs(root)
    keys = inputs.path("wasm", "catalog_keys").read_text().splitlines()
    english = json.loads(inputs.path("viewer", "english").read_text())
    english["_meta"].pop("source_hashes", None)
    expected = {"_meta": english["_meta"], **{key: english[key] for key in keys}}
    # Check the whole byte span the loader parses. Separately count any
    # catalog-shaped objects, including those with different metadata.
    contents = wasm.decode("utf-8", errors="replace")
    decoder = json.JSONDecoder()
    catalogs = []
    for candidate in re.finditer(r'\{\s*"', contents):
        start = candidate.start()
        try:
            catalog, _ = decoder.raw_decode(contents, start)
        except ValueError:
            continue
        if "_meta" in catalog:
            catalogs.append(catalog)
    if packaged_browser_catalog(wasm) != expected or catalogs != [expected]:
        raise RuntimeError("packaged Wasm English messages must match the browser catalog manifest and source wording")


def verify_wasm_artifacts(root=ROOT):
    package = root / "packages/culprit-wasm"
    manifest = json.loads((package / "package.json").read_text())
    exports = {".": {"types": "./pkg/index.d.ts", "import": "./pkg/index.js"}}
    if (manifest.get("type") != "module" or manifest.get("private") is not True
            or manifest.get("files") != ["pkg"] or export_map(manifest) != export_map({"exports": exports})
            or any(manifest.get(name) for name in ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"])):
        raise RuntimeError("Wasm package must expose only its standalone typed ESM entry without runtime packages")
    files = wasm_package_files(package)
    notices = root / "target/licenses/THIRD-PARTY-LICENSES.txt"
    if (not notices.is_file() or notices.stat().st_size == 0
            or notices.read_bytes() != files["THIRD-PARTY-LICENSES.txt"].read_bytes()):
        raise RuntimeError("Wasm distribution must retain the exact shared third-party notices")
    verify_wasm_report(root, files)
    verify_browser_catalog_sources(root)
    binary = files["native/culprit_wasm_bg.wasm"].read_bytes()
    if any(marker in binary for marker in WASM_CONNECTION_MARKERS):
        raise RuntimeError("packaged Wasm contains native connection profile data")
    verify_wasm_catalog(root, binary)
    print("culprit-wasm: closed standalone package, generated models and executable digests verified")


def verify_plan_viewer_artifacts(root=ROOT):
    package = root / "packages/culprit-plan-viewer"
    manifest = json.loads((package / "package.json").read_text())
    exports = {
        ".": {"types": "./pkg/index.d.ts", "import": "./pkg/index.js"},
        "./styles.css": "./pkg/styles.css",
    }
    if (manifest.get("type") != "module" or manifest.get("private") is not True
            or manifest.get("files") != ["pkg"] or export_map(manifest) != export_map({"exports": exports})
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

PORTABLE_OBSERVATION_BODIES = {
    "CatalogCounters",
    "Counter",
    "CounterSample",
    "CounterSet",
    "DeclaredSample",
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
STRUCTURAL_SOURCE_COMPLETIONS = {"Changed", "QueryHistory", "Snapshot", "Verified"}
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


def tag_variant(tag):
    return "".join(word.capitalize() for word in tag.split("-"))


def tag_spellings(tag):
    return {tag, tag.replace("-", "_"), tag_variant(tag)}


ENGINE_DIRS = {owner.tag for owner in BUILTIN_MANIFEST.owners}
ENGINE_MODULES = {tag.replace("-", "_") for tag in ENGINE_DIRS}
ENGINE_VARIANTS = {tag_variant(tag) for tag in ENGINE_DIRS}
ENGINE_NAMES = ENGINE_VARIANTS | {owner.native_variant for owner in BUILTIN_MANIFEST.owners if owner.native_plan_facts}
# A wire tag, Rust module, and type name can all denote the same registered owner.
ENGINE_BY_SPELLING = {
    spelling.lower(): owner.tag
    for owner in BUILTIN_MANIFEST.owners
    for spelling in tag_spellings(owner.tag) | ({owner.native_variant} if owner.native_plan_facts else set())
}
PRODUCT_TAGS = {product for owner in BUILTIN_MANIFEST.owners for product in owner.products}
PRODUCT_NAMES = {tag_variant(tag) for tag in PRODUCT_TAGS} | {"PostgreSql", "Galera", "Ysql", "Docdb"}


def engine_tag(name):
    return ENGINE_BY_SPELLING.get(name.lower(), name.lower())


def alternatives(names):
    return "|".join(re.escape(name) for name in sorted(names))


def legacy_line_source(raw, code):
    """Keep the original line prefix verbatim, including literals and block comments.
    Where the old // split discarded a suffix, recover its actual source, including literal names.
    Both inputs preserve original positions. Only real comments or documented prose may stay blank.
    """
    return re.sub(r"//[^\n]*", lambda m: code[m.start():m.end()], raw)


def rust_line_source(rust, path):
    text = rust.read(path)
    return legacy_line_source(text.raw, without_doc_attributes(text.code))


def legacy_rust_files(directory):
    """The original directory scan includes standalone .rs files regardless of module declarations."""
    for path in sorted(directory.rglob("*.rs")):
        if any(re.search(r"(?:^|_)tests?(?:_|$)", Path(part).stem) for part in path.relative_to(directory).parts):
            continue
        if path.name == "words.rs" and "checks" in path.parts and "views" not in path.parts:
            continue
        yield path


def legacy_typescript_files(directory):
    for path in sorted(directory.rglob("*")):
        if path.suffix in {".ts", ".tsx"} and ".test." not in path.name:
            yield path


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


# A streamed reader's DATASET constant gets its credit from the recipe registration
# naming that dataset. The constant alone does not establish an acquisition route.
DATASET_EMISSION = re.compile(
    r'(?:\bdataset:\s*|(?:TelemetryCollection::Snapshot|plain_snapshot)\(\s*|=>\s*'
    r'|(?:streamed|state)!\(\s*(?:"[^"]+"|read_sources::(?:[a-z_]+::)+[A-Z_]+\.id),\s*)SnapshotDataset::(\w+)'
)


NATIVE_DATASET_ARM = re.compile(r"((?:\w+::\w+)(?:\s*\|\s*\w+::\w+)*)\s*=>\s*(?:SnapshotDataset|DatasetFields)::(\w+)")
SNAPSHOT_BINDER = re.compile(r"\bfn\s+(\w+)\s*\([^{};]*\)\s*->\s*SnapshotDataset\s*\{")
NATIVE_REGISTRATION = re.compile(r'\bRegistration::(snapshot|baseline|investigation)\s*\(\s*"([^"]+)"\s*,')


def catalog_definition_arms(model):
    converter = re.search(r"\bimpl<(\w+)> From<(?:\w+::)*CatalogDefinitionKind> for DatasetFields<\1>\s*\{", model)
    if not converter:
        return ""
    end = after_balanced(model, converter.end(), BRACES, "{")
    return rust_function_body(model[converter.end():end - 1], "from").replace("Self::", "SnapshotDataset::")


def add_dataset_arms(variants, mapping, model):
    if re.search(r"\b\w+::Catalog\((\w+)\)\s*=>\s*\1\.into\(\)", mapping):
        mapping += "\n" + catalog_definition_arms(model)
    for arm in NATIVE_DATASET_ARM.finditer(mapping):
        for selector in re.findall(r"::(\w+)", arm[1]):
            variants.setdefault(selector, set()).add(arm[2])


def native_dataset_bindings(host, provider, model=""):
    """Only credit host bindings that the provider actually calls."""
    variants = {}
    for method in SNAPSHOT_BINDER.finditer(host):
        if not re.search(rf"\b{method[1]}\s*\(", provider):
            continue
        end = after_balanced(host, method.end(), BRACES, "{")
        mapping = host[method.end():end]
        add_dataset_arms(variants, mapping, model)
    for source, target in re.findall(r"\bSelf::(\w+)\s*=>\s*\w+::(\w+)\s*,", provider):
        if target in variants:
            variants.setdefault(source, set()).update(variants[target])
    return variants


def native_reader_exists(provider, name):
    return re.search(rf"\bpub\s+fn\s+{name}\s*(?:<[^;{{}}()]+>\s*)?\(", provider) is not None


def installed_telemetry_delegates(routes, syntax, provider, rust):
    """Trace recipes' explicitly imported telemetry functions through their driver argument."""
    module = routes.with_name("telemetry.rs")
    if not module.is_file():
        return set(), set()
    bodies = {}
    def load_functions(path, namespace):
        code = mask_tokens(rust.read(path).code, literals=True)
        surface = module_surface(code)
        for method in re.finditer(r"\bfn\s+(\w+)\s*\([^;{}]*?\bdriver\s*:[^;{}]*?\{", surface):
            end = after_balanced(code, method.end(), BRACES, "{")
            bodies[(*namespace, method[1])] = code[method.end():end-1]
        return surface

    surface = load_functions(module, ())
    for child in re.findall(r"\bmod\s+(\w+)\s*;", surface):
        path = module.with_suffix("") / f"{child}.rs"
        if path.is_file():
            load_functions(path, (child,))

    def forwards(body):
        for call in re.finditer(r"(?<![.\w:])(\w+(?:::\w+)*)\s*\(\s*driver\s*,", body):
            end = after_balanced(body, body.index("(", call.start()) + 1, PARENTHESES, "(")
            yield tuple(call[1].split("::")), body[call.end():end-1]

    def reaches_native(key, paged, seen):
        if key in seen or key not in bodies:
            return False
        body = bodies[key]
        for call in re.finditer(r"\bdriver\.(\w+)\s*\(\s*", body):
            if paged and not re.match(r"recipe\s*[,)]", body[call.end():]):
                continue
            if native_reader_exists(provider, call[1]):
                return True
        return any((not paged or re.search(r"\brecipe\b", arguments))
                   and reaches_native((*key[:-1], *name), paged, seen | {key})
                   for name, arguments in forwards(body))

    captures, paged_captures = set(), set()
    for statement in USE.finditer(module_surface(syntax)):
        end = syntax.index(";", statement.end())
        for parts, alias in import_paths(syntax[statement.end():end]):
            if parts[:2] != ("super", "telemetry"):
                continue
            prefix = parts[2:]
            for key in bodies:
                if key[:len(prefix)] == prefix:
                    local = "::".join((alias, *key[len(prefix):]))
                    if reaches_native(key, False, set()):
                        captures.add(local)
                    if reaches_native(key, True, set()):
                        paged_captures.add(local)
    return captures, paged_captures


def recipe_module(root, engine, rust, path):
    """Follow a driver's Knowledge import, never an unrelated declaration in the same engine."""
    if not path or path[0] != f"culprit_{engine}_knowledge":
        return ""
    source = (root / "crates/engines" / engine / "knowledge/src").joinpath(*path[1:]).with_suffix(".rs")
    return rust.read(source).code if source.is_file() else ""


def registration_table(code):
    syntax = mask_tokens(code, literals=True)
    table = re.search(r"\bconst REGISTRATIONS\s*:[^=]+?=\s*&\[", syntax)
    if not table:
        return []
    end = after_balanced(syntax, table.end(), BRACKETS, "[")
    return [(code[table.end():end - 1], syntax[table.end():end - 1])]


def installed_route_catalog(root, engine, rust, routes):
    """The host binds a registry re-exported by the selected driver from Knowledge."""
    imported = dict(module_imports(routes)).get("REGISTRATIONS")
    if imported != (f"culprit_{engine}_provider", "recipes", "REGISTRATIONS"):
        return []
    declarations = rust_function_body(routes, "declarations")
    opened = rust_function_body(routes, "open")
    if not (re.fullmatch(r"\s*REGISTRATIONS\.iter\(\)\.map\(bind_descriptor\)\.collect\(\)\s*", declarations)
            and re.search(r"\bREGISTRATIONS\.iter\(\)\.find\(", opened)
            and re.search(r"\bopen_route\(registration\.route,\s*driver,\s*&bounded\)", opened)):
        return []
    driver = root / "crates/engines" / engine / "provider/src/lib.rs"
    if not driver.is_file():
        return []
    exports = mask_tokens(rust.read(driver).code, literals=True)
    module = re.search(r"\bpub use ((?:\w+::)+recipes);", exports)
    return registration_table(recipe_module(root, engine, rust, path_parts(module[1]))) if module else []


def installed_read_catalog(root, engine, rust, provider):
    """The host selects declared reads, then dispatches the same selection to its native driver."""
    if not re.fullmatch(r"\s*telemetry::recipes\(\)\s*", rust_function_body(provider, "declared_reads")):
        return []
    driver = root / "crates/engines" / engine / "provider/src/telemetry/mod.rs"
    if not driver.is_file():
        return []
    native = mask_tokens(rust.read(driver).code, literals=True)
    if not re.fullmatch(r"\s*recipes::read_declarations\(\)\s*", rust_function_body(native, "recipes")):
        return []
    code = recipe_module(root, engine, rust, dict(module_imports(native)).get("recipes"))
    syntax = mask_tokens(code, literals=True)
    if not re.search(r"\bkind:\s*self\.acquisition\s*,", rust_function_body(syntax, "declaration")):
        return []
    declarations = rust_function_body(syntax, "read_declarations")
    if not re.fullmatch(r"\s*REGISTRATIONS\.iter\(\)\.map\(Registration::declaration\)\.collect\(\)\s*", declarations):
        return []
    return registration_table(code)


def installed_dataset_routes(root, engine, provider, rust):
    """Recognize the composition root's installed adapter and its handoff to a real native reader."""
    registry = root / "crates/culprit-workspace/src/registry.rs"
    binding = registry.with_suffix("") / f"{engine}.rs"
    routes = binding.with_suffix("") / "recipes.rs"
    if not all(path.is_file() for path in (registry, binding, routes)):
        return [], set()
    install = mask_tokens(rust.read(registry).code, literals=True)
    adapter = mask_tokens(rust.read(binding).code, literals=True)
    if not re.search(rf"\b{re.escape(engine)}::(?:recipes::)?declarations\s*\(", install):
        return [], set()
    if not re.search(r"\brecipes::open\s*\(", adapter):
        return [], set()
    code = rust.read(routes).code
    syntax = mask_tokens(code, literals=True)
    captures, paged_captures = set(), set()
    if re.search(r"\bmod\s+telemetry\s*;", adapter):
        captures, paged_captures = installed_telemetry_delegates(routes, syntax, provider, rust)
    direct = re.findall(r"\bdriver\.(\w+)\s*\(\s*recipe\s*,", syntax)
    paged = any(native_reader_exists(provider, name) for name in direct)
    for match in re.finditer(r"Self::Snapshot\(recipe\)\s*=>\s*(\w+(?:::\w+)*)\(driver,\s*request,\s*recipe\)", syntax):
        paged |= match[1] in paged_captures
    installed = installed_route_catalog(root, engine, rust, syntax) if paged else []
    registrations = "".join(table for _, table in installed)
    if paged:
        installed.append((code, syntax))
    return installed, installed_capture_datasets(syntax, provider, captures, registrations)


def installed_capture_datasets(syntax, provider, delegates=(), registrations=""):
    registered = set(re.findall(r"\bRegistration\s*\{[^{}]*\broute\s*:\s*Route::(\w+)[^{}]*\}", syntax + registrations))
    datasets = dict(re.findall(
        r"\b(?:Self|Route)::(\w+)\s*=>\s*(?:\{\s*)?TelemetryCollection::Snapshot\(SnapshotDataset::(\w+)\)", syntax
    ))
    acquired = set()
    for arm in re.finditer(r"\b((?:Self|Route)::\w+(?:\s*\|\s*(?:Self|Route)::\w+)*)\s*=>\s*", syntax):
        selectors = registered.intersection(re.findall(r"::(\w+)", arm[1]), datasets)
        if not selectors:
            continue
        if syntax[arm.end():].startswith("{"):
            end = after_balanced(syntax, arm.end() + 1, BRACES, "{")
            calls = re.findall(r"\bdriver\.(\w+)\s*\(", syntax[arm.end():end])
            real = any(native_reader_exists(provider, name) for name in calls)
        else:
            call = re.match(r"(\w+(?:::\w+)*)\s*\(\s*driver\s*,", syntax[arm.end():])
            real = call and call[1] in delegates
        if real:
            acquired.update(datasets[selector] for selector in selectors)
    return acquired


def installed_native_selector(root, engine, provider, host, rust):
    """Follow a host-selected capture to the installed provider's typed constructor."""
    registry = root / "crates/culprit-workspace/src/registry.rs"
    binding = registry.with_suffix("") / f"{engine}.rs"
    if not all(path.is_file() for path in (registry, binding)):
        return False
    install = mask_tokens(rust.read(registry).code, literals=True)
    adapter = mask_tokens(rust.read(binding).code, literals=True)
    prepare = f"prepare_{engine}_capture"
    return (
        re.search(rf"\b{re.escape(engine)}::recipe_catalog\s*\(", install)
        and re.search(rf"\b{prepare}\s*\(\s*request\s*,\s*&declared_reads\(\)", adapter)
        and re.search(r"\.open_capture\s*\(\s*selection\s*,", adapter)
        and re.search(r"\bpub fn open_capture\s*\(", provider)
        and re.search(r"\b(?:CaptureSelection|InstanceRead)::\w+[^=]*=>", provider)
        and re.search(rf"\bpub fn {prepare}\s*\(", host)
    )


def installs_recipe_catalog(registry, recipes, engine):
    install = rust_function_body(registry, f"{engine}_registration")
    declarations = rust_function_body(recipes, "declarations")
    installed = rust_function_body(recipes, "registered_declarations")
    return (re.search(rf"\b{engine}::recipes::declarations\s*\(", install)
            and re.fullmatch(r"\s*registered_declarations\(\)\.to_vec\(\)\s*", declarations)
            and re.fullmatch(
                r"\s*static\s+(\w+)\s*:[^=]+=\s*(?:\w+::)*LazyLock::new\(\|\|\s*"
                r"REGISTRATIONS\.iter\(\)\.map\(Registration::descriptor\)\.collect\(\)\);\s*&\1\s*",
                installed,
            ))


def module_imports(syntax):
    for statement in USE.finditer(syntax):
        end = syntax.index(";", statement.end())
        for parts, alias in import_paths(syntax[statement.end():end]):
            yield alias, parts


def streamed_dataset_bindings(engine, family, host, native_imports, syntax, knowledge):
    """Match the physical reader's selector to the import that admits and describes each page."""
    name = f"{family.capitalize()}Read"
    selector = native_imports.get(name, ())
    if (len(selector) < 3 or selector[0] != f"culprit_{engine}_knowledge" or selector[-1] != name
            or dict(module_imports(host)).get(name) != (f"culprit_{engine}", *selector[1:])):
        return {}
    admit = "prepare_catalog_capture" if family == "catalog" else "admit"
    binder = f"{family}_dataset"
    if (not re.search(rf"\bplain_snapshot\(\s*{binder}\(read\)\s*\)", rust_function_body(host, admit))
            or not re.search(rf"\bdataset:\s*{binder}\(header\.read\)", rust_function_body(host, "description"))):
        return {}
    declaration = syntax(knowledge.joinpath(*selector[1:-1]).with_suffix(".rs"))
    owner = re.search(rf"\bimpl {name}\s*\{{", declaration)
    if not owner:
        return {}
    end = after_balanced(declaration, owner.end(), BRACES, "{")
    methods = declaration[owner.end():end - 1]
    projection = rust_function_body(host, binder)
    if family == "catalog":
        if not re.fullmatch(rf"\s*read\.dataset\(NativeDataset::{engine.capitalize()}\(\w+::IndexOperations\)\)\s*",
                            projection):
            return {}
        variants = {}
        add_dataset_arms(variants, rust_function_body(methods, "dataset"), "")
        return variants
    # The cache maps exactly one read to the shared namespace. The other datasets are native.
    shared = re.fullmatch(
        r"\s*match read\.native_dataset\(\)\s*\{\s*Some\(native\)\s*=>\s*"
        rf"SnapshotDataset::Native\(NativeDataset::{engine.capitalize()}\(native\)\),\s*"
        r"None\s*=>\s*SnapshotDataset::(\w+),?\s*\}\s*", projection,
    )
    mapping = re.fullmatch(r"\s*match self\s*\{([^{}]*)\}\s*", rust_function_body(methods, "native_dataset"))
    selectors = re.findall(r"\bSelf::(\w+)\s*=>\s*None\s*,", mapping[1]) if mapping else []
    return {selectors[0]: {shared[1]}} if shared and len(selectors) == 1 else {}


def installed_streamed_datasets(root, engine, rust, family):
    """Trace installed paged selectors to each native reader and its original dataset binding."""
    routes = root / "crates/engines" / engine / "provider/src/telemetry"
    registry = root / "crates/culprit-workspace/src/registry"
    host = root / "crates/culprit-core/src/facts" / engine / f"{family}_capture.rs"
    kind = family.capitalize()

    def syntax(path):
        return mask_tokens(rust.read(path).code, literals=True) if path.is_file() else ""

    recipes = syntax(registry / engine / "recipes.rs")
    if not installs_recipe_catalog(syntax(registry.with_suffix(".rs")), recipes, engine):
        return set()
    table = re.search(r"\bconst REGISTRATIONS\s*:[^=]+?=\s*&\[", recipes)
    if not table:
        return set()
    end = after_balanced(recipes, table.end(), BRACKETS, "[")
    registered = set(re.findall(rf"\bRegistration::{family}\s*\([^,()]*,\s*{kind}Read::(\w+)\s*\)",
                                recipes[table.end():end]))
    if not registered:
        return set()

    adapter = syntax(registry / f"{engine}.rs")
    delegate = syntax(registry / engine / f"{family}.rs")
    native = syntax(routes / "streamed" / f"{family}.rs")
    route = (
        (recipes, rf"\b{family}_dataset\(\s*read,?\s*\)\)\)\s*,\s*Constructor::{kind}\(read\)"),
        (recipes, rf"Constructor::{kind}\(read\)\s*=>\s*\w+::{kind}\(read,\s*bounded\)"),
        (adapter, r"\bmatch (?:\w+::)*plan_collection\(request\)\?\s*\{"),
        (adapter, rf"\b\w+::{kind}\(read,\s*request\)\s*=>\s*self\.{family}_source\(read,\s*&request\b"),
        (delegate, rf"self\.0\.open_{family}\(read,\s*&request\.budget\b"),
        (syntax(routes.parent / "lib.rs"), rf"\btelemetry::open_{family}\(\s*self\.pool\.clone\(\),\s*read,"),
        (syntax(routes / "mod.rs"), rf"\buse streamed::{family}::open as open_{family}\s*;"),
        (rust_function_body(native, "open"), r"\bOk\(from_reader\(io,\s*read,\s*budget,"),
        (rust_function_body(native, "from_reader"),
         rf"\bStreamReader::bind\(io,\s*{kind}Declaration::new\(\$recipe,\s*budget\b"),
    )
    if any(not re.search(pattern, source) for source, pattern in route):
        return set()
    if family == "catalog":
        admitted = re.search(
            r"\blet (\w+)\s*=\s*(?:\w+::)*prepare_catalog_capture\(\s*request,\s*read\s*,?\s*\)\?;", delegate
        )
        opened = re.search(r"\blet (\w+)\s*=\s*self\.0\.open_catalog\(\s*read,\s*&request\.budget\b[^;]*\)\?;", delegate)
        if not (admitted and opened and re.search(
            rf"\bSnapshotSource::new\(\s*{opened[1]},\s*{admitted[1]},\s*request\s*,?\s*\)", delegate
        )):
            return set()
    else:
        admitted = re.search(
            r"\blet \((\w+),\s*(\w+)\)\s*=\s*(?:\w+::)*CacheBinding::admit\(\s*request,\s*read\s*,?\s*\)\?;", delegate
        )
        opened = admitted and re.search(
            rf"\blet (\w+)\s*=\s*self\.0\.open_cache\(\s*read,\s*&request\.budget,\s*{admitted[2]}\b[^;]*\)\?;",
            delegate,
        )
        if not (admitted and opened and re.search(
            rf"\bSnapshotSource::new\(\s*{opened[1]},\s*{admitted[1]},\s*request\s*,?\s*\)", delegate
        )):
            return set()

    # Resolve both a directly imported recipe and a recipe selected through
    # its imported module. It must come from the declaration bound to this IO.
    imports = dict(module_imports(native))
    declaration = imports.get(f"{kind}Declaration", ())
    if not declaration or declaration[0] != f"culprit_{engine}_knowledge" or declaration[-1] != f"{kind}Capture":
        return set()
    owner = declaration[:-1]
    knowledge = routes.parents[2] / "knowledge/src"
    capture = knowledge.joinpath(*owner[1:])
    bindings = streamed_dataset_bindings(engine, family, syntax(host), imports, syntax, knowledge)
    datasets = set()
    for selector, path in re.findall(rf"\b{kind}Read::(\w+)\s*=>\s*reader!\((\w+(?:::\w+)?)\)", native):
        if selector not in registered:
            continue
        name, *suffix = path.split("::")
        target = (*imports.get(name, ()), *suffix)
        if target[:-2] != owner:
            continue
        module, reader = target[-2:]
        recipe = syntax(capture / f"{module}.rs")
        impl = re.search(rf"\bimpl {kind}Recipe for {reader}\s*\{{", recipe)
        if impl:
            end = after_balanced(recipe, impl.end(), BRACES, "{")
            if re.search(rf"\bconst READ\s*:\s*{kind}Read\s*=\s*{kind}Read::{selector}\s*;", recipe[impl.end():end]):
                datasets.update(bindings.get(selector, ()))
    return datasets


def rust_function_body(syntax, name):
    declaration = re.search(rf"\bfn {re.escape(name)}\s*(?:<[^;{{}}]+?>)?\s*\([^;{{}}]*?\)[^;{{}}]*\{{", syntax)
    if not declaration:
        return ""
    end = after_balanced(syntax, declaration.end(), BRACES, "{")
    return syntax[declaration.end():end - 1]


def frozen_route_body(adapter, dispatch, route):
    arm = re.search(rf"::Frozen\({re.escape(route)},\s*request\)\s*=>\s*", dispatch)
    if not arm:
        return ""
    start = arm.end()
    braced = dispatch.startswith("{", start)
    branch = (dispatch[start + 1:after_balanced(dispatch, start + 1, BRACES, "{") - 1]
              if braced else dispatch[start:])
    delegate = re.match(r"\s*self\.(\w+)\(&request\b", branch)
    if delegate:
        return rust_function_body(adapter, delegate[1])
    return branch if braced else ""


def constructs_frozen_reader(module, concrete):
    opening = rust_function_body(module, "open")
    boxed = rf"Box::new\(\s*{concrete}\s*\{{"
    if re.search(rf"\bOk\(\s*{boxed}", opening):
        return True
    delegated = re.search(r"\bOk\(\s*(\w+)\(\s*(\w+),[^;]*\)\s*\)\s*$", opening)
    if not delegated:
        return False
    constructor, io = delegated.groups()
    session = rf"\blet (?:mut )?{io}\s*=\s*ReadSession::collection\(\s*pool,"
    return (re.search(session, opening)
            and re.fullmatch(rf"\s*{boxed}\s*{io},[^;]*\}}\s*\)\s*", rust_function_body(module, constructor)))


def bound_frozen_declaration(reader):
    """Follow a single acquired session through a direct or delegated constructor."""
    opening = rust_function_body(reader, "open")
    acquire = re.search(r"\blet (?:mut )?(\w+)\s*=\s*ReadSession::collection\(\s*pool,", opening)
    if not acquire:
        return None
    io = acquire[1]
    delegated = re.search(rf"\bOk\(\s*(\w+)\(\s*{io},[^;]*\)\s*\)\s*$", opening)
    constructor = rust_function_body(reader, delegated[1]) if delegated else opening
    inline = re.search(
        rf"\bBox::new\(\s*FrozenReader::bind\({io},\s*(\w+)::new\([^();]*\)\s*\)\s*\)\s*\)?\s*$", constructor
    )
    if inline:
        return inline[1]
    binding = re.search(rf"\bBox::new\(\s*FrozenReader::bind\({io},\s*(\w+)\s*\)\s*\)\s*\)?\s*$", constructor)
    if not binding:
        return None
    declaration = re.search(rf"\blet {binding[1]}\s*=\s*(\w+)::new\(", constructor[:binding.start()])
    return declaration[1] if declaration else None


def declared_frozen_frame(syntax, provider, reader, declaration):
    transport = syntax(provider / "read/frozen.rs")
    if not (re.search(r"NativeFrozenCapture for FrozenReader<R, D>\s*\{\s*type Frame = D::Frame;", transport)
            and re.fullmatch(r"\s*self\.declaration\.observe\(&mut self\.io\)\.await\s*",
                             rust_function_body(transport, "observe"))):
        return None
    engine = provider.parents[1]
    for alias, parts in module_imports(reader):
        if alias not in {declaration, "*"} or parts[0] != f"culprit_{engine.name}_knowledge":
            continue
        name = declaration if alias == "*" else parts[-1]
        source = syntax(engine.joinpath("knowledge/src", *parts[1:-1]).with_suffix(".rs"))
        implementation = re.search(
            rf"\bimpl (?:\w+::)*FrozenDeclaration for {name}\s*\{{\s*type Frame\s*=\s*(\w+)", source
        )
        if not implementation:
            continue
        end = after_balanced(source, source.index("{", implementation.start()) + 1, BRACES, "{")
        observe = rust_function_body(source[implementation.end():end], "observe")
        if (re.search(r"\b\w+\(\s*io\b[^;]*?\.await\b", observe)
                and re.search(rf"\bNativeFrozenCapture<Frame\s*=\s*{implementation[1]}\b", reader)):
            return implementation[1]
    return None


def held_request(reader):
    """The selected request and acquired session must enter the same returned reader."""
    opening = rust_function_body(reader, "open")
    acquired = re.search(
        r"\blet (\w+)\s*=\s*super::held::open\(\s*pool,[^;]+\)\?\s*;\s*"
        r"Ok\(Box::new\(super::held::Reader::new\(\1,\s*(\w+)\)\)\)\s*$",
        opening,
    )
    if not acquired:
        return None
    request = acquired[2]
    constructed = re.search(rf"\blet {request}\s*=\s*(\w+)\s*\{{", opening[:acquired.start()])
    if constructed:
        return constructed[1]
    direct = re.search(rf"\bfn open\([^;{{}}]*?\b{request}:\s*(\w+)\s*[,)]", reader)
    return direct[1] if direct else None


def held_capture_module(syntax, provider):
    """Prove frame transport through the driver and its imported Knowledge session."""
    driver = syntax(provider / "telemetry/held.rs")
    reader = re.search(r"\bNativeFrozenCapture for Reader<R, D>\s*\{\s*type Frame = D::Frame;", driver)
    if not reader or not re.fullmatch(r"\s*Self\(HeldCapture::new\(reader,\s*request\)\)\s*",
                                     rust_function_body(driver, "new")):
        return None
    if not re.fullmatch(r"\s*self\.0\.observe\(\)\.await\s*", rust_function_body(driver[reader.end():], "observe")):
        return None
    engine = provider.parents[1]
    for alias, parts in module_imports(driver):
        if alias != "HeldCapture" or parts[0] != f"culprit_{engine.name}_knowledge":
            continue
        path = engine.joinpath("knowledge/src", *parts[1:-1])
        module = syntax(path.with_suffix(".rs"))
        implementation = re.search(r"\bimpl[^;{}]* HeldCapture<S, D>\s*\{", module)
        if not implementation:
            continue
        capture = module[implementation.end():]
        binding = r"Self\s*\{\s*reader,\s*request,\s*original:\s*None\s*\}"
        observation = (r"let \((\w+),\s*\w+\)\s*=\s*self\.request\.observe\(&mut self\.reader\)\.await\?;"
                       r"[^{}]*\bOk\(\1\)\s*$")
        if (re.search(binding, rust_function_body(capture, "new"))
                and re.search(observation, rust_function_body(capture, "observe"))):
            return path, module
    return None


def held_declaration_frame(syntax, provider, reader, request):
    binding = held_capture_module(syntax, provider)
    if not binding:
        return None
    path, module = binding
    for name in re.findall(r"\bmod (\w+);", module):
        source = syntax(path / f"{name}.rs")
        declaration = re.search(rf"\bimpl HeldRequest for {request}\s*\{{\s*type Frame\s*=\s*(\w+);", source)
        if not declaration:
            continue
        frame = declaration[1]
        if not re.search(rf"\bNativeFrozenCapture<Frame\s*=\s*{frame}\b", reader):
            continue
        end = after_balanced(source, source.index("{", declaration.start()) + 1, BRACES, "{")
        body = rust_function_body(source[declaration.end():end], "observe")
        observed = r"reader\.read_\w+\(\s*self\b[^;]*?\.await\?"
        if (re.fullmatch(rf"\s*Ok\(\({observed},\s*\(\)\)\)\s*", body)
                or re.search(rf"\blet (\w+)\s*=\s*Box::pin\({observed};[^;]*;\s*Ok\(\(\1,\s*\w+\)\)\s*$", body)):
            return frame
    return None


def native_frozen_frame(syntax, provider, opening):
    constructor = rust_function_body(syntax(provider / "lib.rs"), opening)
    native = re.search(r"\b(\w+)::(open(?:_\w+)?)\(\s*self\.pool\.clone\(\)", constructor)
    if not native:
        return None
    module, function = native.groups()
    if module == "telemetry":
        export = re.search(rf"\buse (\w+)::open as {function}\s*;", syntax(provider / "telemetry/mod.rs"))
        if not export:
            return None
        reader = syntax(provider / "telemetry" / f"{export[1]}.rs")
    elif function == "open":
        reader = syntax(provider / f"{module}.rs")
    else:
        return None
    if request := held_request(reader):
        return held_declaration_frame(syntax, provider, reader, request)
    if declaration := bound_frozen_declaration(reader):
        return declared_frozen_frame(syntax, provider, reader, declaration)
    implementation = re.search(r"\bNativeFrozenCapture for (\w+)[^{;]*\{\s*type Frame\s*=\s*(\w+)", reader)
    if not implementation or not constructs_frozen_reader(reader, implementation[1]):
        return None
    end = after_balanced(reader, reader.index("{", implementation.start()) + 1, BRACES, "{")
    observe = rust_function_body(reader[implementation.end():end], "observe")
    read = r"(?:\bself\.\w+\.\w+\(|\b\w+\(\s*&mut self\.\w+\b)[^;]*?\.await\b"
    return implementation[2] if re.search(read, observe) else None


def frozen_projection_mapper(projection, binding, frame, arity=1):
    signature = re.search(
        rf"\bfn {binding}\s*\(("
        r"(?:\s*\w+:\s*(?:\w+::)*\w+\s*,)?"
        r"\s*request:\s*&(?:\w+::)*CollectionRequest"
        r"(?:\s*,\s*\w+:\s*(?:\w+::)*\w+)?"
        r"\s*,?\s*)\)\s*->\s*(?:\w+::)*Result<(?:\w+::)*FrozenBinding<\s*"
        rf"{re.escape(frame)}\s*>>",
        projection,
    )
    if not signature:
        return ""
    parameters = [part for _, part in comma_separated(signature[1]) if part.strip()]
    if len(parameters) != arity:
        return ""
    publish = rust_function_body(projection, binding)
    constructors = list(re.finditer(r"\bFrozenBinding::(new|with_envelope_bytes)\s*\(", publish))
    if len(constructors) != 1:
        return ""
    # Only the frame projection is supplied by the binding. Accounting is fixed by the native reader.
    start = constructors[0].end()
    end = after_balanced(publish, start, PARENTHESES, "(")
    request_arg, _, callback_argument = publish[start:end - 1].partition(",")
    request_expr = request_arg.strip()
    if request_expr not in {"request", "request.clone()"} and not re.search(
        rf"\blet (?:mut )?{re.escape(request_expr)}\s*=\s*"
        r"(?:request\.clone\(\)|CollectionRequest\s*\{[^{}]*\.\.request\.clone\(\)\s*\})\s*;",
        publish[:constructors[0].start()],
    ):
        return ""
    if constructors[0][1] == "with_envelope_bytes":
        envelope_arg, _, callback_argument = callback_argument.partition(",")
        if envelope_arg.strip() != "super::STATE_RECORD_ENVELOPE_BYTES":
            return ""
    mapper = callback_argument.strip().rstrip(",").strip()
    if re.fullmatch(r"\w+", mapper):
        return mapper
    forwarded = re.fullmatch(r"\|(\w+),\s*_\|\s*(\w+)\(\1\)", mapper)
    if forwarded:
        return forwarded[2]
    closure = re.match(r"\|(\w+),\s*\w+\|\s*\{", mapper)
    if not closure or after_balanced(mapper, closure.end(), BRACES, "{") != len(mapper):
        return ""
    callback = mapper[closure.end():-1]
    bound = re.match(rf"\s*let (\w+)\s*=\s*(\w+)\({closure[1]}\)\?;", callback)
    if bound and re.search(rf"\bOk\({bound[1]}\)\s*$", callback):
        return bound[2]
    return ""


def binds_recovery_snapshot(root, syntax, dataset):
    """Trace the installed question through its policy to the snapshot in the returned observation."""
    reads = root / "crates/culprit-core/src/telemetry/source_read"
    protocol = root / "crates/culprit-protocol/src"
    question = rust_function_body(syntax(reads / "question.rs"), "definition")
    policy = rust_function_body(syntax(protocol / "secondary_recovery.rs"), "secondary_recovery")
    if not (re.search(rf"\bSelf::{dataset}\s*=>\s*QuestionDefinition::secondary_recovery\(\)", question)
            and re.search(rf"\bdataset:\s*crate::DatasetFields::{dataset},", policy)):
        return False

    binding = rust_function_body(syntax(reads / "scope.rs"), "snapshot_description")
    if not (re.search(r"\bself\.question\s*!=\s*native\b", binding)
            and re.search(r"let QuestionDefinition::Snapshot\(contract\)\s*=\s*native\.definition\(\)", binding)
            and re.search(r"let snapshot\s*=\s*contract\.single_source\(&context,\s*coverage\)\?;", binding)
            and re.search(r"let observation\s*=\s*SourceObservation::source_read\(snapshot,\s*native,\s*"
                          r"self\.key\(\)\?,\s*context\);", binding)
            and re.search(r"Ok\(CollectionDescription\s*\{[^{}]*,\s*observation,?\s*\}\)\s*$", binding)):
        return False

    selected = rust_function_body(syntax(protocol / "source_read/policy.rs"), "single_source")
    snapshot = rust_function_body(syntax(protocol / "snapshot.rs"), "single_source")
    return (re.search(r"StateSnapshotDescription::single_source\(self\.dataset,\s*context,\s*coverage\)\s*$", selected)
            and re.search(r"let snapshot\s*=\s*Self\s*\{\s*dataset,", snapshot)
            and re.search(r"Ok\(snapshot\)\s*$", snapshot))


def projects_recovery_point(root, syntax, engine, projection, mapper, frame, dataset):
    """Follow the acquired point into the returned source description and its original native record."""
    parameter = re.search(rf"\bfn {mapper}\(\s*(\w+):\s*{frame}\b", projection)
    if not parameter:
        return False
    callback = rust_function_body(projection, mapper)
    origin = re.search(rf"let (\w+)\s*=\s*(\w+)\(\s*{parameter[1]},\s*focus\)\?;", callback)
    if not origin:
        return False
    point, convert = origin.groups()
    typed = re.search(
        rf"\bfn {convert}\(\s*(\w+):\s*{frame},\s*(\w+):\s*&SourceReadFocus,?\s*\)\s*->\s*Result<(\w+)>",
        projection,
    )
    if not typed:
        return False
    read, focus, bound_point = typed.groups()
    if not re.fullmatch(
        rf"\s*{read}\.bind_original\({focus}\.readable_secondary_request\(\)\.ok_or_else\(invalid\)\?\)\s*",
        rust_function_body(projection, convert),
    ):
        return False
    receipt = re.search(
        rf"let \((\w+),\s*(\w+)\)\s*=\s*(?:\w+::)*(\w+)\({point},\s*focus\)\?;", callback
    )
    if not receipt:
        return False
    description, record, method = receipt.groups()
    published = rf"Ok\(FrozenObservation\s*\{{\s*{description},\s*records:\s*vec!\[{record}\]\s*\}}\)\s*$"
    if not re.search(published, callback):
        return False
    # Trace the actual From impl into the verified native window. A sibling point or a
    # separately constructed record cannot authenticate the frame the provider returned.
    core = root / "crates/culprit-core/src"
    module = re.sub(r"(?<!^)([A-Z])", r"_\1", dataset).lower()
    source_owner = syntax(core / "telemetry" / f"{module}.rs")
    union_binding = syntax(core / "facts" / f"{engine}.rs")
    knowledge = syntax(root / "crates/engines" / engine / "knowledge/src/facts.rs")
    point_type = rf"crate::telemetry::{bound_point}"
    conversion = re.search(
        rf"\bimpl From<{point_type}> for EngineFact\s*\{{\s*fn from\((\w+):\s*{point_type}\)\s*->\s*Self\s*\{{"
        rf"\s*(\w+)Fact::{dataset}\(Box::new\(\1\)\)\.into\(\)\s*\}}", union_binding
    )
    if not conversion:
        return False
    owner = conversion[2]
    window = rust_function_body(source_owner, "recovery_window")
    if not re.search(rf"Self::{owner}\((\w+)\)\s*=>\s*\1\.recovery_window\(\)", window):
        return False
    native_window = rust_function_body(knowledge, "recovery_window")
    if not re.search(rf"Self::{dataset}\((\w+)\)\s*=>\s*\1\.verified_window\(\)", native_window):
        return False
    source = rust_function_body(source_owner, method)
    member = re.search(rf"\bfn {method}\(\s*(\w+):\s*impl Into<EngineFact>,", source_owner)
    if not member or not re.search(
        rf"let fact\s*=\s*{member[1]}\.into\(\);\s*let window\s*=\s*fact\.recovery_window\(\)", source
    ):
        return False
    return (re.search(r"let context\s*=\s*window\.context\(\);", source)
            and re.search(rf"let description\s*=\s*focus\.snapshot_description\(SourceReadQuestion::{dataset},"
                          r"\s*context\.clone\(\),\s*coverage\)\?;", source)
            and re.search(r"let record\s*=\s*TelemetryRecord::Operational\([^;]*,\s*fact\)\);"
                          r"\s*Ok\(\(description,\s*record\)\)\s*$", source)
            and binds_recovery_snapshot(root, syntax, dataset))


def projects_current_work(root, syntax, projection, mapper, frame, dataset):
    """Trace the selected focus and its original profile through the shared request-frame constructor."""
    if dataset != "CurrentRequestWork":
        return False
    typed = re.search(rf"\bfn {mapper}\(\s*(\w+):\s*{frame},\s*(\w+):\s*&CollectionRequest", projection)
    if not typed:
        return False
    bound = re.fullmatch(
        rf"\s*let (\w+)\s*=\s*(\w+)\({typed[1]},\s*(\w+)\({typed[2]}\)\?\)\?;"
        r"\s*Ok\(crate::read_adapter::current_work_frame\(\1\)\)\s*",
        rust_function_body(projection, mapper),
    )
    if not bound:
        return False
    if not re.search(rf"\.database_request_focus\(SnapshotDataset::{dataset}\)", rust_function_body(projection, bound[3])):
        return False
    if not re.search(r"CurrentRequestWorkSnapshot::from_read\(\s*CurrentRequestWorkProfile::\w+,\s*read,"
                     r"\s*Some\(Box::new\(focus\.clone\(\)\)\)", rust_function_body(projection, bound[2])):
        return False

    core = syntax(root / "crates/culprit-core/src/read_adapter/request_work.rs")
    original = rust_function_body(core, "current_work_frame")
    envelope = rust_function_body(core, "request_read")
    capture = syntax(root / "crates/culprit-protocol/src/source_observation/capture.rs")
    header = rust_function_body(capture, "from_request_read")
    return (re.fullmatch(r"\s*request_read\(\s*snapshot\.source,\s*Some\(snapshot\.profile\),"
                         r"\s*snapshot\.context,\s*snapshot\.coverage,\s*snapshot\.result,"
                         r"\s*snapshot\.observations,?\s*\)\s*", original)
            and re.search(r"let header = FocusedSnapshotHeader\s*\{\s*profile,\s*result: Box::new\(result\)", envelope)
            and re.search(r"observation: SourceObservation::from_request_read\(\s*header,\s*context\.observed_from,"
                          r"\s*context\.observed_until,\s*coverage,?\s*\)", envelope)
            and re.search(r"FrozenObservation\s*\{\s*description,\s*records\s*\}\s*$", envelope)
            and re.search(rf"let dataset = if header\.profile\.is_some\(\)\s*\{{\s*DatasetFields::{dataset}\s*\}}", header)
            and re.search(r"let snapshot = StateSnapshotDescription\s*\{\s*dataset,", header)
            and re.search(r"Self::focused_request\(snapshot,\s*header\)\s*$", header))


def installed_frozen_datasets(root, engine, rust):
    """Credit a registered snapshot only when Workspace binds the frame acquired by its native reader."""
    provider = root / "crates/engines" / engine / "provider/src"
    workspace = root / "crates/culprit-workspace/src/registry"
    owners = root / "crates/culprit-core/src/facts" / engine

    def syntax(path):
        return mask_tokens(rust.read(path).code, literals=True) if path.is_file() else ""

    recipes = syntax(workspace / engine / "recipes.rs")
    table = re.search(r"\bconst REGISTRATIONS\s*:[^=]+?=\s*&\[", recipes)
    if not table or not installs_recipe_catalog(syntax(workspace.with_suffix(".rs")), recipes, engine):
        return set()
    end = after_balanced(recipes, table.end(), BRACKETS, "[")
    declarations = recipes[table.end():end - 1]
    if not re.search(r"Constructor::Frozen\(kind\)\s*=>\s*\w+::Frozen\(kind,\s*bounded\)", recipes):
        return set()
    adapter = syntax(workspace / f"{engine}.rs")
    source = rust_function_body(adapter, "telemetry_source")
    # Only a delegate reached by the ordinary request arm can own a frozen dataset.
    route = re.search(r"\bTelemetryRequest::Ordinary\((\w+)\)\s*=>\s*self\.(\w+)\(\1\)\s*,", source)
    if not route:
        return set()
    dispatch = rust_function_body(adapter, route[2])
    if not re.search(r"\bmatch (?:\w+::)*plan_collection\(request\)\?\s*\{", dispatch):
        return set()
    projections = [syntax(path) for path in owners.glob("*_capture.rs")]
    found = set()
    for entry in re.finditer(r"\bRegistration::new\(", declarations):
        end = after_balanced(declarations, entry.end(), PARENTHESES, "(")
        args = [v.strip() for _, v in comma_separated(declarations[entry.end():end - 1])]
        if len(args) < 3 or not (route := re.fullmatch(r"Constructor::Frozen\((\w+FrozenKind::\w+)\)", args[2])):
            continue
        selected = re.fullmatch(r"RecipeSelector::Focused\(FocusedRecipeKind::(\w+)\)", args[1]) or re.fullmatch(
            r"RecipeSelector::Collection\(TelemetryCollection::Snapshot\(SnapshotDataset::(\w+)\)\)", args[1]
        )
        if not selected:
            continue
        body = frozen_route_body(adapter, dispatch, route[1])
        prepared = re.search(
            r"\blet (\w+)\s*=\s*(?:\w+::)*(prepare_\w+)\(\s*((?:\w+\s*,\s*)?&?request(?:\s*,\s*\w+)?)\s*,?\s*\)\?;",
            body,
        )
        opening = re.search(r"\blet (\w+)\s*=\s*self\.0\.(open_\w+)\(", body)
        if not (prepared and opening and re.search(
            rf"\bFrozenSource::from_binding\(\s*{opening[1]},\s*{prepared[1]}\s*,?\s*\)",
            body[max(prepared.end(), opening.end()):],
        )):
            continue
        arity = len([part for _, part in comma_separated(prepared[3]) if part.strip()])
        if not (frame := native_frozen_frame(syntax, provider, opening[2])):
            continue
        dataset = selected[1]
        for projection in projections:
            mapper = frozen_projection_mapper(projection, prepared[2], frame, arity)
            if not mapper:
                continue
            emission = rf"\bStateSnapshotDescription\s*\{{\s*dataset:\s*SnapshotDataset::{dataset}\b"
            if (re.search(emission, rust_function_body(projection, mapper))
                    or projects_current_work(root, syntax, projection, mapper, frame, dataset)
                    or projects_recovery_point(root, syntax, engine, projection, mapper, frame, dataset)):
                found.add(dataset)
                break
    return found


def catalog_method(source, owner, method):
    impl = re.search(rf"\bimpl {owner}\s*\{{", source)
    if not impl:
        return ""
    end = after_balanced(source, impl.end(), BRACES, "{")
    return rust_function_body(source[impl.end():end - 1], method)


def installed_selection_catalog(root, engine, rust, host):
    """Only credit a Knowledge mapping reached by the installed selector and its admission path."""
    module = root / "crates/engines" / engine / "knowledge/src/read_request"
    if not all(path.is_file() for path in (module.with_suffix(".rs"), module / "catalog.rs", module / "selection.rs")):
        return "", ""
    parent = mask_tokens(rust.read(module.with_suffix(".rs")).code, literals=True)
    if not all(re.search(rf"\bmod {name}\s*;", parent) for name in ("catalog", "selection")):
        return "", ""
    catalog = mask_tokens(rust.read(module / "catalog.rs").code, literals=True)
    selection = mask_tokens(rust.read(module / "selection.rs").code, literals=True)
    admission = catalog_method(selection, "ReadKind", "capture_selection")
    prepare = rust_function_body(host, f"prepare_{engine}_capture")
    selector = f"{engine}_read_selector"
    if not all((
        re.search(rf"\b{selector}\(declaration.kind\)\.matches\(request\)", prepare),
        re.search(r"\bselector:\s*bind\(self\.kind\),", catalog_method(catalog, "ReadDeclaration", "descriptor")),
        re.search(rf"\.descriptor\({selector},", host),
        re.search(r"\blet (\w+)\s*=\s*declaration\.kind\.capture_selection\(&request\)\?;\s*"
                  r"Ok\(\(\1,\s*request\)\)", prepare),
        re.search(r"\bif !self\.accepts_subject\(&request\.subject\)\s*\|\|\s*"
                  r"self\.collection\(\)\s*!=\s*request\.selection\.collection\(\)\s*\{\s*return Err\(", admission),
        re.search(r"\blet (\w+)\s*=\s*&request\.selection;\s*match \(self,\s*\1\)", admission),
        re.search(r"\((\w+),\s*CollectionSelection::Snapshot\s*\{\s*input:\s*None,\s*\.\.\s*\}\)\s*"
                  r"=>\s*\1\.plain_snapshot\(&request\.subject\)", admission),
    )):
        return "", ""
    return catalog, catalog_method(selection, "ReadKind", "plain_snapshot")


def uses_native_collection(engine, host, catalog, variant, projection):
    select = rust_function_body(host, f"{engine}_read_selector")
    collection = catalog_method(catalog, "ReadKind", "collection")
    return (
        re.search(rf"\bReadKind::{variant}\(_\)(?:\s*\|\s*ReadKind::\w+(?:\(_\))?)*"
                  r"\s*=>\s*RecipeSelector::Collection\(kind\.collection\(\)\)", select)
        and re.search(rf"\bSelf::{variant}\((\w+)\)\s*=>\s*TelemetryCollection::Snapshot\(\1{projection}\)", collection)
    )


def installed_instance_datasets(engine, host, provider, catalog, prepare):
    """Trace one registered instance read through its selector, host acceptance and native driver."""
    discovery = rust_function_body(host, f"bind_{engine}_instance")
    if not all((
        uses_native_collection(engine, host, catalog, "Instance", r"\.dataset\(\)"),
        re.search(r"\bSelf::Instance\(read\)\s*=>\s*\{\s*let CollectionSubject::Shared\s*\{\s*resource\s*\}"
                  r"\s*=\s*subject else\s*\{\s*return Err\(invalid\(\)\)\s*\};\s*"
                  r"Ok\(CaptureSelection::Instance\s*\{\s*identity:\s*resource\.clone\(\),\s*read\s*\}\)", prepare),
        re.search(r"\bTelemetryCollection::Snapshot\(read\.dataset\(\)\)", discovery),
        re.search(r"\bCaptureSelection::Instance\s*\{\s*identity,\s*read\s*\}\s*=>\s*"
                  r"instance::source\(connector,\s*identity,\s*read,\s*budget\)", provider),
    )):
        return {}
    handlers = set(re.findall(r"\bInstanceRead::(\w+)\s*=>\s*open::<\1>\(", provider))
    return {read: dataset for read, dataset in re.findall(
        r"\bSelf::(\w+)\s*=>\s*DatasetFields::(\w+)\s*,", catalog_method(catalog, "InstanceRead", "dataset")
    ) if read in handlers}


def installed_page_datasets(root, engine, rust, host, provider, catalog, prepare):
    """Credit only the snapshot kind selected, executed and validated on the same installed path."""
    if not all((
        uses_native_collection(engine, host, catalog, "Snapshot", r"\.dataset\(\)"),
        re.search(r"\bSelf::Snapshot\((\w+)\)\s*=>\s*Ok\(CaptureSelection::Paged\(\1\)\)", prepare),
        re.search(r"\bCaptureSelection::Paged\(kind\)\s*=>\s*\{\s*return Ok\(\w+::Paged\(paged_native_source\(connector,\s*kind,\s*budget\)\)\)", provider),
        re.search(r"\bread:\s*PagedRead::new\(kind,\s*budget\)", rust_function_body(provider, "paged_native_source")),
        re.search(r"\bPagedSnapshotDescription\s*\{\s*dataset:\s*header\.kind\(\)\.dataset\(\),", host),
        re.search(r"if\s+!header\.accepts\(&row\.source,\s*&row\.record\)\s*\{\s*return Err\(", host),
    )):
        return {}
    page = root / "crates/engines" / engine / "knowledge/src/reads/capture/paged.rs"
    if not page.is_file():
        return {}
    syntax = mask_tokens(rust.read(page).code, literals=True)
    construction = catalog_method(syntax, "PagedRead", "new")
    description = catalog_method(syntax, "PagedRead", "describe")
    kind_type = re.search(r"\bfn new\(kind:\s*(\w+),", syntax)
    header = re.search(r"\b(\w+PagedHeader)\s*\{\s*kind:\s*self\.kind,", description)
    if not kind_type or not header or not all((
        re.search(r"Self\s*\{\s*kind,\s*declared:\s*kind\.recipes\(\),", construction),
        catalog_method(syntax, header[1], "kind").strip() == "self.kind",
        re.search(r"\brecipes:\s*self\.declared\.clone\(\),", description),
    )):
        return {}
    kind = kind_type[1]
    mapping = catalog_method(catalog, kind, "dataset")
    recipes = catalog_method(syntax, kind, "recipes")
    routes = {
        f"{kind}::{name}": dataset
        for name, dataset in re.findall(r"\bSelf::(\w+)\s*=>\s*DatasetFields::(\w+)\s*,", mapping)
        if re.search(rf"\bSelf::{name}\s*=>", recipes)
    }
    if (re.search(r"\bSelf::Catalog\((\w+)\)\s*=>\s*\[Recipe::Catalog\(\1\)\]", recipes)
            and re.search(r"\bSelf::Catalog\((\w+)\)\s*=>\s*match \1\s*\{", mapping)):
        for kinds, dataset in re.findall(r"((?:Kind::\w+)(?:\s*\|\s*Kind::\w+)*)\s*=>\s*DatasetFields::(\w+)", mapping):
            for name in re.findall(r"Kind::(\w+)", kinds):
                routes[f"{kind}::Catalog(native::catalog::Kind::{name})"] = dataset
    return routes


def page_binding(host, binding):
    start = re.search(
        rf"\bPageBinding<BuiltinCaptureFiles,\s*\w+,\s*(?:[^<>{{}};]|<[^<>{{}};]*>)+>\s+for {re.escape(binding)}\b[^{{}};]*\{{",
        host,
    )
    if not start:
        return ""
    return host[start.end():after_balanced(host, start.end(), BRACES, "{") - 1]


def installed_page_request(root, engine, rust, routes, host, model):
    """The host registers and opens a recipe. Its held reader must preserve the same PageRequest."""
    if not all((
        "REGISTRATIONS.iter().map(Registration::descriptor)" in rust_function_body(routes, "declarations"),
        "selector: self.route.selector()" in catalog_method(routes, "Registration", "descriptor"),
        "route: Route::Snapshot(recipe)" in catalog_method(routes, "Registration", "snapshot"),
        "self.route.selector().matches(request)" in catalog_method(routes, "Registration", "accepts"),
        "RecipeSelector::Collection(self.collection())" in catalog_method(routes, "Route", "selector"),
        "Self::Snapshot(recipe) => TelemetryCollection::Snapshot(recipe.dataset())" in catalog_method(routes, "Route", "collection"),
        "registration.route.open(driver, &bounded)" in routes,
        "Self::Snapshot(recipe) => snapshot_source(driver, request, recipe)" in catalog_method(routes, "Route", "open"),
        "snapshot_source_with_profile(driver, request, recipe, None)" in rust_function_body(routes, "snapshot_source"),
    )):
        return {}
    opened = rust_function_body(routes, "snapshot_source_with_profile")
    if not (re.search(r"\blet reader = driver\.read_pages\(\s*recipe,", opened) and "bound_source(reader, request)" in opened):
        return {}

    def source(path):
        return mask_tokens(rust.read(path).code, literals=True) if path.is_file() else ""

    adapter = source(root / "crates/culprit-workspace/src/registry" / engine / "telemetry.rs")
    binding = re.search(r"\bSnapshotSource::new\(reader,\s*(\w+),\s*request\)", rust_function_body(adapter, "bound_source"))
    if not binding:
        return {}
    bound = page_binding(host, binding[1])
    description = rust_function_body(bound, "description")
    base = root / "crates/engines" / engine
    driver = source(base / "provider/src/capture.rs")
    reader = source(base / "provider/src/telemetry/paged.rs")
    capture = source(base / "knowledge/src/reads/paged.rs")
    page = source(base / "knowledge/src/paged_capture.rs")
    constructor = catalog_method(reader, "PostgresSnapshotReader", "new")
    describe = catalog_method(capture, "PageRequest", "describe")
    if not all((
        "PostgresSnapshotReader::new(self.connector.clone(), recipe," in rust_function_body(driver, "read_pages"),
        re.search(r"\blet request = PageRequest\s*\{[^{}]*\brecipe,", constructor),
        "Self::with_request(io, request, profile)" in constructor,
        "Stream::Pending(Box::new(request))" in rust_function_body(reader, "with_request"),
        "request.describe(&mut self.io, metadata, binding)" in rust_function_body(reader, "describe"),
        "observation.decode(&batch.rows)" in rust_function_body(reader, "next_batch"),
        "rows::query(self.recipe," in describe,
        "self.header(&meta, target, execution)" in describe,
        "read: self.recipe," in catalog_method(capture, "PageRequest", "header"),
        re.search(r"\brows::decode\(\s*request\.recipe,", catalog_method(capture, "PageObservation", "decode")),
        "dataset: self.read.dataset()" in catalog_method(page, "PageHeader", "snapshot"),
        "let snapshot = header.snapshot();" in description,
        "SourceObservation::paged(snapshot)" in description,
        "SourceObservation::paged_acquisition(snapshot," in description,
        "header.qualify(row)?.bind(" in rust_function_body(bound, "record"),
    )):
        return {}
    variants = {}
    add_dataset_arms(variants, catalog_method(page, "PageRead", "dataset"), model)
    return variants


def installed_page_stream(root, engine, rust, installed, host, model):
    """Trace the installed recipe through its native stream and the header consumed by Core."""
    if len(installed) < 2:
        return {}
    routes = installed[-1][1]
    opened = rust_function_body(routes, "open_route")
    selection = re.search(
        r"\bRoute::Snapshot\(recipe\)\s*=>\s*\{\s*let native = driver\.(\w+)\(recipe,\s*&request\.budget\);"
        r"\s*Ok\(Box::new\(SnapshotSource::new\(native,\s*(\w+),\s*request\)", opened
    )
    if not selection or not all((
        "selector: selector(registration.route)" in rust_function_body(routes, "bind_descriptor"),
        "selector(registration.route).matches(request)" in rust_function_body(routes, "accepts"),
        "RecipeSelector::Collection(collection(route))" in rust_function_body(routes, "selector"),
        "Route::Snapshot(recipe) => TelemetryCollection::Snapshot(recipe.dataset())" in rust_function_body(routes, "collection"),
    )):
        return {}
    base = root / "crates/engines" / engine
    def source(path):
        file = base / path
        return mask_tokens(rust.read(file).code, literals=True) if file.is_file() else ""

    driver = source("provider/src/lib.rs")
    reader = source("provider/src/paged.rs")
    capture = source("knowledge/src/reads/paged.rs")
    page = source("knowledge/src/paged_capture.rs")
    evidence = source("knowledge/src/paged_capture/evidence.rs")
    registrations = source("knowledge/src/reads/recipes.rs")
    bound = page_binding(host, selection[2])
    if not all((
        "route: Route::Snapshot(recipe)" in catalog_method(registrations, "Registration", "snapshot"),
        "PageReader::new(self.connector.clone(), read, budget)" in rust_function_body(driver, selection[1]),
        "PageCapture::new(connector.host.clone(), connector.port, connector.owner(), recipe, budget.clone())"
        in catalog_method(reader, "PageReader", "new"),
        "self.capture.describe(" in rust_function_body(reader, "describe"),
        "self.capture.request()" in rust_function_body(reader, "begin"),
        "self.capture.decode(" in rust_function_body(reader, "next_batch"),
        "Self { host, port, owner, recipe, budget," in catalog_method(capture, "PageCapture", "new"),
        re.search(r"\bPageHeader\s*\{\s*read:\s*self\.recipe,", catalog_method(capture, "PageCapture", "describe")),
        "query(self.recipe," in catalog_method(capture, "PageCapture", "request"),
        "decode(self.recipe, row," in catalog_method(capture, "PageCapture", "decode"),
        "mod evidence;" in page,
        "dataset: self.read.dataset()" in catalog_method(evidence, "PageHeader", "snapshot"),
        "SourceObservation::paged(header.snapshot())" in rust_function_body(bound, "description"),
    )):
        return {}
    variants = {}
    add_dataset_arms(variants, catalog_method(page, "PageRead", "dataset"), model)
    if not all((
        "Recipe::Plans => native::plans::query(" in rust_function_body(capture, "query"),
        re.search(r"\bRecipe::Plans\s*=>\s*native::plans::decode\([^;{}]*?\.map\(PageRow::RetainedPlan\)",
                  rust_function_body(capture, "decode")),
        re.search(r"\bPageRow::RetainedPlan\(row\)\s*=>\s*\{[^{}]*\bheader\.retained\(row,\s*description\)",
                  rust_function_body(bound, "record")),
    )):
        variants.pop("Plans", None)
    return variants


def registered_capture_datasets(root, engine, provider_files, rust):
    """Follow a registered native selector through its production host dataset binding."""
    binding = root / "crates/culprit-core/src/read_adapter" / f"{engine}.rs"
    streamed = set().union(*(installed_streamed_datasets(root, engine, rust, family) for family in ("catalog", "cache")))
    streamed.update(installed_frozen_datasets(root, engine, rust))
    if not binding.is_file():
        return streamed
    modules = [rust.read(path).code for path in provider_files]
    sources = [(code, mask_tokens(code, literals=True)) for code in modules]
    provider = "\n".join(syntax for _, syntax in sources)
    installed, declared = installed_dataset_routes(root, engine, provider, rust)
    declared.update(streamed)
    sources.extend(installed)
    host = mask_tokens(rust.read(binding).code, literals=True)
    typed_route = installed_native_selector(root, engine, provider, host, rust)
    binding_calls = [syntax for _, syntax in sources]
    if typed_route:
        binding_calls.append(host)
        sources.extend(installed_read_catalog(root, engine, rust, provider))
    model = root / "crates/culprit-protocol/src/dataset.rs"
    model_syntax = mask_tokens(rust.read(model).code, literals=True) if model.is_file() else ""
    variants = native_dataset_bindings(host, "\n".join(binding_calls), model_syntax)
    registrations = installed[:-1]
    stream = installed_page_stream(root, engine, rust, installed, host, model_syntax)
    if installed and not registrations:
        registrations = registration_table(installed[0][0])
        stream = installed_page_request(root, engine, rust, installed[0][1], host, model_syntax)
        sources.extend(registrations)
    catalog, prepare = installed_selection_catalog(root, engine, rust, host) if typed_route else ("", "")
    instances = installed_instance_datasets(engine, host, provider, catalog, prepare) if prepare else {}
    pages = installed_page_datasets(root, engine, rust, host, provider, catalog, prepare) if prepare else {}
    native_datasets = dict(re.findall(
        r"(\w+)\s*=>\s*(?:snapshot\(SnapshotDataset|RecipeSelector::Focused\(FocusedRecipeKind)::(\w+)\)", host
    ))
    for code, syntax in sources:
        for call in NATIVE_REGISTRATION.finditer(code):
            if not syntax.startswith("Registration::", call.start()):
                continue
            end = after_balanced(syntax, call.end(), PARENTHESES, "(")
            args = syntax[call.end():end-1].strip().rstrip(",").strip()
            if call[1] != "snapshot":
                instance = re.fullmatch(r"ReadKind::Instance\(InstanceRead::(\w+)\)", args)
                if instance and instance[1] in instances:
                    declared.add(instances[instance[1]])
                    continue
                wrapped = re.fullmatch(r"ReadKind::Snapshot\s*\((.*)\)", args, re.S)
                if not wrapped:
                    direct = re.fullmatch(r"ReadKind::(\w+)", args)
                    if (
                        typed_route and direct and direct[1] in native_datasets
                        and re.search(rf"\b(?:CaptureSelection|InstanceRead)::{direct[1]}\b[^=]*=>", provider)
                    ):
                        declared.add(native_datasets[direct[1]])
                    continue
                args = wrapped[1].strip()
            slug = call[2].rsplit(".", 1)[-1]
            if call[1] != "snapshot" and args in pages:
                candidates = (pages[args],)
            elif args.startswith("Recipe::"):
                mapping = stream if stream and (code, syntax) in registrations else variants
                candidates = (dataset for selector in re.findall(r"::([A-Z]\w*)", args)
                              for dataset in mapping.get(selector, ()))
            else:
                continue
            for dataset in candidates:
                if re.sub(r"(?<!^)([A-Z])", r"-\1", dataset).lower() == slug:
                    declared.add(dataset)
    return declared


def verify_runtime_dataset_inventory(registry, portable):
    name = "shared_snapshot_datasets_have_two_installed_provider_owners"
    syntax = mask_tokens(registry, literals=True)
    test = rust_function_body(syntax, name)
    shared = re.search(r"\blet shared\s*=\s*\[([^\]]*)\]\s*;", test)
    if not shared or not re.search(rf"#\[test\]\s*fn {name}\(", syntax):
        raise RuntimeError(f"missing Workspace runtime dataset inventory in {name}")
    actual = Counter(re.findall(r"\bSnapshotDataset::(\w+)\b", shared[1]))
    expected = Counter(portable)
    if actual != expected:
        raise RuntimeError(
            f"Workspace runtime dataset inventory in {name} differs from SnapshotDataset: "
            f"missing {sorted(expected - actual)}, extra or repeated {sorted(actual - expected)}"
        )


def verify_dataset_owners(root, rust=None):
    rust = rust or RustSources(root)
    model = root / "crates/culprit-protocol/src/dataset.rs"
    if not model.is_file() and not rust.strict:
        return
    variants = _extract_pub_enum_variants(model.read_text(), "DatasetFields") or set()
    if rust.strict:
        binding = root / "crates/culprit-core/src/telemetry/state.rs"
        if "Native" not in variants or len(variants) < 2:
            raise RuntimeError(f"cannot identify the shared and native dataset variants in {model}")
        if not re.search(
            r"\bpub type SnapshotDataset\s*=\s*culprit_protocol::DatasetFields<NativeDataset>\s*;",
            rust.read(binding).code,
        ):
            raise RuntimeError(f"SnapshotDataset must use the shared Protocol dataset inventory in {binding}")
    portable = variants - {"Native"}
    if rust.strict:
        registry = root / "crates/culprit-workspace/src/registry.rs"
        verify_runtime_dataset_inventory(registry.read_text(), portable)
    owners = {variant: set() for variant in portable}
    for provider in root.glob("crates/engines/*/provider"):
        engine = provider.parent.name
        provider_files = list(legacy_rust_files(provider / "src"))
        for name in registered_capture_datasets(root, engine, provider_files, rust) & portable:
            owners[name].add(engine)
        for path in provider_files:
            # Count only live selectors. Keep the historical line cutoff as a second
            # constraint so a previously discarded suffix cannot supply the missing owner.
            source = rust.read(path)
            evidence = re.sub(r"//[^\n]*", lambda m: " " * len(m[0]), source.raw)
            claimed = [m for m in DATASET_EMISSION.finditer(evidence) if m[1] in owners]
            if claimed:
                syntax = mask_tokens(without_doc_attributes(source.code), literals=True)
                for match in claimed:
                    if syntax[match.start(1):match.end(1)] == match[1]:
                        owners[match[1]].add(engine)
    for name, engines in sorted(owners.items()):
        if len(engines) < 2:
            raise RuntimeError(f"shared SnapshotDataset::{name} needs two provider owners, found {sorted(engines)}")


# Upper bounds for non-test code. --report prints the measured sites even when a bound is exceeded.
REFINE_VIEW_SWITCH_CEILING = 0
CHECK_ID_CEILINGS = {
    # (.check comparisons, other check-ID and plan-rule operations)
    "culprit-checks": (0, 0),
    "culprit-synthesis": (0, 0),
    "culprit-workspace": (0, 0),
}
ENGINE_REFERENCE_CEILINGS = {
    "culprit-plans/src/insights": 0,
    "culprit-workspace": 0,
    "culprit-synthesis": 0,
    "culprit-warehouse": 0,
    "culprit-collector": 0,
    "culprit-evidence": 0,
    "authentication/culprit-auth": 0,
    "authentication/culprit-auth-aws": 0,
    "authentication/culprit-auth-azure": 0,
    "culprit-cloud": 0,
    "culprit-cli": 0,
    "culprit-mcp": 0,
}
CORE_HELPER_CALL_CEILING = 0
SPEC_VARIANT_CEILING = 0
PORTABLE_FIELD_CEILING = 0
CLI_DIRECT_STORE_CEILING = 0

ENGINE_REFERENCE = re.compile(r"\bEngine\s*::\s*(?!ALL\b|engines_where\b)\w+")
# Match a longer compound owner before a previously registered prefix.
ENGINE_PATTERN = "|".join(re.escape(name) for name in sorted(ENGINE_BY_SPELLING, key=lambda n: (-len(n), n)))
ENGINE_NAME = re.compile(ENGINE_PATTERN, re.IGNORECASE)
CORE_MODEL_CRATES = ("culprit-core", "culprit-model")
CALL_ARGUMENTS = r"\s*(?:::\s*<[^;{}()]+>\s*)?\("
LEGACY_CHECK_SWITCH = re.compile(r"\.\s*check\s*(?:[!=]=|\.\s*as_str\s*\(\s*\))")
CHECK_OPERATION = re.compile(
    r"\.\s*(?:(?P<comparison>check)\s*[!=]=|(?P<borrow>check)\s*\.\s*as_str\s*\(\s*\)"
    r"|(?P<id>id)\s*(?:[!=]=|\.\s*as_str\s*\(\s*\)\s*[!=]=|\.\s*starts_with\s*\()"
    r"|(?P<rule>rule)\s*==|(?P<strip>strip_prefix)\s*\()"
    r"|\b(?P<format>format(?:_args)?)\s*!\s*\("
    r"|\bFindingId\s*::\s*(?P<parse>parse)\s*\("
    r"|\bCheckId\s*::\s*(?P<check_id>parse|try_from)\s*\("
)
CHECK_INVOCATION = re.compile(r"\bcheck\s*!\s*")
CHECK_REGISTRATION = re.compile(
    rf"\s*\w+\s*:\s*({PATH.pattern})\s*,\s*kit\s*=\s*{PATH.pattern}"
    rf"(?:\s*,\s*observes\s*=\s*({PATH.pattern}))?\s*,?\s*"
)
MACRO_DELIMITERS = {"(": PARENTHESES, "[": BRACKETS, "{": BRACES}
CHECK_DECLARATION = re.compile(r"\bstatic\s+(\w+)\s*:\s*LazyLock\s*<\s*CheckDecl\s*>")


CHECK_REQUIREMENTS = re.compile(r",\s*&\s*\[\s*Requirement\s*::\s*\w+")
ADDITIONAL_OBSERVATION = re.compile(r"\bRequirement\s*::\s*Additional\s*\(")


class RegisteredCheckDeclaration(NamedTuple):
    identity: str
    path: Path
    id_argument: int | None
    observation: bool


def lazy_check_initializer(syntax, declaration):
    init = re.compile(r"\s*=\s*LazyLock::new\(").match(syntax, declaration.end())
    if not init:
        return None
    return init.end(), after_balanced(syntax, init.end(), PARENTHESES, "(")


def declared_check_id(body, constant_value):
    ids = re.findall(
        r'\bCheckId::parse\(\s*(?:"([a-z0-9_-]+)"|(\w+))\s*\)',
        body,
    )
    if len(ids) != 1:
        return None
    literal, constant = ids[0]
    return literal or constant_value(constant)


def location(path, body, offset, description):
    line = body.count("\n", 0, offset) + 1
    return f"{path.as_posix()}:{line} {description}"


def analysis_sources(crates):
    for source in (crates / "culprit-core/src/analysis", crates / "culprit-checks/src"):
        if source.is_dir():
            yield source


def check_registrations(path, syntax, *, source=None, offset=0):
    registered = {}
    for call in CHECK_INVOCATION.finditer(syntax):
        opening = syntax[call.end():call.end() + 1]
        position = offset + call.start()
        site = location(path, source or syntax, position, "unrecognized production check registration")
        if opening not in MACRO_DELIMITERS:
            raise RuntimeError(site)
        start = call.end() + 1
        try:
            end = after_balanced(syntax, start, MACRO_DELIMITERS[opening], opening) - 1
        except RuntimeError as err:
            raise RuntimeError(site) from err
        arguments = syntax[start:end]
        declaration = CHECK_REGISTRATION.fullmatch(arguments)
        if not declaration:
            raise RuntimeError(site)
        owner = declaration[1]
        if owner in registered:
            raise RuntimeError(location(path, source or syntax, position, f"duplicate registered check {owner}"))
        registered[owner] = position, declaration[2] is not None
    return registered


LIFETIME_PARAMETERS = r"<\s*'\w+(?:\s*,\s*'\w+)*\s*,?\s*>"
INHERENT_IMPL = re.compile(
    rf"\bimpl(?:\s*{LIFETIME_PARAMETERS}\s*|\s+)({PATH.pattern})(?:\s*{LIFETIME_PARAMETERS})?\s*\{{"
)


# Only an ID immediately consumed by the declaration itself is a construction site.
# Keep the registration path as the owner of all other ID operations.
DECLARED_ID_ARGUMENT = re.compile(
    r"\bCheckDecl\s*::\s*new\s*\(\s*(?:\w+::)*(?P<parse>CheckId::parse)\(\s*\w*\s*\)"
    r"\s*\.\s*(?:expect|unwrap)\s*\(\s*\)\s*,"
)


TYPED_CHECK_FAMILY = re.compile(r"\bstatic\s+(\w+)\s*:\s*LazyLock\s*<\s*CheckId\s*>")
TYPED_CHECK_ARGUMENT = re.compile(
    rf"\bCheckDecl\s*::\s*new\s*\(\s*({PATH.pattern})\s*\.\s*clone\s*\(\s*\)\s*,"
)


def declaration_crate(manifest):
    data = tomllib.loads(manifest.read_text())
    return data.get("lib", {}).get("name") or data["package"]["name"].replace("-", "_")


def check_kit_families(crates, rust):
    """Shared finding namespaces are typed IDs, distinct from an engine's check policy."""
    families = {}
    manifest = crates / "culprit-check-kit/Cargo.toml"
    if not manifest.is_file():
        return families
    package = declaration_crate(manifest)
    for path, code in rust.under(manifest.parent / "src"):
        if "CheckId" not in code:
            continue
        for module in rust.modules[path]:
            for family in TYPED_CHECK_FAMILY.finditer(module.surface):
                initializer = lazy_check_initializer(module.syntax, family)
                if not initializer:
                    continue
                start, end = initializer
                body = module.body[start:end - 1]
                identity = re.fullmatch(
                    r'\s*\|\s*\|\s*CheckId::parse\(\s*"([a-z0-9_-]+)"\s*\)\s*\.\s*'
                    r'(?:unwrap\(\)|expect\("[^"]*"\))\s*', body,
                )
                key = (package, *module.name, family[1])
                families[key] = identity[1] if identity and key not in families else None
    return families


def check_declarations(crates, rust):
    """Only direct owner statics in Kit, Checks and Knowledge declare shipped checks."""
    declarations = {}
    families = check_kit_families(crates, rust)
    manifests = [
        *(crates / "culprit-check-kit").glob("Cargo.toml"),
        *(crates / "culprit-checks").glob("Cargo.toml"),
        *(crates / "engines").glob("*/knowledge/Cargo.toml"),
    ]
    for manifest in sorted(manifests):
        package = declaration_crate(manifest)
        for path, code in rust.under(manifest.parent / "src"):
            if "CheckDecl" not in code:
                continue
            for module in rust.modules[path]:
                constants = {}
                for _, _, name, value in string_constants(module.body, module_item_surface(module.surface)):
                    constants[name] = value if name not in constants else None
                for declaration in CHECK_DECLARATION.finditer(module.surface):
                    key = (package, *module.name, declaration[1])
                    if key in declarations:
                        declarations[key] = None
                        continue
                    declarations[key] = registered_declaration(module, declaration, constants, families)
    return declarations


def registered_declaration(module, declaration, constants, families):
    initializer = lazy_check_initializer(module.syntax, declaration)
    if not initializer:
        return None
    body, end = initializer
    identity = declared_check_id(module.body[body:end], constants.get)
    shared = TYPED_CHECK_ARGUMENT.findall(module.syntax, body, end)
    if shared:
        identity = families.get(path_parts(shared[0])) if len(shared) == 1 and not identity else None
    if not identity or not CHECK_REQUIREMENTS.search(module.syntax, body, end):
        return None
    additional = ADDITIONAL_OBSERVATION.search(module.syntax, body, end)
    constructor = DECLARED_ID_ARGUMENT.search(module.syntax, body, end)
    site = module.offset + constructor.start("parse") if constructor else None
    return RegisteredCheckDeclaration(identity, module.path, site, additional is not None)


def imported_check_values(module, values):
    """Honor explicit grouped imports and aliases. Competing declarations cannot choose an owner."""
    resolved = dict(values)
    for declaration in USE.finditer(module.surface):
        start = declaration.end()
        for path, alias in import_paths(module.syntax[start:module.syntax.index(";", start)]):
            for item, identity in values.items():
                if item[:len(path)] == path:
                    local = (alias, *item[len(path):])
                    if local != item:
                        resolved[local] = identity if local not in resolved else None
    return resolved


def check_owners(crates, rust, declaration_sites=None):
    """Follow each registered path to its unique declaration in the actual import scope."""
    owners = {}
    declarations = check_declarations(crates, rust)
    for source in analysis_sources(crates):
        for path, body in rust.under(source / "checks"):
            for module in rust.modules[path]:
                registrations = check_registrations(path, module.syntax, source=body, offset=module.offset)
                if not registrations:
                    continue
                imported = imported_check_values(module, declarations)
                for name, (position, observed) in registrations.items():
                    declared = imported.get(path_parts(name))
                    if not declared:
                        raise RuntimeError(location(path, body, position, f"cannot identify the registered CheckDecl {name}"))
                    if declared.observation != observed:
                        raise RuntimeError(location(path, body, position, f"observation binding disagrees with {name}"))
                    if declared.identity in owners:
                        raise RuntimeError(location(path, body, position, f"duplicate registered check {declared.identity}"))
                    if declaration_sites is not None and declared.id_argument is not None:
                        declaration_sites.add((declared.path, declared.id_argument))
                    owners[declared.identity] = {path}
    if rust.strict and not owners:
        raise RuntimeError("no production check IDs found in analysis checks")
    return owners


STRING_VALUE = re.compile(r'\s*(?:r(?P<hashes>#*))?"(?P<value>[^"\n]*)"(?(hashes)(?P=hashes))')
CONSTANT = re.compile(r"\bconst\s+(\w+)\s*:\s*&\s*(?:'static\s+)?str\s*=")
FIELD_SUBJECT = re.compile(r"[\s&*]*(?:\w+\s*\.\s*)+(check|id|rule)(?:\s*\.\s*as_str\s*\(\s*\))?\s*$")


def string_constants(body, syntax):
    bindings = []
    for decl in CONSTANT.finditer(syntax):
        if literal := STRING_VALUE.match(body, decl.end()):
            start, end = containing_block(syntax, decl.start())
            if re.match(r"\s*;", body[literal.end():]):
                bindings.append((start, end, decl[1], literal["value"]))
    return bindings


def literal_operand(text, constants):
    if literal := STRING_VALUE.match(text):
        return literal["value"], literal.end()
    if name := re.match(r"\s*([A-Z_]\w*)\b", text):
        return constants.get(name[1]), name.end()
    return None, 0


def tuple_items(text):
    text = text.strip()
    if text.startswith("(") and text.endswith(")"):
        inner = text[1:-1]
        return [inner[i:i+len(part)] for i, part in comma_separated(mask_tokens(inner, literals=True))]
    return [text]


def pattern_uses(subject, pattern, constants, owners, path):
    fields = tuple_items(subject)
    values = tuple_items(pattern)
    if len(fields) != len(values):
        return False
    for field, value in zip(fields, values):
        if selector := FIELD_SUBJECT.fullmatch(field):
            for choice in value.split("|"):
                literal, _ = literal_operand(choice.strip().lstrip("&"), constants)
                if literal is None:
                    continue
                check = literal.partition(":")[0]
                if selector[1] == "rule" or (check in owners and path not in owners[check]):
                    return True
    return False


def match_patterns(body, syntax):
    """Yield the scrutinee and arm patterns, without scanning arm bodies for ID literals."""
    for switch in re.finditer(r"\bmatch\s+([^;{}]+?)\s*\{", syntax):
        subject = switch[1]
        if not any(FIELD_SUBJECT.fullmatch(item) for item in tuple_items(subject)):
            continue
        end = after_balanced(syntax, switch.end(), BRACES, "{") - 1
        start = switch.end()
        while start < end:
            arrow = syntax.find("=>", start, end)
            if arrow == -1:
                break
            pattern = re.split(r"\s+if\b", body[start:arrow].strip().lstrip(",").strip(), maxsplit=1)[0]
            yield switch.start(), subject, pattern
            pos = arrow + 2
            # A braced arm may omit the comma. Other arms end at the next top-level comma.
            while pos < end and syntax[pos].isspace():
                pos += 1
            if syntax[pos:pos+1] == "{":
                start = after_balanced(syntax, pos+1, BRACES, "{")
            else:
                _, expr = next(comma_separated(syntax[pos:end]))
                start = pos + len(expr) + 1
    for switch in re.finditer(r"\bmatches\s*!\s*\(", syntax):
        end = after_balanced(syntax, switch.end(), PARENTHESES, "(") - 1
        parts = list(comma_separated(syntax[switch.end():end]))
        if len(parts) >= 2:
            offset, pattern = parts[1]
            yield switch.start(), parts[0][1].strip(), body[switch.end()+offset:switch.end()+offset+len(pattern)]


def fixed_id_selectors(body, syntax, owners):
    """Recognize a local selection among literal check IDs, e.g. pressure/health's check variable."""
    for binding in re.finditer(r"\blet\s+(\w+)\s*=\s*match\s+[^{};]+\{", syntax):
        end = after_balanced(syntax, binding.end(), BRACES, "{") - 1
        choices = set()
        for _, arm in comma_separated(body[binding.end():end]):
            _, arrow, result = arm.partition("=>")
            if arrow:
                literal = STRING_VALUE.fullmatch(result.strip())
                if literal and literal["value"] in owners:
                    choices.add(literal["value"])
                elif result.strip() != "continue":
                    break
        else:
            if choices:
                _, scope_end = containing_block(syntax, binding.start())
                yield binding[1], end, scope_end, choices


def check_id_operations(body, owners, path):
    # Literals name IDs, so read operands from body. Only Rust syntax can perform the operation.
    # Same-scope const operands are recognized; general data flow and macro expansion are not.
    syntax = mask_tokens(body, literals=True)
    bindings = string_constants(body, syntax)
    selectors = list(fixed_id_selectors(body, syntax, owners))

    def constants_at(pos):
        return {name: value for start, end, name, value in sorted(bindings) if start <= pos < end}

    for op in CHECK_OPERATION.finditer(syntax):
        field = op.lastgroup
        excerpt = body[op.start():op.end()]
        if field == "borrow":
            continue
        constants = constants_at(op.start())
        value, length = literal_operand(body[op.end():], constants)
        if value is None:
            if field == "comparison" and (operand := re.match(r"\s*(\w+)\b(?!\s*[.(])", body[op.end():])):
                if any(name == operand[1] and start < op.start() < end and any(path not in owners[c] for c in choices)
                       for name, start, end, choices in selectors):
                    yield field, op.start(), excerpt + operand[0]
            continue
        if field == "format":
            captured = re.match(r"^\{(\w+)\}", value)
            if captured and captured[1] in constants:
                value = constants[captured[1]] + value[captured.end():]
        check, colon, _ = value.partition(":")
        if field not in {"comparison", "rule"} and check not in owners:
            continue
        if field in {"strip", "format", "parse"} and not colon:
            continue
        if field != "rule" and path in owners.get(check, ()):
            continue
        yield field, op.start(), " ".join(body[op.start():op.end()+length].split())
    counted = set()
    for pos, subject, pattern in match_patterns(body, syntax):
        if pos not in counted and pattern_uses(subject, pattern, constants_at(pos), owners, path):
            counted.add(pos)
            yield "match", pos, " ".join(f"{subject.strip()} matches {pattern.strip()}".split())


def legacy_switch_sites(root, rust):
    # The original switch rule scans literal-visible text; examples belong in a line comment.
    for source in analysis_sources(root / "crates"):
        for directory in ("refine", "views"):
            for path in legacy_rust_files(source / directory):
                body = rust_line_source(rust, path)
                for match in LEGACY_CHECK_SWITCH.finditer(body):
                    yield location(path.relative_to(root), body, match.start(), match[0])


def check_id_ceilings(root, rust):
    # ID registrations and operations only in files reached through include! escape this module walk.
    crates = root / "crates"
    declaration_sites = set()
    owners = check_owners(crates, rust, declaration_sites)
    for scope, (comparison_ceiling, operation_ceiling) in CHECK_ID_CEILINGS.items():
        comparisons, operations = [], []
        directories = analysis_sources(crates) if scope == "culprit-checks" else (crates / scope,)
        for directory in directories:
            for path, body in rust.under(directory):
                for field, offset, excerpt in check_id_operations(body, owners, path):
                    if field == "check_id" and (path, offset) in declaration_sites:
                        continue
                    site = location(path.relative_to(root), body, offset, excerpt)
                    if field == "comparison":
                        comparisons.append(site)
                    else:
                        operations.append(site)
        yield "check-ID comparison", scope, comparison_ceiling, comparisons
        yield "other check-ID or rule operation", scope, operation_ceiling, operations


def engine_reference_sites(root, directory, rust):
    # References in files reached only through include! are outside the module walk.
    registry = root / "crates/culprit-workspace/src/registry.rs"
    for path, body in rust.under(directory):
        if path != registry:
            syntax = mask_tokens(body, literals=True)
            imports = []
            for use in USE.finditer(syntax):
                end = syntax.index(";", use.end()) + 1
                imports.append((use.start(), end))
                for parts, _ in import_paths(syntax[use.end():end-1]):
                    if len(parts) >= 2 and parts[-2] == "Engine" and parts[-1] not in {"ALL", "engines_where"}:
                        # A glob imports every variant. Renaming Engine itself needs name resolution beyond this token rule.
                        leaves = sorted(ENGINE_VARIANTS) if parts[-1] == "*" else [parts[-1]]
                        for leaf in leaves:
                            yield location(path.relative_to(root), body, use.start(), f"use Engine::{leaf}")
            for match in ENGINE_REFERENCE.finditer(syntax):
                if not any(start <= match.start() < end for start, end in imports):
                    yield location(path.relative_to(root), body, match.start(), match[0])
            # An ordinary string cannot resolve a Rust path. Attribute macros can consume
            # quoted paths, so charge literal Engine:: references in every non-doc attribute.
            for attr in ATTR.finditer(syntax):
                end = after_balanced(syntax, attr.end(), BRACKETS, "[")
                if re.match(r"\s*doc\b", syntax[attr.end():end]):
                    continue
                for literal in RUST_TOKENS.finditer(body, attr.end(), end):
                    for match in ENGINE_REFERENCE.finditer(literal[0]):
                        yield location(path.relative_to(root), body, literal.start() + match.start(), match[0])


def engine_path_owner(path):
    for part in reversed((*path.parts[:-1], path.stem)):
        tag = part.replace("_", "-")
        if tag in ENGINE_DIRS:
            return tag
    return None


def verify_cli_roster(root, rust):
    """Only application startup and the static argument choices construct a built-in roster."""
    source = root / "crates/culprit-cli/src"
    entry_points = {source / "main.rs": "main", source / "conn_cmd.rs": "engine_choices"}
    for path, body in rust.under(source):
        if not any(marker in body for marker in ("builtin_roster", "builtin_subset", "culprit_portable_roster")):
            continue
        syntax = mask_tokens(without_doc_attributes(body), literals=True)
        allowed = _function_body_ranges(syntax, (entry_points[path],)) if path in entry_points else []
        for match in re.finditer(r"\b(?:builtin_roster|builtin_subset)\b", syntax):
            if match[0] == "builtin_roster" and any(start < match.start() < end for start, end in allowed):
                continue
            raise RuntimeError(location(path.relative_to(root), body, match.start(),
                                        "CLI must use the selected roster outside startup and static engine choices"))
        for declaration in USE.finditer(syntax):
            end = syntax.index(";", declaration.end())
            for parts, alias in import_paths(syntax[declaration.end():end]):
                if alias == "*" and parts[0] == "culprit_portable_roster":
                    raise RuntimeError(location(path.relative_to(root), body, declaration.start(),
                                                "CLI must use the selected roster and import specific portable types"))


def verify_core_report_bindings(root, rust):
    """Core supplies native data to Checks. Report bindings may only dispatch through the selected owner."""
    core = root / "crates/culprit-core/src"
    bindings = (Path("finding"), Path("verification"), Path("analysis/summary"))
    decisions = re.compile(r"\b(?:PlanIndexUse|VerifiedFinding|VerifyStatus)\b")
    for path, body in rust.under(core):
        relative = path.relative_to(root)
        code = without_doc_attributes(body)
        module = path.relative_to(core).with_suffix("")
        if any(module.is_relative_to(binding) for binding in bindings):
            if match := ENGINE_NAME.search(code):
                raise RuntimeError(location(relative, code, match.start(), "bind engine policy through the selected owner"))
        if decisions.search(code) and (match := decisions.search(mask_tokens(code, literals=True))):
            raise RuntimeError(location(relative, code, match.start(), f"{match[0]} report decision belongs to Checks"))
        for offset, key in rust_string_literals(code):
            if key.startswith(("model.absence.", "model.verify.")):
                raise RuntimeError(location(relative, code, offset, "report wording belongs with the decision"))


def verify_shared_analysis_policy(root, rust):
    """Native thresholds and source labels cross the boundary through the engine policy."""
    crates = root / "crates"
    for source in (*analysis_sources(crates), crates / "culprit-check-kit/src"):
        for path, body in rust.under(source):
            owner = engine_path_owner(path.relative_to(source))
            relative = path.relative_to(root)
            code = without_doc_attributes(body)
            for offset, value in rust_string_literals(code):
                prefix, _, suffix = value.partition(".")
                tag = engine_tag(suffix.partition(".")[0])
                if prefix == "provider" and tag in ENGINE_DIRS and tag != owner:
                    raise RuntimeError(location(relative, code, offset, "provider message belongs to its engine"))
            if not owner and "setting" in code:
                verify_shared_setting_access(relative, code)


def verify_shared_setting_access(relative, code):
    """Only common wire markers such as the replica role have a shared setting name."""
    syntax = mask_tokens(code, literals=True)
    for call in re.finditer(r"(\.|::)\s*(?:r#)?setting\s*\(", syntax):
        end = after_balanced(syntax, call.end(), PARENTHESES, "(")
        arguments = list(comma_separated(syntax[call.end():end - 1]))
        key = 0 if call[1] == "." else 1
        name = re.sub(r"\s+", "", arguments[key][1]) if key < len(arguments) else ""
        if not re.fullmatch(r"culprit_model::catalog::[A-Z][A-Z_0-9]*", name):
            raise RuntimeError(location(relative, code, call.start(), "native setting lookup belongs to its engine"))


def engine_fact_pattern(except_owner=None):
    names = {name for name in ENGINE_NAMES if engine_tag(name) != except_owner}
    tags = ENGINE_DIRS - {except_owner}
    modules = tags | {tag.replace("-", "_") for tag in tags} | {name.lower() for name in names}
    return re.compile(
        rf"\b(?:{alternatives(names)})(?:Fact|OperationalFact|SourceObservation)\b"
        rf"|\bEngineFact::(?:{alternatives(names)})\b"
        rf"|\bfacts::(?:{alternatives(modules)})\b"
    )


def collector_journal_spans(relative, code):
    if not relative.is_relative_to(Path("crates/culprit-collector")):
        return []
    syntax = mask_tokens(code, literals=True)
    paths = re.finditer(
        r"\brusqlite\b(?=\s*::)"
        r"(?:\s*::\s*(?:Error\s*::\s*SqliteFailure\b|"
        r"OpenFlags\s*::\s*SQLITE_OPEN_(?:READ_ONLY|READ_WRITE|NO_MUTEX|URI)\b))?",
        syntax,
    )
    spans = [item.span() for item in paths]
    if relative == Path("crates/culprit-collector/src/journal_open.rs"):
        for constant, filename in (
            ("CAPTURE_JOURNAL_FILENAME", "journal.sqlite3"),
            ("DELIVERY_JOURNAL_FILENAME", "delivery.sqlite3"),
            ("RECOVERY_JOURNAL_FILENAME", "recovery.sqlite3"),
            ("FILE_SINK_JOURNAL_FILENAME", "warehouse.sqlite3"),
            ("SCHEDULE_JOURNAL_FILENAME", "schedule.sqlite3"),
        ):
            spans.extend(
                item.span(1)
                for item in re.finditer(rf'\bconst {constant}: &str = ("{re.escape(filename)}");', code)
            )
    return spans


def pgwire_driver_spans(relative, code):
    if not relative.is_relative_to(Path("crates/culprit-pgwire/src")):
        return ()
    # These are driver crate paths, not engine policy. The manifest and resolved graph are checked separately.
    syntax = mask_tokens(code, literals=True)
    return tuple(match.span() for match in re.finditer(r"\btokio_postgres(?:_rustls)?\b(?=\s*::)", syntax))


def warehouse_endpoint_spans(relative, code):
    if relative != Path("crates/culprit-protocol/src/warehouse_connection.rs"):
        return ()
    # WarehouseEndpoint names the analytical warehouse sink backend, never an analyzed target database.
    syntax = mask_tokens(code, literals=True)
    spans = []
    for declaration in re.finditer(r"\bpub\s+enum\s+WarehouseEndpoint\s*\{", syntax):
        start = declaration.end()
        end = after_balanced(syntax, start, BRACES, "{") - 1
        spans.extend((start + m.start(), start + m.end()) for m in re.finditer(r"\bClickhouse\b(?=\s*\{)", syntax[start:end]))
    return tuple(spans)


def foundation_engine_sites(root, directory, rust, *, owner=None, owners=None):
    # The production walk leaves comments, docs and test-only modules outside the boundary.
    allowed = owners if owners is not None else FAMILY_CLIENTS if owner == "postgres-family" else {owner}
    for path, body in rust.under(directory):
        relative = path.relative_to(root)
        code = without_doc_attributes(body)
        # A local journal driver, its qualified discriminants and its fixed
        # filenames never identify a target database.
        wire_names = (
            *collector_journal_spans(relative, code),
            *pgwire_driver_spans(relative, code),
            *warehouse_endpoint_spans(relative, code),
        )
        for match in ENGINE_NAME.finditer(code):
            if engine_tag(match[0]) not in allowed and not any(start <= match.start() < end for start, end in wire_names):
                yield location(relative, body, match.start(), match[0])


def shadowed_function_names(module, candidate_names):
    """Ordinary let bindings, local fn items and named parameters shadow imported functions."""
    synt = module.syntax
    for binding in re.finditer(r"\blet\s+(?:mut\s+)?(\w+)\s*[:=]", synt):
        if binding[1] in candidate_names:
            _, end = containing_block(synt, binding.start())
            initialized = synt.find(";", binding.end(), end)
            if initialized >= 0:
                yield initialized + 1, end, {binding[1]: None}
    for fn in re.finditer(r"\bfn\s+(\w+)\s*(?:<[^;{]*?>\s*)?\(", synt):
        if fn[1] in candidate_names and not module.surface[fn.start():fn.end()].strip():
            begin, end = containing_block(synt, fn.start())
            yield begin, end, {fn[1]: None}
        end = after_balanced(synt, fn.end(), PARENTHESES, "(")
        params = dict.fromkeys(name for name in re.findall(r"\b(\w+)\s*:(?!:)", synt[fn.end():end])
                               if name in candidate_names)
        if params and (block := re.match(r"[^;{]*\{", synt[end:])):
            begin = end + block.end()
            yield begin, after_balanced(synt, begin, BRACES, "{"), params


def source_item(sources, package, identity):
    if identity and identity[0] == "<external>":
        dependency = identity[1].replace("_", "-")
        if dependency in sources:
            return dependency, sources[dependency].resolve((), ("crate", *identity[2:]))
    return package, identity


def native_helper_sites(root, rust, package, modules, sources):
    # A string cannot call a Rust free function or pass it as a callback operand. Count resolved
    # source calls and callbacks. Macro-generated calls and indirect dispatch require expansion/type analysis.
    sites = {}
    names = sources[package]

    def is_engine_helper(identity):
        crate, item = source_item(sources, package, identity)
        return item and sources[crate].items.get(item) == "fn" and ENGINE_MODULES.intersection(item[:-1])

    for module in modules:
        if engine_path_owner(module.path.relative_to(root / "crates" / package / "src")) or ENGINE_MODULES.intersection(module.name):
            continue
        syntax = module.syntax
        local_uses = []
        import_ranges = []
        for use in USE.finditer(syntax):
            end = syntax.index(";", use.end()) + 1
            import_ranges.append((use.start(), end))
            if USE.match(module.surface, use.start()):
                continue
            start_block, end_block = containing_block(syntax, use.start())
            bindings = {}
            for parts, alias in import_paths(syntax[use.end():end-1]):
                if alias == "*":
                    bindings.update(names.exports.get(names.resolve(module.name, parts[:-1]), {}))
                elif (identity := names.resolve(module.name, parts)) is not None:
                    bindings[alias] = identity
            local_uses.append((start_block, end_block, bindings))
        candidate_names = {alias for alias, item in names.visible[module.name].items()
                           if is_engine_helper(item)}
        candidate_names.update(alias for _, _, bindings in local_uses for alias in bindings)
        if candidate_names:
            local_uses.extend(shadowed_function_names(module, candidate_names))
        local_uses.sort(key=lambda binding: binding[0])
        for ref in FUNCTION_OPERAND.finditer(syntax):
            if any(start <= ref.start() < end for start, end in import_ranges):
                continue
            before = syntax[max(0, ref.start()-50):ref.start()].rstrip()
            if before.endswith((".", "::")) or re.search(r"\bfn$", before):
                continue
            if ref["callback"] is not None and not before.endswith(("(", ",")):
                continue
            parts = path_parts(ref["path"])
            local = {}
            for start, end, bindings in local_uses:
                if start <= ref.start() < end:
                    local.update(bindings)
            identity = names.resolve(module.name, parts, local)
            if is_engine_helper(identity):
                offset = module.offset + ref.start()
                sites[module.path, offset] = location(module.path.relative_to(root), rust.read(module.path).code, offset,
                                                     ref["path"] + (" (callback)" if ref["callback"] is not None else "("))
    return list(sites.values())


FUNCTION_OPERAND = re.compile(rf"(?P<path>{PATH.pattern})(?:{CALL_ARGUMENTS}|(?P<callback>\s*(?=[,)])))")
MODEL_ITEM = re.compile(r"\b(enum|struct)\s+([A-Z]\w*)\s*(?:<[^;{]*?>\s*)?(?:where\b[^{;]*\s*)?([({])")
MEMBER_START = re.compile(r"\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:r#)?(\w+)")
# Serialized field names may use snake_case, kebab-case or camelCase.
ENGINE_FIELD = re.compile(rf"(?i:{ENGINE_PATTERN})(?=[_-]|[A-Z])")
RETURN_ARROW = re.compile(r"\s*->\s*")
RUST_FUNCTION = re.compile(r"\bfn\s+(?:r#)?(\w+)\s*(?=[<(])")
TYPE_ALIAS = re.compile(r"\btype\s+(?:r#)?(\w+)\b")
TYPE_DELIMITERS = re.compile(r"->|(?<!#)\bwhere\b|[()\[\]{}<>=;]")
TYPE_GROUPS = {"(": PARENTHESES, "[": BRACKETS, "{": BRACES}
SPEC_RESULT_TRAITS = {("engines", "native"): "NativeEngineSpec"}
PRIMITIVE_TYPES = set("bool char str f32 f64 i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize".split())
PORTABLE_STD_TYPES = {"Option": "option", "String": "string", "Vec": "vec", "Result": "result", "Box": "boxed"}
# Direct record, callback and accessor types on the Profile. Concrete aliases are followed below.
PROFILE_SURFACE_TYPES = {
    "Ability", "AdviceFragment", "AdviceFragmentSet", "AdviceRelation", "AdviceSql", "AdviceSyntax", "CatalogKey", "CheckSupport", "CleanupEvidence", "Connect", "ConnectionChurnSpec",
    "ConnectionSecuritySpec", "ConstraintValidation", "CounterResetBasis", "CounterStartOverride", "CoverageInput", "DateCastIndexUse",
    "Dialect", "EngineAbilities", "EngineId", "DatabaseProduct", "SqlSyntax",
    "EvidencePresentation", "Fix", "FileKind", "IndexState", "IndexWriteAccounting", "LockHistory",
    "LeadingWildcardAdvice", "MeasurementScope", "Message", "NonSargableAdviceInput", "OnlineIndexDdlKind",
    "ParallelCatalogSettings", "ParallelWorkerRows", "ParallelWorkerUnit", "PartitionTail", "PlanSpillAdvice",
    "StatisticsAdviceFn", "StatisticsAdviceInput", "ValidateSessionGeneration", "AllowsRedirectTarget", "BlockingLockKind",
    "QueryLogDecoder",
    "PlanCatalogNumbers", "PlanCoverageWording", "PlanFlavorLabel", "PlanQueryWork", "QueryFamilyGrouping", "Refusal",
    "ReplicaLagKind", "Result", "SequenceAllocationAdvice", "SessionAction", "SessionActivity", "SessionIdFormat", "SettingChange", "SettingValue",
    "SignalRule", "SignalScope", "StatementMetrics", "StorageFileGrouping", "UnstableQueryGuidance", "UuidStorage", "WaitScope",
    "WaitSampling",
}


def serde_member_names(body, syntax):
    """Read the wire names of a declared member from literal-visible serde metadata, including cfg_attr."""
    for serde in re.finditer(r"\bserde\s*\(", syntax):
        end = after_balanced(syntax, serde.end(), PARENTHESES, "(") - 1
        for offset, option in comma_separated(syntax[serde.end():end]):
            if re.match(r"\s*(?:rename|alias)\s*[=(]", option):
                start = serde.end() + offset
                for token in RUST_TOKENS.finditer(body, start, start + len(option)):
                    if name := STRING_VALUE.fullmatch(token[0]):
                        yield name["value"]


def model_members(module):
    for decl in MODEL_ITEM.finditer(module.surface):
        kind, name, opener = decl.groups()
        delimiter = BRACES if opener == "{" else PARENTHESES
        end = after_balanced(module.syntax, decl.end(), delimiter, opener) - 1
        for offset, member in comma_separated(module.syntax[decl.end():end]):
            if kind == "struct" and opener == "(":
                yield kind, name, (), decl.end() + offset, member
            elif item := MEMBER_START.match(member):
                tail = member[item.end():].strip()
                if kind == "struct":
                    payload = tail.removeprefix(":")
                elif tail.startswith("{"):
                    # Named variant fields can have attributes and names that are not types.
                    payload = " ".join(field[m.end():] for _, field in comma_separated(tail[1:-1])
                                       if (m := MEMBER_START.match(field)))
                elif tail.startswith("("):
                    payload = tail[1:after_balanced(tail, 1, PARENTHESES, "(") - 1]
                else:
                    payload = ""  # An explicit discriminant is a value.
                start = decl.end() + offset
                attributes = member[:item.start(1)]
                wire = serde_member_names(module.body[start:start + len(attributes)], attributes)
                yield kind, name, (item[1], *wire), start + item.start(1), payload


def generic_type_parameters(module):
    for decl in re.finditer(r"\b(?:struct|enum|type)\s+(\w+)\s*<([^;{}]*?)>", module.surface):
        params = set()
        for _, param in comma_separated(decl[2]):
            if name := re.match(r"\s*(?:const\s+)?(\w+)", param):
                params.add(name[1])
        yield (*module.name, decl[1]), params


def type_boundary(syntax, start, stops):
    """Find an outer type delimiter in already masked Rust syntax."""
    angles = 0
    skip = start
    for token in TYPE_DELIMITERS.finditer(syntax, start):
        if token.start() < skip:
            continue
        spelling = token[0]
        if not angles and spelling in stops:
            if spelling == "{" and re.search(r"\w\s*!\s*$", syntax[start:token.start()]):
                break  # The brace belongs to a type macro, not a function body.
            return token
        if spelling in TYPE_GROUPS:
            skip = after_balanced(syntax, token.end(), TYPE_GROUPS[spelling], spelling)
        elif spelling == "<":
            angles += 1
        elif spelling == ">" and angles:
            angles -= 1
        elif spelling in {")", "]", "}", ">", ";"}:
            break
    raise RuntimeError(f"cannot scan Rust type reliably at source offset {start}")


def return_type(syntax, params_end):
    arrow = RETURN_ARROW.match(syntax, params_end)
    if not arrow:
        return "", params_end
    start = arrow.end()
    boundary = type_boundary(syntax, start, {"where", "{", ";"})
    return syntax[start:boundary.start()], boundary.start()


def alias_type(syntax, alias_end):
    assignment = type_boundary(syntax, alias_end, {"=", ";"})
    if assignment[0] == ";":
        return ""
    end = type_boundary(syntax, assignment.end(), {"where", ";"})
    return syntax[assignment.end():end.start()]


def function_params_end(syntax, start):
    if syntax[start:start + 1] == "<":
        start = type_boundary(syntax, start + 1, {">"}).end()
    params = re.compile(r"\s*\(").match(syntax, start)
    if not params:
        raise RuntimeError(f"cannot scan Rust function parameters reliably at source offset {start}")
    return after_balanced(syntax, params.end(), PARENTHESES, "(")


def trait_methods(module, trait):
    end = after_balanced(module.syntax, trait.end(), BRACES, "{") - 1
    body = module.syntax[trait.end():end]
    for method in RUST_FUNCTION.finditer(module_surface(body)):
        result, _ = return_type(body, function_params_end(body, method.end()))
        yield method, result


def profile_surface(module):
    """Field and inherent method types spelled by the Profile API, including callback pointers."""
    for kind, name, _, offset, payload in model_members(module):
        identity = (*module.name, name)
        if kind == "struct" and (identity in PROFILE_RECORDS
                                 or module.name == PROFILE_MODULE and name in PROFILE_PORTABLE_INPUTS):
            yield offset, name, payload, True

    for block in INHERENT_IMPL.finditer(module.surface):
        identity = (*module.name, block[1])
        if identity not in PROFILE_RECORDS or identity[-1] not in {"Profile", "PlanProfile", "GrammarProfile"}:
            continue
        close = after_balanced(module.syntax, block.end(), BRACES, "{") - 1
        body = module.syntax[block.end():close]
        public_function = rf"\bpub(?:\s*\([^)]*\))?\s+(?:(?:const|unsafe|async|extern)\s+)*{RUST_FUNCTION.pattern}"
        for method in re.finditer(public_function, module_surface(body)):
            start = method.end()
            if body[start] == "<":
                start = type_boundary(body, start + 1, {">"}).end()
            params = re.compile(r"\s*\(").match(body, start)
            if not params:
                raise RuntimeError(f"{module.path}: cannot scan {method[1]} parameters")
            end = after_balanced(body, params.end(), PARENTHESES, "(")
            result, _ = return_type(body, end)
            label = f"{identity[-1]}::{method[1]}"
            yield block.end() + method.start(), label, result, True
            for _, parameter in comma_separated(body[params.end():end - 1]):
                parameter = parameter.strip()
                if not parameter or re.fullmatch(r"&?\s*(?:'\w+\s*)?(?:mut\s+)?self", parameter):
                    continue
                argument = re.match(r"(?:mut\s+)?\w+\s*:\s*", parameter)
                if not argument:
                    raise RuntimeError(f"{module.path}: cannot scan {label} parameter {parameter}")
                value = parameter[argument.end():]
                if identity[-1] == "Profile" and (
                    (method[1] == "server_policy" and re.fullmatch(r"&\s*'a\s+ServerInfo", value))
                    or (method[1] == "server_name" and re.fullmatch(r"&\s*ServerInfo", value))
                ):
                    continue  # Saved server metadata is an input to policy selection, not a profile result.
                yield block.end() + method.start(), label, value, False


def direct_profile_types(root, rust, module, names):
    # The crate graph enforces separation from native code. This also keeps the public input and output types explicit.
    for offset, label, syntax, exposed in profile_surface(module):
        def reject(message):
            raise RuntimeError(profile_site(root, rust, module, offset, f"disallowed profile signature {label}: {message}"))

        if re.search(r"\bimpl\b|\w\s*!", syntax):
            reject("cannot scan an opaque type reliably")
        for token in PATH.finditer(re.sub(r"'\w+", " ", syntax)):
            parts = path_parts(token[0])
            if parts[-1] in PRIMITIVE_TYPES | {"mut", "dyn", "fn", "for"} or parts[-1].isdecimal():
                continue
            identity = names.resolve(module.name, parts)
            if (namespace := PORTABLE_STD_TYPES.get(parts[-1])) and (
                    len(parts) == 1 and identity is None
                    or identity in {("<external>", owner, namespace, parts[-1]) for owner in ("std", "core", "alloc")}):
                continue
            name = identity[-1] if identity else ""
            if name not in PROFILE_SURFACE_TYPES:
                reject(f"{token[0]} is outside the profile type allow-list")
        if syntax:
            yield module.name, syntax, exposed


PROFILE_NATIVE_TYPES = {
    "Engine", "NativeEngineSpec", "ServerInfo", "CollectionRequest", "CollectionDescription", "ReadReceipt",
    "Snapshot", "SnapshotOptIn", "SnapshotEvidence", "RetainedEvidence", "Observation", "EngineFact",
    "EditorCatalogQueries", "TableStat", "IndexStat", "ColumnInfo", "QueryStat",
}
PROFILE_CAPTURE_TYPE = re.compile(r"(?:Captured|Capture|Retained|Snapshot|Native\w*Catalog)\w*|[A-Z]\w*(?:Snapshot|NativeCatalog)\w*")


def spec_type_closure(sources, roots, edges, parameters, *, portable=False):
    # Follow syntactically visible fields, callback signatures, aliases and enum payloads for Core and Model.
    # Concrete associated types and arbitrary macro expansion are outside this walk.
    visited = set()
    while roots:
        package, module, types, params = roots.pop()
        names = sources[package]
        for token in PATH.finditer(types):
            parts = path_parts(token[0])
            if not parts[-1][:1].isupper() or parts[0] in params:
                continue
            owner, identity = source_item(sources, package, names.resolve(module, parts))
            if identity is None:
                if parts[-1] in PRELUDE_TYPES or parts[0] in names.externals:
                    continue
                raise RuntimeError(f"unresolved spec result type {token[0]} in crate::{'::'.join(module)} ({types.strip()})")
            if portable and (identity[-1] in PROFILE_NATIVE_TYPES or PROFILE_CAPTURE_TYPE.fullmatch(identity[-1])):
                raise RuntimeError(f"profile type graph reaches {token[0]} in crate::{'::'.join(module)} ({types.strip()})")
            item = (owner, identity)
            if item in visited:
                continue
            visited.add(item)
            roots.extend((owner, identity[:-1], payload, parameters.get(item, ()))
                         for payload in edges.get(item, ()))
    return visited


def spec_and_field_sites(root, rust, crate_modules, sources):
    # Follow concrete type paths, named aliases, fields and variant payloads. Associated types and macro expansion
    # require the compiler. An unknown concrete name on a reachable edge must be diagnosed, not silently discarded.
    edges = {(package, identity): [fields] for package, names in sources.items()
             for identity, fields in names.record_fields.items()}
    variants, fields = {}, {}
    for package, names in sources.items():
        for identity, members in names.catalogs.items():
            item = (package, identity)
            edges[item] = [payload for _, _, _, payload in members]
            for member, module, offset, _ in members:
                if ENGINE_NAME.search(member):
                    marker = (module.path.relative_to(root), module.offset + offset)
                    variants.setdefault(item, {})[marker] = f"{identity[-1]}::{member}"
    parameters = {}
    returned = []
    portable_results, portable_inputs, profiles = [], [], []
    for package, module in crate_modules:
        parameters.update(((package, identity), params) for identity, params in generic_type_parameters(module))
        model = module.name
        path = module.path.relative_to(root)
        source_root = Path("crates") / package / "src"
        portable = not engine_path_owner(path.relative_to(source_root)) and not ENGINE_MODULES.intersection(model)
        if trait_name := SPEC_RESULT_TRAITS.get(model):
            for trait in re.finditer(rf"\btrait\s+{trait_name}\b[^{{]*\{{", module.surface):
                returned.extend((package, model, result, ())
                                for _, result in trait_methods(module, trait) if result)
        if package == MODEL_PACKAGE:
            if module.name == PROFILE_MODULE:
                profiles.extend((path, profile.start()) for profile in re.finditer(r"\bstruct\s+Profile\b", module.surface))
            for namespace, payload, exposed in direct_profile_types(root, rust, module, sources[package]):
                (portable_results if exposed else portable_inputs).append((package, namespace, payload, ()))
        for alias in TYPE_ALIAS.finditer(module.surface):
            if alias[1][:1].isupper() and (target := alias_type(module.syntax, alias.end())):
                edges.setdefault((package, (*model, alias[1])), []).append(target)
        # Type edges and member declarations require syntax. For each declared member, also test
        # its literal serde names and aliases. Macro-generated fields have no declaration to inspect.
        for kind, name, member_names, offset, payload in model_members(module):
            identity = (package, (*model, name))
            edges.setdefault(identity, []).append(payload)
            marker = (path, module.offset + offset)
            if kind == "enum":
                if member := next((n for n in member_names if ENGINE_NAME.search(n)), None):
                    variants.setdefault(identity, {})[marker] = f"{name}::{member}"
            elif portable and not ENGINE_NAME.match(name):
                if member := next((n for n in member_names if ENGINE_FIELD.match(n)), None):
                    fields[marker] = f"{name}.{member}"
    if len(profiles) > 1 or (rust.strict and (not profiles or not portable_results)):
        raise RuntimeError(f"expected one production culprit_model::profile::Profile, found {profiles}")
    portable = spec_type_closure(sources, portable_results, edges, parameters, portable=True)
    spec_type_closure(sources, portable_inputs, edges, parameters, portable=True)
    native = spec_type_closure(sources, returned, edges, parameters)
    exposed = {site: description for item in portable | native for site, description in variants.get(item, {}).items()}
    def locations(sites):
        return [location(path, rust.read(root/path).code, offset, description)
                for (path, offset), description in sorted(sites.items())]
    return locations(exposed), locations(fields)


PRELUDE_TYPES = {"Box", "Vec", "Option", "String", "Result", "Self"}


def core_model_ceilings(root, rust):
    # Helper calls, portable fields and spec variants in include!-only files are outside the module walk.
    def crate_modules(package):
        crate = root / "crates" / package
        return [module for path, _ in rust.under(crate / "src") for module in rust.modules[path]]

    modules = {package: crate_modules(package) for package in CORE_MODEL_CRATES}
    model = RustNames(modules["culprit-model"], root / "crates/culprit-model/Cargo.toml")

    def model_glob(path):
        if path[0] != "culprit_model":
            return {}
        target = model.resolve((), ("crate", *path[1:]))
        return {name: ("<external>", "culprit_model", *item) for name, item in model.exports.get(target, {}).items()}

    core = RustNames(modules["culprit-core"], root / "crates/culprit-core/Cargo.toml", external_glob=model_glob)
    sources = {"culprit-core": core, "culprit-model": model}
    helpers = [site for package, group in modules.items()
               for site in native_helper_sites(root, rust, package, group, sources)]
    variants, fields = spec_and_field_sites(
        root, rust, ((package, module) for package, group in modules.items() for module in group), sources,
    )
    yield "engine helper call", "culprit-core", CORE_HELPER_CALL_CEILING, helpers
    yield "engine-prefixed portable field", "culprit-core", PORTABLE_FIELD_CEILING, fields
    yield "engine-named spec result variant", "Profile", SPEC_VARIANT_CEILING, variants


def verify_native_spec_selector(root, rust, native_module):
    native_path = native_module.path
    declarations = []
    desktop = root / "app/src-tauri"
    if (desktop / "Cargo.toml").is_file():
        rust.load_crate(desktop)
    paths = {path for path, _ in rust.under(root / "crates")} | {
        path for path in rust.modules if path.is_relative_to(desktop)
    }
    for path in sorted(paths):
        body = rust.read(path).code
        if "native_spec" in body:
            syntax = mask_tokens(body, literals=True)
            declarations.extend(location(path.relative_to(root), syntax, decl.start(), "native_spec")
                                for decl in re.finditer(r"\bfn\s+(?:r#)?native_spec\s*\(", syntax))

    selector = re.search(
        r"\bpub\s+fn\s+native_spec\s*\(\s*engine\s*:\s*Engine\s*\)\s*->"
        r"\s*&\s*'static\s+dyn\s+NativeEngineSpec\s*\{",
        native_module.surface,
    )
    if not selector or len(declarations) != 1 or not declarations[0].startswith(f"{native_path.relative_to(root)}:"):
        raise RuntimeError(f"expected a single native_spec selector in Core's engines/native.rs, found {declarations}")
    end = after_balanced(native_module.syntax, selector.end(), BRACES, "{")
    # Typed wire validators may use the same dispatch without first constructing a portable handle.
    # Require the admitted entry to be an exact forwarder and the ID entry to be its adjacent,
    # crate-private implementation. The rest of the module is still checked for a second selector.
    helper = re.match(
        r"\s*pub\(crate\)\s+fn\s+native_spec_for_id\(\s*id\s*:\s*&\s*culprit_model::EngineId\s*\)\s*->"
        r"\s*&\s*'static\s+dyn\s+NativeEngineSpec\s*\{",
        native_module.surface[end:],
    )
    if helper:
        forwarding = native_module.syntax[selector.end():end - 1]
        if not re.fullmatch(r"\s*let id = engine\.id\(\);\s*native_spec_for_id\(&id\)\s*", forwarding):
            raise RuntimeError("native_spec must forward the admitted ID to native_spec_for_id")
        end = after_balanced(native_module.syntax, end + helper.end(), BRACES, "{")
    return native_path, selector.start(), end


NATIVE_TRAIT = ("engines", "native", "NativeEngineSpec")
NATIVE_SELECTOR = ("engines", "native", "native_spec")


def names_native_spec(names, module, parts, items):
    return any(parts[-1] == item[-1] for item in items) or names.resolve(module.name, parts) in items


def verify_unique_native_spec_result(root, rust, modules, names, selector):
    path, start, end = selector
    for module in modules:
        def native_object(types):
            if re.search(r"\w\s*!\s*[{(\[]", types):
                raise RuntimeError(f"{module.path.relative_to(root)}: cannot scan a Rust type macro reliably")
            return re.search(r"\bdyn\b", types) and any(
                names_native_spec(names, module, path_parts(token[0]), (NATIVE_TRAIT,)) for token in PATH.finditer(types)
            )

        # Refuse aliases to a native trait object so the single-selector rule needs no alias traversal.
        for alias in TYPE_ALIAS.finditer(module.syntax):
            if native_object(alias_type(module.syntax, alias.end())):
                offset = module.offset + alias.start()
                raise RuntimeError(location(module.path.relative_to(root), rust.read(module.path).code, offset,
                                            "only native_spec may return a native spec trait object (type alias)"))
        for function in RUST_FUNCTION.finditer(module.syntax):
            offset = module.offset + function.start()
            if module.path == path and start <= offset < end:
                continue
            params_end = function_params_end(module.syntax, function.end())
            result, _ = return_type(module.syntax, params_end)
            if native_object(result):
                raise RuntimeError(location(module.path.relative_to(root), rust.read(module.path).code, offset,
                                            f"only native_spec may return a native spec trait object ({function[1]})"))


PROFILE_MODULE = ("profile",)
PROFILE_RECORDS = {
    (*PROFILE_MODULE, name) for name in (
        "Profile", "ConnectionProfile", "PlanProfile", "XmlPlanRedaction", "CatalogProfile", "CapabilityProfile", "ReportingProfile",
        "MonitoringProfile",
        "ConnectValues", "FileConnection", "EvidenceValues", "TlsValues", "TlsModeValues", "StatementMetricValues", "RefusalKeys",
        "ConnectionAuthentication", "ConnectionDisplay", "TableDdlProfile", "NativeReadingPresentation",
        "CloudDiscovery", "AzureDiscovery", "FlexibleServerDiscovery",
        "ConstraintGuidance", "ConstraintContext",
    )
} | {
    ("dialect", "grammar", name) for name in (
        "GrammarProfile", "ReadSafetyProfile", "CompilationDirective", "SqlMode", "MaintenanceGrammar",
        "CreateIndexGrammar", "ImplicitStatementBoundary",
    )
} | {("products", "ProductDescriptor"), ("presentation", "TextSpec"), ("plan_policy", "PlanPolicy")}
PROFILE_PORTABLE_INPUTS = {"ServerPolicyInput", "PlanCostInput", "ConnectionSignalInput", "WaitPolicyPeriod", "TypeParameters"}
PROFILE_SURFACE_TYPES |= PROFILE_PORTABLE_INPUTS | {identity[-1] for identity in PROFILE_RECORDS if identity[-1] != "Profile"} | {
    "Capability", "Platform", "PlanningStep", "ReadUnit", "StatisticsFreshness", "WriteLog", "WriteRows",
    "IdentifierQuote", "PredicateCase", "DashCommentRule", "HashLineComment", "LineCommentEnd", "SettingTextLiteral", "PreviewLimit", "Backslash",
    "DollarQuote", "UnicodeQuotes", "DoubleQuote", "SqlToken", "MaintenanceKind", "HistogramStrategy", "IndexVisibility", "LineCommentKind",
    "ImplicitBoundaryException", "RedactCutClause", "CounterReturn",
    "RegularIdentifier", "IdentifierChars", "EmptyIdentifier", "EngineRefusal", "RdsTag", "FlexibleEntraSource",
}

PROFILE_STATIC_TYPES = {
    "PROFILE": "Profile", "CONNECTION": "ConnectionProfile", "PLAN": "PlanProfile", "GRAMMAR": "GrammarProfile",
    "CATALOG": "CatalogProfile", "CAPABILITIES": "CapabilityProfile", "REPORTING": "ReportingProfile",
    "READ_SAFETY": "ReadSafetyProfile", "PRODUCTS": "ProductDescriptor",
}
PROFILE_FACET_REFS = {
    "id": "&ID", "products": "PRODUCTS", "connection": "&CONNECTION", "plan": "&PLAN", "grammar": "&GRAMMAR",
    "catalog": "&CATALOG", "capabilities": "&CAPABILITIES", "reporting": "&REPORTING",
}
RECORD_CONSTRUCTION = re.compile(rf"({PATH.pattern})\s*\{{")

IMPL_PATH = rf"(?:::\s*)?{PATH.pattern}"
TRAIT_IMPL = re.compile(rf"\bimpl\s*(?:<[^{{;]*?>\s*)?({IMPL_PATH})\s+for\s+({IMPL_PATH})\b")
SIMPLE_TYPE_ALIAS = re.compile(rf"{TYPE_ALIAS.pattern}\s*=\s*({IMPL_PATH})\s*;")
PROFILE_CATALOG_MACROS = {"key", "catalog_key"}


def profile_site(root, rust, module, offset, message):
    return location(module.path.relative_to(root), rust.read(module.path).code, module.offset + offset, message)


def alias_targets(modules):
    aliases = {}
    for module in modules:
        for declaration in TYPE_ALIAS.finditer(module.surface):
            target = alias_type(module.syntax, declaration.end()).strip()
            if PATH.fullmatch(target):
                aliases[(*module.name, declaration[1])] = path_parts(target)
    return aliases


def literal_identity(names, aliases, module, path, local=None):
    identity = names.resolve(module, path_parts(path.removeprefix("::").lstrip()), local)
    seen = set()
    while identity in aliases and identity not in seen:
        seen.add(identity)
        identity = names.resolve(identity[:-1], aliases[identity])
    return identity


def attributes_before(syntax, offset):
    while prefix := re.search(r"#\s*\[([^\[\]]*)\]\s*$", syntax[:offset]):
        yield prefix[1]
        offset = prefix.start()


def structure_update(body):
    # Only `..` at the start of a field. Skip expressions inside groups, even if they contain commas.
    skip = 0
    if body.lstrip().startswith(".."):
        return True
    for token in re.finditer(r"[{\[(,]", body):
        if token.start() < skip:
            continue
        if token[0] == ",":
            if body[token.end():].lstrip().startswith(".."):
                return True
        else:
            skip = after_balanced(body, token.end(), TYPE_GROUPS[token[0]], token[0])
    return False


def profile_local_scopes(module, names):
    scopes = {}
    for use in USE.finditer(module.syntax):
        if USE.match(module.surface, use.start()):
            continue
        end = module.syntax.index(";", use.end())
        imports, _ = scopes.setdefault(containing_block(module.syntax, use.start()), ({}, {}))
        for parts, binding in import_paths(module.syntax[use.end():end]):
            if identity := names.resolve(module.name, parts):
                imports[binding] = identity
    for alias in SIMPLE_TYPE_ALIAS.finditer(module.syntax):
        if TYPE_ALIAS.match(module.surface, alias.start()):
            continue
        _, types = scopes.setdefault(containing_block(module.syntax, alias.start()), ({}, {}))
        types[alias[1]] = path_parts(alias[2].removeprefix("::").lstrip())
    return sorted(scopes.items())


def profile_local_names(module, names, scopes, offset):
    local = {}
    for (start, end), (imports, types) in scopes:
        if start <= offset < end:
            local.update(imports)
            # Simple aliases are block items and may refer to another alias declared later.
            local.update(dict.fromkeys(types))
            for _ in types:
                for name, parts in types.items():
                    local[name] = names.resolve(module.name, parts, local)
    return local


def verify_profile_literals(root, rust, modules, names, *, resolve_external=None):
    # Inspect reachable production literals without arbitrary macro expansion. Rust checks field completeness.
    # Only the listed record identities are constrained.
    aliases = alias_targets(modules)
    for module in modules:
        def reject(offset, message):
            raise RuntimeError(profile_site(root, rust, module, offset, message))

        for declaration in DECL.finditer(module.surface):
            identity = (*module.name, declaration[3])
            if declaration[2] != "struct" or identity not in PROFILE_RECORDS:
                continue
            for attribute in attributes_before(module.syntax, declaration.start()):
                for derive in re.finditer(r"\bderive\s*\(([^()]*)\)", attribute):
                    for _, spelling in comma_separated(derive[1]):
                        path = path_parts(spelling.strip())
                        resolved = names.resolve(module.name, path)
                        if path[-1] == "Default" or resolved and resolved[-2:] == ("default", "Default"):
                            reject(declaration.start(), f"{identity[-1]} may not derive Default")

        scopes = profile_local_scopes(module, names)
        self_types = []
        for implementation in TRAIT_IMPL.finditer(module.syntax):
            local = profile_local_names(module, names, scopes, implementation.start())
            identity = literal_identity(names, aliases, module.name, implementation[2], local)
            if identity not in PROFILE_RECORDS:
                continue
            trait = path_parts(implementation[1].removeprefix("::").lstrip())
            resolved = names.resolve(module.name, trait, local)
            if trait[-1] == "Default" or resolved and resolved[-2:] == ("default", "Default"):
                reject(implementation.start(), f"{identity[-1]} may not implement Default")
            if body := re.compile(r"\s*\{").match(module.syntax, implementation.end()):
                end = after_balanced(module.syntax, body.end(), BRACES, "{")
                self_types.append((body.end(), end, identity))

        for implementation in INHERENT_IMPL.finditer(module.surface):
            if (identity := literal_identity(names, aliases, module.name, implementation[1])) in PROFILE_RECORDS:
                end = after_balanced(module.syntax, implementation.end(), BRACES, "{")
                self_types.append((implementation.end(), end, identity))

        for literal in RECORD_CONSTRUCTION.finditer(module.syntax):
            path = literal[1]
            local = profile_local_names(module, names, scopes, literal.start())
            identity = literal_identity(names, aliases, module.name, path, local)
            if path == "Self":
                identity = next((identity for start, end, identity in self_types if start <= literal.start() < end), None)
            if resolve_external:
                identity = resolve_external(identity)
            if identity in PROFILE_RECORDS:
                end = after_balanced(module.syntax, literal.end(), BRACES, "{")
                if structure_update(module.syntax[literal.end():end - 1]):
                    reject(literal.start(), f"struct update on {identity[-1]} is forbidden")


def possible_profile_updates(modules, spellings):
    # Avoid indexing entire unrelated dependency crates just to reject an update. This is a
    # conservative spelling prefilter; the real check below resolves declaration identities.
    bindings = []
    for module in modules:
        for use in USE.finditer(module.syntax):
            end = module.syntax.index(";", use.end())
            bindings.extend((parts[-1], local) for parts, local in import_paths(module.syntax[use.end():end]))
        bindings.extend((path_parts(alias[2])[-1], alias[1]) for alias in SIMPLE_TYPE_ALIAS.finditer(module.syntax))
    names = set(spellings)
    while True:
        expanded = names | {local for original, local in bindings if original in names}
        if expanded == names:
            break
        names = expanded
    for module in modules:
        for literal in RECORD_CONSTRUCTION.finditer(module.syntax):
            if path_parts(literal[1])[-1] in names:
                end = after_balanced(module.syntax, literal.end(), BRACES, "{")
                if structure_update(module.syntax[literal.end():end - 1]):
                    return True
    return False


def profile_model_names(root, rust):
    crate = root / "crates/culprit-model"
    modules = [module for path, _ in rust.under(crate / "src") for module in rust.modules[path]]
    return modules, RustNames(modules, crate / "Cargo.toml")


def profile_external_glob(names):
    def resolve(path):
        target = names.resolve((), ("crate", *path[1:]))
        return {name: ("<external>", path[0], *identity)
                for name, identity in names.exports.get(target, {}).items()}
    return resolve


def profile_external_record(names, aliases, identity):
    if identity and identity[:1] == ("<external>",):
        target = identity[2:]
        if target[:1] == ("<external>",):
            return target  # A glob from Core can expose a re-export of a Model type.
        return literal_identity(names, aliases, (), "::".join(("crate", *target)))
    return identity


def verify_profile_consumers(root, rust, model_modules, model_names):
    # Core re-exports Model and consumers can also name its types directly.
    aliases = alias_targets(model_modules)
    model = root / "crates/culprit-model"
    core = root / "crates/culprit-core"
    core_modules = [module for path, _ in rust.under(core / "src") for module in rust.modules[path]]
    model_glob = profile_external_glob(model_names)
    core_names = RustNames(core_modules, core / "Cargo.toml",
                           external_glob=lambda path: model_glob(path) if path[0] == "culprit_model" else {})
    exports = {MODEL_PACKAGE: model_names, "culprit-core": core_names}
    core_aliases = alias_targets(core_modules)

    def model_record(identity):
        return profile_external_record(model_names, aliases, identity)

    spellings = {record[-1] for record in PROFILE_RECORDS}
    for owner in exports.values():
        for group in owner.exports.values():
            spellings.update(name for name, identity in group.items() if model_record(identity) in PROFILE_RECORDS)

    for (crate, _), modules in rust.target_modules.items():
        manifest = crate / "Cargo.toml"
        if crate == model or not manifest.is_file() or not possible_profile_updates(modules, spellings):
            continue
        direct = {alias.replace("-", "_"): package for _, _, alias, package, _, _ in resolved_dependency_entries(root, manifest)
                  if package in exports}
        if not direct:
            continue

        def external_glob(path):
            if owner := exports.get(direct.get(path[0])):
                return profile_external_glob(owner)(path)
            return {}

        def external_record(identity):
            if not identity or identity[:1] != ("<external>",):
                return identity
            if direct.get(identity[1]) == "culprit-core":
                identity = profile_external_record(core_names, core_aliases, identity)
                if not identity or identity[:2] != ("<external>", "culprit_model"):
                    return None
            elif direct.get(identity[1]) != MODEL_PACKAGE:
                return None
            return model_record(identity)

        names = RustNames(modules, manifest, external_glob=external_glob, extra_externals=direct)
        verify_profile_literals(root, rust, modules, names, resolve_external=external_record)


def literal_static(modules, resolve, name, record, *, product_row=False):
    kind = "(?:const|static)" if product_row else "static"
    head = re.compile(rf"\b{kind}\s+{name}\s*:\s*")
    declarations = [(module, match) for module in modules for match in head.finditer(module_item_surface(module.surface))]
    if len(declarations) != 1:
        raise RuntimeError(f"{modules[0].path}: expected one explicit typed {name} declaration")
    module, declaration = declarations[0]
    start = declaration.end()
    assignment = type_boundary(module.syntax, start, {"="})
    declared_type = module.syntax[start:assignment.start()].strip()
    if name == "PRODUCTS":
        slice_type = re.fullmatch(r"&\s*(?:'static\s*)?\[\s*(.*?)\s*\]", declared_type)
        declared_type = slice_type[1] if slice_type else ""
    identity = resolve(module, declared_type) if declared_type else None
    if not identity or identity[-1] != record or identity not in PROFILE_RECORDS:
        raise RuntimeError(f"{module.path.name}: {name} must be typed as {record} in {module.name}")
    start = assignment.end()
    expression = module.syntax[start:]
    if name == "PRODUCTS":
        literal = re.match(r"\s*&\s*\[", expression)
        opener = "["
    else:
        literal = re.match(rf"\s*{RECORD_CONSTRUCTION.pattern}", expression)
        if literal and resolve(module, literal[1]) != identity:
            literal = None
        opener = "{"
    if not literal:
        raise RuntimeError(f"{module.path.name}: {name} must start with an explicit {record} literal in {module.name}")
    end = after_balanced(module.syntax, start + literal.end(), TYPE_GROUPS[opener], opener)
    if not module.syntax[end:].lstrip().startswith(";"):
        raise RuntimeError(f"{module.path.name}: {name} must be a standalone literal in {module.name}")
    return module, module.body[start + literal.end():end - 1]


def record_initializers(body):
    fields = {}
    code = mask_tokens(body, literals=True)
    for start, field in comma_separated(code):
        colon = field.find(":")
        if colon >= 0:
            fields[field[:colon].strip()] = body[start + colon + 1:start + len(field)].strip()
    return fields


def matches_static_reference(actual, expected):
    compact = re.sub(r"\s+", "", actual)
    return compact == expected or (expected == "&ID" and compact == "&crate::ID")


def verify_owner_statics(modules, resolve):
    fields = {}
    for name, record in PROFILE_STATIC_TYPES.items():
        module, fields[name] = literal_static(modules, resolve, name, record)
        if any(macro not in PROFILE_CATALOG_MACROS
               for macro in re.findall(r"\b(\w+)\s*!\s*[({\[]", mask_tokens(fields[name], literals=True))):
            raise RuntimeError(f"{module.path}: {name} may not generate its records through macros")
        if name == "PRODUCTS":
            products_module = module
    products = []
    for start, row_code in comma_separated(mask_tokens(fields["PRODUCTS"], literals=True)):
        row = fields["PRODUCTS"][start:start + len(row_code)].strip()
        if not row:
            continue
        if re.fullmatch(r"\w+", row):
            module, declaration = literal_static(modules, resolve, row, "ProductDescriptor", product_row=True)
            if any(macro not in PROFILE_CATALOG_MACROS
                   for macro in re.findall(r"\b(\w+)\s*!\s*[({\[]", mask_tokens(declaration, literals=True))):
                raise RuntimeError(f"{module.path}: {row} may not generate a product through macros")
        elif (literal := RECORD_CONSTRUCTION.match(row)) and (identity := resolve(products_module, literal[1])) \
                and identity in PROFILE_RECORDS and identity[-1] == "ProductDescriptor":
            declaration = row[literal.end():row.rindex("}")]
        else:
            raise RuntimeError(f"{products_module.path}: PRODUCTS rows must be explicit literals or local typed rows")
        products.append(record_initializers(declaration))
    profile, connection = (record_initializers(fields[name]) for name in ("PROFILE", "CONNECTION"))
    for name, actual, expected in (("PROFILE", profile, PROFILE_FACET_REFS),
                                   ("CONNECTION", connection, {"read_safety": "&READ_SAFETY"})):
        for field, value in expected.items():
            if not matches_static_reference(actual.get(field, ""), value):
                raise RuntimeError(f"{module.path}: {name}.{field} must reference {value}")
    return profile, products


def owner_wire_tag(expression):
    literal = re.fullmatch(r'"([a-z][a-z0-9-]*)"', expression)
    return literal[1] if literal else None


def verify_owner_profile(root, rust, owner, model_modules, model_names):
    crate = root / owner.path
    rust.load_crate(crate)
    modules = rust.target_modules.get((crate, crate / "src/lib.rs"), ())
    if not any(module.name == ("profile",) for module in modules):
        raise RuntimeError(f"{owner.path}: expected an owner profile module")
    model_aliases = alias_targets(model_modules)
    model_glob = profile_external_glob(model_names)

    def model_record(identity):
        if identity and identity[:2] == ("<external>", "culprit_model"):
            return profile_external_record(model_names, model_aliases, identity)
        return None

    names = RustNames(modules, crate / "Cargo.toml",
                      external_glob=lambda path: model_glob(path) if path[0] == "culprit_model" else {})
    aliases = alias_targets(modules)

    def resolve(module, spelling):
        return model_record(literal_identity(names, aliases, module.name, spelling))

    profile, products = verify_owner_statics(modules, resolve)
    ids = []
    declaration = re.compile(r"\bpub\s+const\s+ID\s*:\s*(?:\w+\s*::\s*)*EngineId\s*=")
    initializer = re.compile(r'(?:\w+\s*::\s*)*EngineId\s*::\s*from_static\s*\(\s*("[a-z][a-z0-9-]*")\s*\)')
    for module in modules:
        for match in declaration.finditer(module_item_surface(module.surface)):
            end = module.syntax.index(";", match.end())
            value = initializer.fullmatch(module.body[match.end():end].strip())
            ids.append((module, owner_wire_tag(value[1]) if value else None))
    if [tag for _, tag in ids] != [owner.tag]:
        raise RuntimeError(f"{owner.path}: ID must declare engines.toml tag {owner.tag!r} with EngineId::from_static")
    id_module, _ = ids[0]

    def require_owner_id(module, name, reference):
        target = names.resolve(module.name, path_parts(reference.removeprefix("&").strip()))
        if target != (*id_module.name, "ID"):
            raise RuntimeError(f"{module.path}: {name}.id must reference the registered ID")

    profile_module = next(module for module in modules if module.name == ("profile",))
    require_owner_id(profile_module, "PROFILE", profile["id"])
    syntax = owner_wire_tag(profile.get("wire_sql_syntax", ""))
    if syntax != owner.sql_syntax:
        raise RuntimeError(f"{owner.path}: PROFILE.wire_sql_syntax {syntax!r} does not match {owner.sql_syntax!r}")
    product_tags = tuple(owner_wire_tag(row.get("id", "")) for row in products)
    if product_tags != owner.products:
        raise RuntimeError(f"{owner.path}: ordered PRODUCTS tags {product_tags} do not match {owner.products}")
    policy_module, narrow = literal_static(modules, resolve, "PLAN_POLICY", "PlanPolicy")
    fields = record_initializers(narrow)
    for name, expected in {"id": "&ID", "plan": "&PLAN", "grammar": "&GRAMMAR", "products": "PRODUCTS"}.items():
        if not matches_static_reference(fields.get(name, ""), expected):
            raise RuntimeError(f"{owner.path}: PLAN_POLICY.{name} must reference {expected}")
    wide = re.search(r"\b(?:PROFILE|CONNECTION|REPORTING|CAPABILITIES|CATALOG)\b", mask_tokens(narrow, literals=True))
    if wide:
        raise RuntimeError(f"{owner.path}: PLAN_POLICY must be independent of {wide[0]}")
    verify_profile_literals(root, rust, modules, names, resolve_external=model_record)


def verify_native_spec_boundary(root, rust=None):
    rust = rust or RustSources(root)
    source = root / "crates/culprit-core/src"
    native = source / "engines/native.rs"
    if not native.is_file():
        if rust.strict:
            raise RuntimeError("expected Core's engines/native.rs")
        return
    modules = [module for path, _ in rust.under(source.parent) for module in rust.modules[path]]
    names = RustNames(modules, source.parent / "Cargo.toml")
    native_module = next((module for module in modules if module.name == ("engines", "native")
                          and module.path == native), None)
    if not native_module:
        raise RuntimeError("expected Core's engines/native.rs in the module walk")
    selector = verify_native_spec_selector(root, rust, native_module)
    verify_unique_native_spec_result(root, rust, modules, names, selector)
    return selector


def dependency_entries(manifest):
    tables = [("", manifest)]
    tables.extend((f"target.{target}.", table) for target, table in manifest.get("target", {}).items())
    for prefix, table in tables:
        for section in ("dependencies", "build-dependencies", "dev-dependencies"):
            for alias, spec in table.get(section, {}).items():
                yield f"{prefix}{section}.{alias}", section, alias, spec


def resolved_dependency_entries(root, manifest):
    data = tomllib.loads(manifest.read_text())
    workspace = root / "Cargo.toml"
    inherited = tomllib.loads(workspace.read_text()).get("workspace", {}).get("dependencies", {}) if workspace.is_file() else {}
    for location, kind, alias, declaration in dependency_entries(data):
        spec = declaration if isinstance(declaration, dict) else {}
        if spec.get("workspace"):
            package_name = spec.get("package")
            key = package_name if package_name in inherited else (alias if alias in inherited else (package_name or alias))
            if key not in inherited:
                raise RuntimeError(f"{manifest}: {location} has no workspace dependency")
            shared = inherited[key]
            if isinstance(shared, dict):
                spec = {**shared, **spec}
            base = root
        else:
            base = manifest.parent
        dependency_path = (base / spec["path"]).resolve() if "path" in spec else None
        yield location, kind, alias, spec.get("package", alias), spec, dependency_path


FRONT_DOOR_MANIFESTS = (
    "crates/culprit-cli/Cargo.toml", "crates/culprit-mcp/Cargo.toml",
    "app/src-tauri/Cargo.toml", "crates/culprit-archive-web/Cargo.toml",
)
RETIRED_RENDERER_DIRECTORIES = (
    "crates/culprit-cli/src/output/observations", "crates/culprit-mcp/src/waits_view",
)


NATIVE_ENGINE_OR_PRODUCT = re.compile(
    alternatives(
        set(ENGINE_BY_SPELLING) | PRODUCT_NAMES | {name for tag in PRODUCT_TAGS for name in tag_spellings(tag)}
        | {"SQL Server", "CockroachDB", "Percona", "Aurora", "HypoPG", "Kusto"}
    ),
    re.IGNORECASE,
)


def verify_front_door_ownership(root, rust=None):
    for relative in RETIRED_RENDERER_DIRECTORIES:
        if (root / relative).exists():
            raise RuntimeError(f"{relative}: native report sections belong in the shared presentation module")
    engines = root / "crates/engines"
    concrete = {file: "native engine" for layer in ("portable", "knowledge", "provider")
                for file in engines.glob(f"*/{layer}/Cargo.toml")}
    for area, pattern in (("authentication", "culprit-auth-*"), ("telemetry", "culprit-store-*"),
                          ("recovery", "culprit-blob-*"), ("notify", "culprit-notify-*")):
        concrete.update({file: "concrete adapter" for file in (root / "crates" / area).glob(f"{pattern}/Cargo.toml")})
    packages = {tomllib.loads(file.read_text())["package"]["name"]: kind for file, kind in concrete.items()}
    roots = {file.parent.resolve(): kind for file, kind in concrete.items()}
    rust = rust or RustSources(root)
    for relative in FRONT_DOOR_MANIFESTS:
        manifest = root / relative
        if not manifest.is_file():
            if rust.strict:
                raise RuntimeError(f"{relative}: missing front-door manifest")
            continue
        for location, kind, _, package, _, path in resolved_dependency_entries(root, manifest):
            owner = packages.get(package) or roots.get(path)
            if path and path.is_relative_to(engines):
                owner = "native engine"
            if kind != "dev-dependencies" and owner:
                raise RuntimeError(f"{relative}: {location} directly depends on {owner} package {package}; "
                                   "use the composition root or shared presentation")
        verify_generic_package_names(root, rust, manifest.parent, "front door")


def verify_generic_package_names(root, rust, package, role):
    rust.load_crate(package)
    paths = {module.path for (owner, _), modules in rust.target_modules.items()
             if owner == package for module in modules}
    for path in sorted(paths):
        code = without_doc_attributes(rust.read(path).code)
        if match := NATIVE_ENGINE_OR_PRODUCT.search(code):
            line = code.count("\n", 0, match.start()) + 1
            raise RuntimeError(f"{path.resolve().relative_to(root.resolve())}:{line}: {role} names native engine or product "
                               f"{match[0]!r}; use the admitted profile or owner contribution")



LOWER_TRANSPORT = {DRIVER_STREAM, "culprit-protocol", "culprit-read", "culprit-admission", "culprit-pgwire"}


def verify_lower_transport_manifests(root=ROOT):
    """Check all declared local edges, including optional, target and dev dependencies."""
    for package in sorted(LOWER_TRANSPORT):
        allowed = FOUNDATION_LAYERS[package] | FOUNDATION_LAYERS[MODEL_PACKAGE]
        prohibited = (KNOWLEDGE_IO | {"keyring", "process-wrap", "ring"}) if package == "culprit-protocol" else set()
        manifest = root / "crates" / package / "Cargo.toml"
        for site, _, _, name, _, _ in resolved_dependency_entries(root, manifest):
            if name in prohibited or (name.startswith("culprit-") and name not in allowed):
                raise RuntimeError(f"{manifest.relative_to(root)} [{site}] has forbidden dependency {name}")


def verify_narrow_browser_plan_surface(root=ROOT):
    entries = (ROSTER_PATH / "src/plan_entries.rs", ROSTER_PATH / "src/plan_edit.rs", ROSTER_PATH / "src/plan_lift.rs",
               Path("crates/culprit-wasm/src/lib.rs"))
    wide = (r"culprit_core|builtin_roster|builtin_subset|ResolvedEngine|Roster|Profile|PROFILE"
            r"|ConnectionProfile|ReportingProfile|CapabilityProfile|CONNECTION|REPORTING|CAPABILITIES")
    entry_reference = re.compile(rf"\b(?:{wide}|Engine)\b")
    for path in entries:
        source = mask_tokens((root / path).read_text(), literals=True)
        if forbidden := entry_reference.search(source):
            raise RuntimeError(f"{path}: narrow browser plan surface references {forbidden[0]}")

    # Engine is also a quoting style in a dialect.
    profile_reference = re.compile(rf"\b(?:{wide})\b")
    crates = root / "crates"
    sources = set((crates / "culprit-plans/src").rglob("*.rs"))
    for portable in (crates / "engines").glob("*/portable/src"):
        for stem in ("plan", "dialect"):
            sources.update(portable.glob(f"{stem}.rs"))
            sources.update((portable / stem).rglob("*.rs"))
    for path in sorted(sources):
        source = without_native_browser_items(production_source(path.read_text()))
        if forbidden := profile_reference.search(mask_tokens(source, literals=True)):
            raise RuntimeError(f"{path.relative_to(root)}: narrow browser plan surface references {forbidden[0]}")


PLAN_DIRECT = {
    "culprit-plans": {MODEL_PACKAGE},
    "culprit-wasm": {MODEL_PACKAGE, "culprit-plans", ROSTER_PACKAGE},
}


def verify_plan_manifests(root=ROOT):
    for package, allowed in PLAN_DIRECT.items():
        path = root / "crates" / package / "Cargo.toml"
        actual = set()
        browser_catalog = False
        for location, kind, _, dependency, spec, dependency_path in resolved_dependency_entries(root, path):
            if not (dependency.startswith("culprit-") or (dependency_path and dependency_path.is_relative_to(root.resolve()))):
                continue
            if dependency not in allowed:
                raise RuntimeError(f"{package}: {location} admits forbidden workspace dependency {dependency}")
            if dependency_path != (root / "crates" / dependency).resolve():
                raise RuntimeError(f"{package}: {location} must point to the workspace {dependency}")
            if spec.get("default-features") is not False:
                raise RuntimeError(f"{package}: {location} must disable default features")
            if kind == "dependencies" and not location.startswith("target.") and not spec.get("optional"):
                actual.add(dependency)
            if package != "culprit-wasm":
                continue
            target_model = dependency == MODEL_PACKAGE and location.startswith('target.cfg(target_arch = "wasm32").')
            expected = {"browser-catalog"} if target_model else {"plan-codecs"} if dependency == ROSTER_PACKAGE else set()
            if (kind != "dependencies" or spec.get("optional") or (location.startswith("target.") and not target_model)
                    or set(spec.get("features", ())) != expected):
                raise RuntimeError(f"{package}: {location} changed standalone dependency/feature selection")
            browser_catalog |= target_model
        if actual != allowed or (package == "culprit-wasm" and not browser_catalog):
            raise RuntimeError(f"{package}: required direct workspace dependencies are {sorted(allowed)} with the declared target features")


def verify_roster_sources(root, manifest):
    for relative, expected in ROSTER_GENERATOR["generated_files"](manifest).items():
        if not (root / relative).is_file() or (root / relative).read_bytes() != expected:
            raise RuntimeError(f"{relative} does not match engines.toml; run dev/engine-roster.py --write")


def portable_package_manifests(manifest):
    owners = {owner.package: Path(owner.path) for owner in manifest.owners}
    return {MODEL_PACKAGE: Path("crates/culprit-model"), FAMILY_PACKAGE: FAMILY_PATH, **owners, ROSTER_PACKAGE: ROSTER_PATH}


def portables_with_workspace_edges(manifest):
    owners = {owner.package for owner in manifest.owners}
    direct = {MODEL_PACKAGE: FOUNDATION_LAYERS[MODEL_PACKAGE], FAMILY_PACKAGE: {MODEL_PACKAGE}}
    for owner in manifest.owners:
        direct[owner.package] = {MODEL_PACKAGE} | ({FAMILY_PACKAGE} if owner.tag in FAMILY_CLIENTS else set())
    direct[ROSTER_PACKAGE] = {MODEL_PACKAGE} | owners
    return direct


def verify_portable_manifests(root, manifest):
    verify_roster_sources(root, manifest)
    paths = portable_package_manifests(manifest)
    paths["culprit-engine-owners-derive"] = paths[MODEL_PACKAGE] / "engine-owners-derive"
    actual_owners = {path.parent.relative_to(root) for path in (root / "crates/engines").glob("*/portable/Cargo.toml")}
    expected_owners = set(paths.values()) - {ROSTER_PATH, paths[MODEL_PACKAGE], paths["culprit-engine-owners-derive"]}
    if actual_owners != expected_owners:
        raise RuntimeError(f"engines.toml portable paths: missing {sorted(expected_owners - actual_owners)}, "
                           f"unlisted {sorted(actual_owners - expected_owners)}")

    for package, allowed in portables_with_workspace_edges(manifest).items():
        path = root / paths[package] / "Cargo.toml"
        data = tomllib.loads(path.read_text())
        if data.get("package", {}).get("name") != package:
            raise RuntimeError(f"{path}: expected package {package}")
        normal = set()
        for location, kind, alias, dependency, spec, dependency_path in resolved_dependency_entries(root, path):
            if dependency in KNOWLEDGE_IO or (dependency.startswith("culprit-") and dependency not in allowed):
                raise RuntimeError(f"{path}: {location} admits forbidden dependency {dependency}")
            if dependency not in allowed:
                continue
            if dependency_path != (root / paths[dependency]).resolve():
                raise RuntimeError(f"{path}: {location} must point to {paths[dependency]}")
            if package != MODEL_PACKAGE and spec.get("default-features") is not False:
                raise RuntimeError(f"{path}: {location} must disable default features")
            if kind == "dependencies" and not location.startswith("target.") and not spec.get("optional"):
                normal.add((alias, dependency))
        # Keep the host-only derive contract with the resolved incoming-edge check.
        if allowed != {dependency for _, dependency in normal}:
            raise RuntimeError(f"{path}: required unconditional dependencies are {sorted(allowed)}")
        if package == MODEL_PACKAGE:
            continue
        features = data.get("features", {})
        forwarding = {f"{alias}/native-profile" for alias, _ in normal}
        if set(features.get("native-profile", ())) != forwarding or features.get("default", []):
            raise RuntimeError(f"{path}: native-profile must forward {sorted(forwarding)} with empty defaults")


def verify_portable_owner_dependencies(root=ROOT, manifest=None):
    if manifest is None:
        manifest = roster_manifest(root)
    verify_portable_manifests(root, manifest)
    for package, direct in portables_with_workspace_edges(manifest).items():
        if package == MODEL_PACKAGE:
            continue  # Covered by verify_foundation_dependencies.
        allowed = direct | ({FAMILY_PACKAGE} if package == ROSTER_PACKAGE else set())
        verify(package, ALL_FEATURES, KNOWLEDGE_IO, target="all", allowed_workspace=allowed)
        verify(package, "", KNOWLEDGE_IO, target=WASM_TARGET, allowed_workspace=allowed)

    family_clients = {owner.package for owner in manifest.owners if owner.tag in FAMILY_CLIENTS}
    consumers = package_names(tree_output(FAMILY_PACKAGE, ALL_FEATURES, "{p}", "all", incoming=True)) - {FAMILY_PACKAGE}
    if consumers != family_clients:
        raise RuntimeError(f"{FAMILY_PACKAGE}: only {sorted(family_clients)} may depend on the family; found {sorted(consumers)}")


def verify_portable_profile_boundary(root, rust):
    manifest = roster_manifest(root)
    verify_portable_manifests(root, manifest)
    modules, names = profile_model_names(root, rust)
    verify_profile_literals(root, rust, modules, names)
    for owner in manifest.owners:
        verify_owner_profile(root, rust, owner, modules, names)
    verify_profile_consumers(root, rust, modules, names)


def validate_store_path(stores_dir, adapters, declaring_manifest, alias, spec):
    if not isinstance(spec, dict) or "path" not in spec:
        return
    directory = (declaring_manifest.parent / spec["path"]).resolve()
    if directory.is_relative_to(stores_dir):
        manifest = directory / "Cargo.toml"
        if manifest not in adapters:
            site = manifest_site(declaring_manifest, spec["path"], alias)
            raise RuntimeError(f"{site}: missing store manifest {manifest} for {alias}")
        if adapters[manifest] != spec.get("package", alias):
            site = manifest_site(declaring_manifest, spec["path"], alias)
            raise RuntimeError(f"{site}: store dependency {alias} disagrees with package {adapters[manifest]!r} in {manifest}")


def cli_store_sites(root):
    path = root / "crates/culprit-cli/Cargo.toml"
    if not path.is_file():
        return []
    manifest = tomllib.loads(path.read_text())
    workspace = root / "Cargo.toml"
    workspace_manifest = tomllib.loads(workspace.read_text()) if workspace.is_file() else {}
    inherited = workspace_manifest.get("workspace", {}).get("dependencies", {})
    # Directory membership identifies concrete local adapters. Transitive and dev-only edges are outside this bound.
    stores_dir = (root / "crates/telemetry").resolve()
    adapters = {p.resolve(): tomllib.loads(p.read_text())["package"]["name"] for p in stores_dir.rglob("Cargo.toml")}
    for alias, spec in inherited.items():
        validate_store_path(stores_dir, adapters, workspace, alias, spec)
    for _, _, alias, spec in dependency_entries(workspace_manifest):
        validate_store_path(stores_dir, adapters, workspace, alias, spec)
    for overrides in workspace_manifest.get("patch", {}).values():
        for alias, spec in overrides.items():
            validate_store_path(stores_dir, adapters, workspace, alias, spec)
    for package_id, spec in workspace_manifest.get("replace", {}).items():
        name = package_id.rsplit("#", 1)[-1].split(":", 1)[0]
        validate_store_path(stores_dir, adapters, workspace, name, spec)
    dependencies = list(dependency_entries(manifest))
    for _, _, alias, spec in dependencies:
        validate_store_path(stores_dir, adapters, path, alias, spec)
        if isinstance(spec, dict) and spec.get("workspace") and alias not in inherited:
            raise RuntimeError(f"{manifest_site(path, alias)}: missing workspace dependency {alias} in {workspace}")
    if not adapters:
        raise RuntimeError("no concrete store manifests found under crates/telemetry")
    stores = {}
    for key, section, alias, spec in dependencies:
        if section == "dev-dependencies":
            continue
        if isinstance(spec, dict) and spec.get("workspace"):
            spec = inherited[alias]
        name = spec.get("package", alias) if isinstance(spec, dict) else alias
        if name in adapters.values():
            stores.setdefault(name, []).append(key)
    return [f"{path.relative_to(root)} [{', '.join(keys)}] {name}" for name, keys in sorted(stores.items())]


# Include inline tests, integration fixtures under src, and include!-only files in the namespace contract.
CORE_PUBLIC_GLOB_CEILING = 0
CORE_PARENT_GLOB_CEILING = 0
ADAPTER_GLOB_AREAS = ("authentication", "telemetry", "recovery", "notify")
ADAPTER_GLOB_CEILING = 0
COLLECTOR_HOST_CYCLE_MODULES = ("file_store", "fleet", "outbox")
COLLECTOR_BINDING_CYCLE_MODULES = (
    "analytical",
    "capture",
    "collection_files",
    "delivery",
    "diagnostics",
    "fleet",
    "outbox",
    "qualifications",
    "record_verification",
    "service",
    "store_wiring",
    "synthesis",
    "verified_original",
)
COLLECTOR_HOST_MODULE_CYCLE_CEILING = 0
COLLECTOR_CAPTURE_TABLES = frozenset({
    "metadata", "captures", "batches", "range_heads", "diagnostic_pins", "capture_discard", "file_feed_heads",
})
COLLECTOR_TABLE_REFERENCE = re.compile(
    r"\b(?:FROM|JOIN|INTO|REFERENCES|UPDATE(?:\s+OR\s+\w+)?|TABLE(?:\s+IF\s+(?:NOT\s+)?EXISTS)?"
    r"|CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?\w+\s+ON"
    r"|CREATE\s+(?:TEMP(?:ORARY)?\s+)?TRIGGER\b[^;]*?\bON)"
    r"[\s(]+(?:(?:main|temp)\s*\.\s*)?(" + "|".join(sorted(COLLECTOR_CAPTURE_TABLES)) + r")\b",
    re.I,
)
# Process ownership includes standalone tools, build scripts and every test configuration.
RAW_PROCESS_SPAWN_CEILING = 0
LIBC_PROCESS_FNS = (
    "fork", "vfork", "posix_spawn", "posix_spawnp", "execve", "execv", "execvp",
    "execvpe", "execl", "execlp", "execle", "fexecve", "system", "popen",
)
LIBC_PROCESS_SET = frozenset(LIBC_PROCESS_FNS)
RAW_PROCESS_CALL = re.compile(
    r"\bCommand\s*::\s*new\b|\bstd\s*::\s*process\s*::\s*Command\b|\btokio\s*::\s*process\b|\bprocess_wrap\s*::|\bCommandWrap\s*::"
    r"|\btype\s+[A-Za-z_]\w*[^;]*\b(?:(?:std|tokio)\s*::\s*process\s*::\s*Command|process_wrap\s*::\s*(?:std|tokio)\s*::\s*CommandWrap)\b"
    rf"|\blibc\s*::\s*(?:{'|'.join(LIBC_PROCESS_FNS)})\b"
)
REQUIRED_CLIPPY_DISALLOWED_TYPES = frozenset({
    "std::process::Command",
    "tokio::process::Command",
    "process_wrap::std::CommandWrap",
    "process_wrap::tokio::CommandWrap",
})
REQUIRED_CLIPPY_DISALLOWED_METHODS = frozenset(f"libc::{name}" for name in LIBC_PROCESS_FNS)
DISALLOWED_PROCESS_ALLOW_ATTR = re.compile(r"\bclippy\s*::\s*disallowed_(?:types|methods)\b")
CORE_CUT_BRIDGE_CEILING = 0
CORE_CUT_BRIDGE = re.compile(r"\bbridge\s*\(\s*core-cut\s*\)")

HTTP_AGENT_CONSTRUCTION = re.compile(
    r"\b(?:ureq\s*::\s*)?Agent\s*::\s*(?:config_builder|new_with_config|new_with_defaults|new)\b"
    r"|\bureq\s*::\s*(?:config\s*::\s*Config\s*::\s*(?:builder|default)|agent|run|get|post|put|delete|head|patch|request|call)\b"
    r"|\b(?:ureq\s*::\s*tls\s*::\s*)?TlsConfig\s*::\s*builder\b"
)
HTTP_TLS_DISABLE = re.compile(
    r"\b(?:disable_verification|danger_accept_invalid\w*|disable_hostname_verification|"
    r"ServerCertVerifier|DangerousClientConfigBuilder|with_custom_certificate_verifier|"
    r"NoCertificateVerification)\b|\.\s*dangerous\s*\("
)
HTTP_UREQ_TOP_LEVEL_CALLS = frozenset({"agent", "run", "get", "post", "put", "delete", "head", "patch", "request", "call"})

MCP_WS_ALLOWED_METHODS = frozenset({
    "roster", "agent_connection_snapshot", "begin_provider_read", "plan_view",
})
MCP_WS_CALL = re.compile(r"\b(?:self|server)\s*\.\s*ws\s*\.\s*([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(")
MCP_WS_BORROW = re.compile(r"&\s*(?:self|server)\s*\.\s*ws\b")
MCP_START_AGENT_READ = re.compile(r"\.\s*start_agent_read\s*\(")
MCP_CONNECTIONS_READ = re.compile(r"\bconnections\s*\.\s*(?:read_if|visible_reads)\s*\(")
MCP_SINGLE_ADMISSION_HELPERS = re.compile(r"\.\s*(?:agent_live|run_query|analyze_capture)\s*\(")
MCP_TOOL_ARM = re.compile(r"\bSome\s*\(\s*ToolId\s*::\s*([A-Za-z_]\w*)\s*\)\s*=>")

TS_FROM_IMPORT = re.compile(r"""\b(?:import|export)\b[^;{}]*(?:\{[^}]*\}[^;{}]*)?\bfrom\s*(["'])([^"'\n]+)\1""")
TS_SIDE_EFFECT_IMPORT = re.compile(r"""\bimport\s*(["'])([^"'\n]+)\1""")
TS_DYNAMIC_IMPORT = re.compile(r"""\b(?:import|require)\s*\(\s*(["'])([^"'\n]+)\1\s*\)""")
TS_VIEWS_ALIAS = re.compile(r"^(?:@/|~/|src/|app/src/)?views(?:/|$)")

FRONT_DOOR_WINDOW_CRATES = ("crates/culprit-cli", "crates/culprit-mcp", "app/src-tauri")
FORBIDDEN_FRONT_DOOR_WINDOW = re.compile(
    r"\b(?:MINUTES_PER_DAY|MIN_WINDOW_MINUTES|MAX_WINDOW_MINUTES|MAX_WINDOW_DAYS|parse_window(?:_redacted)?|"
    r"MIN_SINCE_HOURS|MAX_SINCE_HOURS|MAX_(?:AGENT_)?WAIT_SAMPLE_SECONDS)\b"
)
RAW_WINDOW_ARITHMETIC = re.compile(
    r"\b(?:window_days|window_minutes|since_hours|seconds)\s*\.\s*(?:max|min|clamp|saturating_mul)\s*\("
    r"|\b(?:window_days|window_minutes|since_hours)\s*\.\s*(?:checked|wrapping)_mul\s*\("
    r"|\b(?:window_days|window_minutes|since_hours)\s*[*/]"
    r"|\b[\d_]+\s*\*\s*(?:window_days|window_minutes|since_hours)\b"
)
FRONT_DOOR_WINDOW_USAGE = re.compile(r"\b(?:window_days|window_minutes|parse_since|since_hours)\b")
WORKSPACE_WINDOW_REF = re.compile(r"\bculprit_workspace\s*::\s*window\b")

REPORTS_DISPLAY_CALL = re.compile(r"\breports\s*::\s*display\s*\(")
WIRE_SERIALIZE_HEAD = re.compile(
    r"\b(?:serde_json\s*::\s*to_(?:string|string_pretty|value|vec|vec_pretty|writer|writer_pretty)"
    r"|(?:serde_json\s*::\s*)?json\s*!)\s*([(\[{])"
)

THREAD_LOCAL_MACRO = re.compile(r"\bthread_local\s*!\s*\{")
STATIC_ITEM = re.compile(r"(?<!')\bstatic\s+(?:(mut|ref)\s+)?([A-Za-z_]\w*)\s*:\s*([^=;{]+)")
LANGUAGE_STATE_TYPE = re.compile(
    r"\b(?:Lang|Language|LanguageContext|Locale|AppLanguage|CatalogLanguage|I18nLanguage)\b"
)
LANGUAGE_STATE_NAME = re.compile(
    r"\b(?:\w*(?:LANG|LANGUAGE|LOCALE)\w*|(?:CURRENT|SELECTED|ACTIVE|GLOBAL|DEFAULT)_CATALOG)\b",
    re.I,
)
MUTABLE_OR_LAZY_STATIC = re.compile(r"\b(?:Mutex|RwLock|OnceLock|LazyLock|OnceCell|RefCell|Cell|Lazy|Atomic\w+)\b")
IMMUTABLE_CATALOG_CACHE_TYPE = re.compile(r"OnceLock\s*<\s*HashMap\s*<\s*String\s*,\s*Arc\s*<\s*Lang\s*>\s*>\s*>")


def workspace_production_rust_paths(root, rust):
    desktop = root / "app/src-tauri"
    if (desktop / "src").is_dir():
        rust.load_crate(desktop)
    paths = {path for path, _ in rust.under(root / "crates")} | {
        path for path in rust.modules if path.is_relative_to(desktop)
    }
    return sorted(paths)


def _non_unit_test_workspace_files(root, rust):
    """Return {resolved_path: code} for every non-#[cfg(test)] module across workspace crates, keeping feature-gated
    code (including test-support and native-test-support) visible."""
    cached = getattr(rust, "_non_unit_test_files", None)
    if cached is not None:
        return cached
    root_resolved = root.resolve()
    crates = []
    if (root_resolved / "crates").is_dir():
        for manifest in sorted((root_resolved / "crates").rglob("Cargo.toml")):
            if "target" not in manifest.parts and "node_modules" not in manifest.parts:
                crates.append(manifest.parent)
        if not rust.strict:
            known = {crate.resolve() for crate in crates}
            for pattern in ("*/src", "*/*/src", "engines/*/provider/src"):
                for src in (root_resolved / "crates").glob(pattern):
                    if src.parent.resolve() not in known:
                        crates.append(src.parent)
                        known.add(src.parent.resolve())
    desktop = root_resolved / "app/src-tauri"
    if (desktop / "src").is_dir():
        crates.append(desktop)

    files = {}

    def walk(path, module_name, module_dir, visited):
        resolved = path.resolve()
        key = (resolved, module_name)
        if key in visited or not resolved.is_file():
            return
        visited.add(key)
        raw = resolved.read_text()
        masked = mask_tokens(raw)
        code = blank_ranges(masked, _unit_test_only_ranges(masked))
        files[resolved] = code
        group = list(modules_in_file(resolved, module_name, code, mask_tokens(code, literals=True)))
        for module in group:
            inline = module.name[len(module_name):]
            base = module_dir.joinpath(*inline)
            for decl in MOD.finditer(module.surface):
                if decl[2] != ";":
                    continue
                prefix = module.body[:decl.start()].rsplit(";", 1)[-1].rsplit("}", 1)[-1]
                override = PATH_ATTR.search(prefix)
                if override:
                    child = ((base if inline else resolved.parent) / override[1]).resolve()
                    child_dir = child.parent if child.name == "mod.rs" else child.with_suffix("")
                else:
                    child_dir = base / decl[1]
                    candidates = [p for p in (child_dir.with_suffix(".rs"), child_dir / "mod.rs") if p.is_file()]
                    if len(candidates) != 1:
                        continue
                    child, = candidates
                walk(child, (*module.name, decl[1]), child_dir, visited)

    for crate in crates:
        targets = rust._production_targets(crate)
        if targets:
            visited = set()
            for target in sorted(targets):
                walk(target, (), target.parent, visited)
        elif (crate / "src").is_dir():
            for path in sorted((crate / "src").rglob("*.rs")):
                resolved = path.resolve()
                raw = resolved.read_text()
                masked = mask_tokens(raw)
                files[resolved] = blank_ranges(masked, _unit_test_only_ranges(masked))
    rust._non_unit_test_files = files
    return files


def process_boundary_sources(root, rust):
    """Scan all configurations, including tests and standalone Rust helpers."""
    cached = getattr(rust, "_process_boundary_sources", None)
    if cached is not None:
        return cached
    root = root.resolve()
    owner = root / "crates/culprit-process/src"
    candidates = set(root.glob("*.rs"))
    for directory in ("crates", "app/src-tauri", "dev", "tests", "examples", "benches"):
        candidates.update((root / directory).rglob("*.rs"))
    sources = {}
    for path in sorted(candidates):
        if {"target", "node_modules"}.intersection(path.relative_to(root).parts):
            continue
        if path.is_relative_to(owner) and path.resolve().is_relative_to(owner):
            continue
        code = path.read_text(encoding="utf-8")
        if not any(term in code for term in ("process", "Command", "libc", "disallowed_")):
            continue
        syntax = mask_tokens(code, literals=True)
        sources[path] = re.sub(r"\br#(?=\w)", "  ", syntax)
    rust._process_boundary_sources = sources
    return sources


def raw_process_spawn_sites(root, rust):
    root_resolved = root.resolve()
    sites = []
    for path, syntax in process_boundary_sources(root, rust).items():
        rel = path.relative_to(root_resolved)
        seen_lines = set()
        for match in RAW_PROCESS_CALL.finditer(syntax):
            line = syntax.count("\n", 0, match.start()) + 1
            if line not in seen_lines:
                seen_lines.add(line)
                sites.append(location(rel, syntax, match.start(), match[0]))
        for decl in USE.finditer(syntax):
            end = syntax.find(";", decl.end())
            if end < 0:
                continue
            is_pub = bool(decl[1])
            for parts, alias in import_paths(syntax[decl.end():end]):
                if (
                    parts[:2] == ("tokio", "process")
                    or parts[:1] == ("process_wrap",)
                    or (parts == ("std", "process") and (alias != "process" or is_pub))
                    or parts == ("std", "process", "Command")
                    or (parts[:2] == ("std", "process") and parts[-1] == "*")
                    or (parts[:1] == ("libc",) and len(parts) >= 2 and (parts[1] in LIBC_PROCESS_SET or parts[-1] == "*"))
                ):
                    line = syntax.count("\n", 0, decl.start()) + 1
                    if line not in seen_lines:
                        seen_lines.add(line)
                        sites.append(location(rel, syntax, decl.start(), f"use {'::'.join(parts)} as {alias}"))
    return sites


def verify_process_fixture_features(manifest, relative, inherited):
    """The test launcher can only be enabled by development dependencies."""
    workspace = manifest.get("workspace", {}).get("dependencies", {})
    entries = [(f"workspace.dependencies.{alias}", "workspace", alias, spec) for alias, spec in workspace.items()]
    entries.extend(dependency_entries(manifest))
    for site, section, alias, declaration in entries:
        spec = declaration if isinstance(declaration, dict) else {}
        shared = inherited.get(alias) if spec.get("workspace") else None
        name = shared.get("package", alias) if isinstance(shared, dict) else spec.get("package", alias)
        if name != "culprit-process":
            continue
        if relative == "crates/culprit-core/Cargo.toml":
            raise RuntimeError(f"{relative} [{site}]: culprit-core cannot depend on {name!r}")
        if section != "dev-dependencies" and "test-support" in spec.get("features", []):
            raise RuntimeError(f"{relative} [{site}]: process test-support is reserved for dev-dependencies")
        toggles = {f"{alias}/test-support", f"{alias}?/test-support"}
        for feature, activation in manifest.get("features", {}).items():
            if toggles.intersection(activation):
                raise RuntimeError(f"{relative} [features.{feature}]: process test-support is reserved for dev-dependencies")


def verify_process_spawn_boundary(root, rust):
    clippy_toml = root / "clippy.toml"
    if clippy_toml.is_file():
        data = tomllib.loads(clippy_toml.read_text(encoding="utf-8"))
        types = {entry["path"] if isinstance(entry, dict) else entry for entry in data.get("disallowed-types", ())}
        methods = {entry["path"] if isinstance(entry, dict) else entry for entry in data.get("disallowed-methods", ())}
        if missing_types := sorted(REQUIRED_CLIPPY_DISALLOWED_TYPES - types):
            raise RuntimeError(f"clippy.toml missing disallowed-types entries: {', '.join(missing_types)}")
        if missing_methods := sorted(REQUIRED_CLIPPY_DISALLOWED_METHODS - methods):
            raise RuntimeError(f"clippy.toml missing disallowed-methods entries: {', '.join(missing_methods)}")
    elif rust.strict:
        raise RuntimeError("missing workspace clippy.toml enforcing disallowed-types/disallowed-methods")

    manifests = []
    inherited = {}
    if (root / "Cargo.toml").is_file():
        manifests.append(root / "Cargo.toml")
        workspace = tomllib.loads(manifests[0].read_text(encoding="utf-8"))
        inherited = workspace.get("workspace", {}).get("dependencies", {})
    if (root / "crates").is_dir():
        manifests.extend(sorted((root / "crates").rglob("Cargo.toml")))
    if (root / "app/src-tauri/Cargo.toml").is_file():
        manifests.append(root / "app/src-tauri/Cargo.toml")
    for manifest_path in manifests:
        if "target" in manifest_path.parts or "node_modules" in manifest_path.parts:
            continue
        rel = manifest_path.relative_to(root).as_posix()
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        verify_process_fixture_features(manifest, rel, inherited)
        for site, _, alias, spec in dependency_entries(manifest):
            pkg = spec.get("package", alias) if isinstance(spec, dict) else alias
            if pkg in PROCESS_HELPER_CRATES:
                raise RuntimeError(f"{rel} [{site}]: forbidden process helper crate {pkg!r}")
            if pkg == "tokio" and alias != "tokio":
                raise RuntimeError(f"{rel} [{site}]: renamed tokio dependency {alias!r} cannot bypass process boundary")
            if pkg == "process-wrap" and rel != "crates/culprit-process/Cargo.toml":
                raise RuntimeError(f"{rel} [{site}]: process-wrap dependency is reserved for culprit-process")
        for alias, spec in manifest.get("workspace", {}).get("dependencies", {}).items():
            pkg = spec.get("package", alias) if isinstance(spec, dict) else alias
            if pkg in PROCESS_HELPER_CRATES:
                raise RuntimeError(f"{rel} [workspace.dependencies.{alias}]: forbidden process helper crate {pkg!r}")
            if pkg == "tokio" and alias != "tokio":
                raise RuntimeError(f"{rel} [workspace.dependencies.{alias}]: renamed tokio dependency {alias!r}")

    for path, syntax in process_boundary_sources(root, rust).items():
        rel = path.relative_to(root.resolve())
        for attr in ATTR.finditer(syntax):
            end = after_balanced(syntax, attr.end(), BRACKETS, "[")
            body = syntax[attr.end():end - 1]
            if re.search(r"\b(?:allow|expect)\s*\(", body) and DISALLOWED_PROCESS_ALLOW_ATTR.search(body):
                raise RuntimeError(
                    location(rel, syntax, attr.start(),
                             "only culprit-process may suppress clippy::disallowed_types or disallowed_methods")
                )


def core_cut_bridge_sites(root):
    sites = []
    for directory in ("crates", "app/src-tauri"):
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.rs")):
            if "target" in path.relative_to(base).parts:
                continue
            text = path.read_text()
            if "core-cut" not in text:
                continue
            rel = path.relative_to(root)
            for match in CORE_CUT_BRIDGE.finditer(text):
                sites.append(location(rel, text, match.start(), match[0]))
    return sites


def verify_no_core_cut_bridges(root=ROOT):
    sites = core_cut_bridge_sites(root)
    if len(sites) > CORE_CUT_BRIDGE_CEILING:
        raise RuntimeError(
            f"workspace: {len(sites)} core-cut bridge (ratchet ceiling {CORE_CUT_BRIDGE_CEILING})\n  "
            + "\n  ".join(sites)
        )


def _workspace_all_non_unit_test_sources(root, rust):
    root_resolved = root.resolve()
    files = dict(_non_unit_test_workspace_files(root, rust))
    for path in workspace_production_rust_paths(root, rust):
        resolved = path.resolve()
        if resolved not in files:
            files[resolved] = rust.read(path).code
    return root_resolved, sorted(files.items())


def verify_http_agent_boundary(root, rust):
    root_resolved, sources = _workspace_all_non_unit_test_sources(root, rust)
    for manifest in sorted(root_resolved.glob("**/Cargo.toml")):
        if "target" in manifest.parts or "node_modules" in manifest.parts:
            continue
        rel = manifest.relative_to(root_resolved)
        if rel.as_posix() in ("Cargo.toml", "crates/culprit-http/Cargo.toml"):
            continue
        data = tomllib.loads(manifest.read_text())
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            for alias, spec in (data.get(section) or {}).items():
                if isinstance(spec, dict) and spec.get("package") == "ureq" and alias != "ureq":
                    raise RuntimeError(
                        f"{rel}: renamed ureq dependency `{alias}` outside culprit-http bypasses HTTP agent boundary"
                    )
    for path, code in sources:
        rel = path.relative_to(root_resolved)
        syntax = mask_tokens(code, literals=True)
        if rel.as_posix().startswith("crates/culprit-http/src/"):
            if match := HTTP_TLS_DISABLE.search(syntax):
                raise RuntimeError(location(rel, code, match.start(),
                                            f"TLS verification cannot be disabled in culprit-http: {match[0]}"))
            continue
        if match := HTTP_AGENT_CONSTRUCTION.search(syntax):
            raise RuntimeError(location(rel, code, match.start(),
                                        f"ureq agent construction outside culprit-http: {match[0]}"))
        for decl in USE.finditer(syntax):
            end = syntax.find(";", decl.end())
            if end < 0:
                continue
            for parts, alias in import_paths(syntax[decl.end():end]):
                if (
                    parts == ("ureq", "*")
                    or (parts == ("ureq", "Agent") and alias != "Agent")
                    or parts[:2] == ("ureq", "config")
                    or parts == ("ureq", "tls", "TlsConfig")
                    or (len(parts) == 2 and parts[0] == "ureq" and parts[1] in HTTP_UREQ_TOP_LEVEL_CALLS)
                ):
                    raise RuntimeError(location(rel, code, decl.start(),
                                                f"ureq agent construction import outside culprit-http: {'::'.join(parts)}"))


def _function_body_ranges(syntax, names):
    ranges = []
    pattern = re.compile(rf"\bfn\s+(?:{'|'.join(re.escape(n) for n in names)})\b")
    for match in pattern.finditer(syntax):
        brace = syntax.find("{", match.end())
        if brace >= 0:
            end = after_balanced(syntax, brace + 1, BRACES, "{")
            ranges.append((brace, end))
    return ranges


def _enclosing_brace_chain(syntax, offset):
    stack = []
    for index, ch in enumerate(syntax[:offset]):
        if ch == "{":
            stack.append(index)
        elif ch == "}" and stack:
            stack.pop()
    return tuple(stack)


def _match_arm_end(syntax, start):
    depth_brace = depth_paren = depth_bracket = 0
    for index in range(start, len(syntax)):
        ch = syntax[index]
        if ch == "{":
            depth_brace += 1
        elif ch == "}":
            if depth_brace == 0 and depth_paren == 0 and depth_bracket == 0:
                return index
            depth_brace -= 1
            if depth_brace == 0 and depth_paren == 0 and depth_bracket == 0:
                # A block-bodied match arm ends at its closing brace.
                return index + 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif ch == "," and depth_brace == 0 and depth_paren == 0 and depth_bracket == 0:
            return index
    return len(syntax)


def verify_mcp_single_route_admission(root, rust):
    mcp = root / "crates/culprit-mcp"
    src = mcp / "src"
    if not src.is_dir():
        if rust.strict:
            raise RuntimeError("missing crates/culprit-mcp/src")
        return
    rust.load_crate(mcp)
    paths = sorted(path for path in rust.modules if path.is_relative_to(src))
    for path in paths:
        rel = path.relative_to(root)
        code = rust.read(path).code
        syntax = mask_tokens(code, literals=True)
        for call in MCP_WS_CALL.finditer(syntax):
            method = call[1]
            if method == "clone":
                prefix = syntax[max(0, call.start() - 40):call.start()]
                if (
                    rel.as_posix() == "crates/culprit-mcp/src/lib.rs"
                    and re.search(r"\bRequestAudit\s*::\s*start\s*\(\s*$", prefix)
                ):
                    continue
            if method not in MCP_WS_ALLOWED_METHODS:
                raise RuntimeError(
                    location(rel, code, call.start(),
                             f"direct Workspace call .ws.{method}() bypasses MCP start_agent_read admission")
                )
        for borrow in MCP_WS_BORROW.finditer(syntax):
            prefix = syntax[max(0, borrow.start() - 32):borrow.start()]
            if not (rel.as_posix() == "crates/culprit-mcp/src/tools.rs" and re.search(r"\blatest_scan\s*\(\s*$", prefix)):
                raise RuntimeError(
                    location(rel, code, borrow.start(), "passing &self.ws directly bypasses MCP route admission")
                )
        allowed_conn_ranges = (
            _function_body_ranges(syntax, ("start_agent_read", "list_connections"))
            if rel.as_posix() == "crates/culprit-mcp/src/tools.rs"
            else ()
        )
        for read in MCP_CONNECTIONS_READ.finditer(syntax):
            if not any(start <= read.start() < end for start, end in allowed_conn_ranges):
                raise RuntimeError(
                    location(rel, code, read.start(), "direct connections read bypasses start_agent_read")
                )
        # Reject duplicate start_agent_read calls on the same connection in the same or an enclosing block.
        seen_by_block = {}
        for call in MCP_START_AGENT_READ.finditer(syntax):
            arg_end = after_balanced(syntax, call.end(), PARENTHESES, "(") - 1
            args = [text.strip() for _, text in comma_separated(code[call.end():arg_end])]
            if len(args) < 2:
                continue
            target = "".join(args[1].split())
            chain = _enclosing_brace_chain(syntax, call.start())
            for ancestor in chain:
                if target in seen_by_block.get(ancestor, ()):
                    raise RuntimeError(
                        location(rel, code, call.start(),
                                 f"duplicate start_agent_read for {target} breaks single-route MCP admission")
                    )
            if chain:
                seen_by_block.setdefault(chain[-1], set()).add(target)
        if rel.as_posix() == "crates/culprit-mcp/src/tools.rs":
            for arm in MCP_TOOL_ARM.finditer(syntax):
                arm_end = _match_arm_end(syntax, arm.end())
                body = syntax[arm.end():arm_end]
                if not re.search(r"\.\s*connection(?:_[ab])?\b|\b(?:let\s+[^=;]*\bconnection\b|\(\s*connection\b)", body):
                    continue
                if MCP_START_AGENT_READ.search(body) or MCP_SINGLE_ADMISSION_HELPERS.search(body):
                    continue
                raise RuntimeError(
                    location(rel, code, arm.start(),
                             f"connection-bound MCP tool ToolId::{arm[1]} must admit its route through start_agent_read")
                )


def verify_ui_component_layer(root):
    components = root / "app/src/components"
    if not components.is_dir():
        return
    for path in legacy_typescript_files(components):
        if ".spec." in path.name:
            continue
        rel = path.relative_to(root)
        source = TypeScriptSource(path.read_text())
        code = source.without_comments
        for pattern in (TS_FROM_IMPORT, TS_SIDE_EFFECT_IMPORT, TS_DYNAMIC_IMPORT):
            for match in pattern.finditer(code):
                spec = match[2]
                spec_path = re.split(r"[?#]", spec, maxsplit=1)[0]
                if spec_path.startswith("."):
                    resolved = posixpath.normpath(posixpath.join(rel.parent.as_posix(), spec_path))
                    forbidden = resolved == "app/src/views" or resolved.startswith("app/src/views/")
                else:
                    forbidden = bool(TS_VIEWS_ALIAS.match(spec_path))
                if forbidden:
                    raise RuntimeError(
                        location(rel, source.text, match.start(), f"UI component imports view module {spec!r}")
                    )


def verify_bounded_window_owners(root, rust):
    def source(relative):
        path = root / relative
        if not path.is_file():
            if rust.strict:
                raise RuntimeError(f"missing {relative}")
            return None
        return mask_tokens(rust.read(path).code, literals=True)

    def require(relative, syntax, pattern, reason):
        if not re.search(pattern, syntax):
            raise RuntimeError(f"{relative}: {reason}")

    model = "crates/culprit-model/src/window.rs"
    if (syntax := source(model)) is not None:
        require(model, syntax, r"\bpub\s+struct\s+WindowMinutes\s*\(\s*u32\s*\)\s*;",
                "WindowMinutes must have a private numeric field")
        require(model, syntax, r"\bDeserialize\b[^;{}]*\bfor\s+WindowMinutes\b",
                "WindowMinutes needs checked decoding")
        require(model, rust_function_body(syntax, "deserialize"), r"\bSelf\s*::\s*from_minutes\s*\(",
                "wire minutes must enter the bounded constructor")
        for constructor in ("from_minutes", "from_days", "checked"):
            require(model, rust_function_body(syntax, constructor), r"\bSelf\s*::\s*bounded\s*\(",
                    f"WindowMinutes::{constructor} must share the numeric bounds")
        bounds = rust_function_body(syntax, "bounded")
        for limit in ("MIN_WINDOW_MINUTES", "MAX_WINDOW_MINUTES"):
            require(model, bounds, rf"\b{limit}\b", f"window bounds must check {limit}")

    options = "crates/culprit-model/src/snapshot_options.rs"
    if (syntax := source(options)) is not None:
        require(options, syntax, r"\bstruct\s+SnapshotOptions\s*\{[^{}]*\bwindow_minutes\s*:\s*WindowMinutes\b",
                "SnapshotOptions must store bounded WindowMinutes")
        require(options, rust_function_body(syntax, "with_window_minutes"), r"\bWindowMinutes\s*::\s*checked\s*\(",
                "the snapshot builder must reject out-of-range minutes")

    workspace = "crates/culprit-workspace/src/window.rs"
    if (syntax := source(workspace)) is not None:
        if re.search(r"\b(?:struct|enum|type)\s+WindowMinutes\b", syntax):
            raise RuntimeError(f"{workspace}: WindowMinutes belongs to culprit-model")
        require(workspace, syntax, r"\bculprit_model\s*::\s*window\s*::\s*(?:\{[^}]*\b)?WindowMinutes\b",
                "reuse the model's WindowMinutes")
        for name in ("resolve_window", "resolve_parsed", "parse_since_hours", "validate_since_hours"):
            require(workspace, syntax, rf"\bpub\s+fn\s+{name}\b", f"missing bounded window entry {name}")
        require(workspace, syntax, r"\bpub\s+struct\s+WaitSampleDuration\s*\(\s*u32\s*\)\s*;",
                "wait samples must have a private duration")
        for method, limit in (("local", "MAX_WAIT_SAMPLE_SECONDS"), ("agent", "MAX_AGENT_WAIT_SAMPLE_SECONDS")):
            require(workspace, rust_function_body(syntax, method), rf"\bSelf\s*::\s*bounded\s*\([^)]*\b{limit}\b",
                    f"WaitSampleDuration::{method} must enforce {limit}")

    for module, method in (("execution", "local"), ("agent", "agent")):
        relative = f"crates/culprit-workspace/src/{module}.rs"
        if (syntax := source(relative)) is not None:
            body = rust_function_body(syntax, "wait_sample").partition("wait_sample_on")[0]
            require(relative, body, rf"\bWaitSampleDuration\s*::\s*{method}\s*\(",
                    f"wait samples must use the {method} limit before provider acquisition")


def verify_front_door_window_boundary(root, rust):
    verify_bounded_window_owners(root, rust)
    for crate_rel in FRONT_DOOR_WINDOW_CRATES:
        crate = root / crate_rel
        src = crate / "src"
        if not src.is_dir():
            if rust.strict:
                raise RuntimeError(f"missing front-door crate {crate_rel}/src")
            continue
        rust.load_crate(crate)
        paths = sorted(path for path in rust.modules if path.is_relative_to(src))
        uses_window_args = False
        uses_workspace_window = False
        for path in paths:
            rel = path.relative_to(root)
            code = rust.read(path).code
            syntax = mask_tokens(code, literals=True)
            if match := FORBIDDEN_FRONT_DOOR_WINDOW.search(syntax):
                raise RuntimeError(
                    location(rel, code, match.start(),
                             f"front door bypasses culprit_workspace::window via {match[0]}")
                )
            if match := RAW_WINDOW_ARITHMETIC.search(syntax):
                raise RuntimeError(
                    location(rel, code, match.start(),
                             f"front door performs raw window arithmetic ({match[0]}); use culprit_workspace::window")
                )
            if FRONT_DOOR_WINDOW_USAGE.search(syntax):
                uses_window_args = True
            if WORKSPACE_WINDOW_REF.search(syntax):
                uses_workspace_window = True
        if uses_window_args and not uses_workspace_window:
            raise RuntimeError(f"{crate_rel}: front door handles window/since arguments without culprit_workspace::window")


def verify_report_disclosure_exit(root, rust):
    projector = root / "crates/culprit-workspace/src/presentation/disclosure.rs"
    if projector.is_file():
        code = rust.read(projector).code
        syntax = mask_tokens(code, literals=True)
        if not re.search(r"\bpub\s+fn\s+report\s*\(", syntax):
            raise RuntimeError("crates/culprit-workspace/src/presentation/disclosure.rs: missing pub fn report")
        matches = list(re.finditer(r"\blet\s+Report\s*\{", syntax))
        if not matches:
            raise RuntimeError(
                "crates/culprit-workspace/src/presentation/disclosure.rs: missing exhaustive let Report destructuring"
            )
        for match in matches:
            end = after_balanced(syntax, match.end(), BRACES, "{") - 1
            if ".." in syntax[match.end():end]:
                raise RuntimeError(
                    location(projector.relative_to(root), code, match.start(),
                             "Report disclosure destructuring cannot use '..' rest pattern")
                )
        if rest := re.search(r"(?:\{|,)\s*\.\.\s*\}", syntax):
            raise RuntimeError(
                location(projector.relative_to(root), code, rest.start(),
                         "disclosure destructuring cannot use '..' rest pattern")
            )
        if not re.search(r"\bproject_sections\s*\(", rust_function_body(syntax, "report")):
            raise RuntimeError("report disclosure must project its section set")
        section_match = rust_function_body(syntax, "project_sections")
        for family in ("ReportSection", "SharedDetail", "NativeDetail"):
            if not re.search(rf"\b{family}\s*::", section_match):
                raise RuntimeError(f"missing exhaustive {family} disclosure match")
        # A new section must force an explicit decision at compile time. Reject
        # catch-all variables as well as a bare wildcard.
        if re.search(r"(?:\{|,|\})\s*(?:ref\s+)?(?:mut\s+)?[a-z_]\w*\s*=>", section_match):
            raise RuntimeError("section disclosure must not use a catch-all match arm")
    elif rust.strict:
        raise RuntimeError("missing crates/culprit-workspace/src/presentation/disclosure.rs")

    cli_disclosure = root / "crates/culprit-cli/src/output/disclosure.rs"
    if cli_disclosure.is_file():
        code = rust.read(cli_disclosure).code
        syntax = mask_tokens(code, literals=True)
        if not re.search(r"\bculprit_workspace\s*::\s*presentation\s*::\s*disclosure\s*::\s*report\s*\(", syntax):
            raise RuntimeError(
                "crates/culprit-cli/src/output/disclosure.rs must delegate to culprit_workspace::presentation::disclosure::report"
            )
    elif rust.strict:
        raise RuntimeError("missing crates/culprit-cli/src/output/disclosure.rs")

    for crate_rel in ("crates/culprit-cli", "crates/culprit-mcp", "crates/culprit-archive-web", "app/src-tauri"):
        crate = root / crate_rel
        src = crate / "src"
        if not src.is_dir():
            continue
        rust.load_crate(crate)
        for path in sorted(path for path in rust.modules if path.is_relative_to(src)):
            rel = path.relative_to(root)
            code = rust.read(path).code
            syntax = mask_tokens(code, literals=True)
            if rel.as_posix() != "crates/culprit-cli/src/output/mod.rs":
                if match := REPORTS_DISPLAY_CALL.search(syntax):
                    raise RuntimeError(
                        location(rel, code, match.start(),
                                 "reports::display() is reserved for CLI output after disclosure::report")
                    )
            else:
                if match := re.search(r"\bpub(?:\s*\([^)]*\))?\s+fn\s+report_json\b", syntax):
                    raise RuntimeError(
                        location(rel, code, match.start(), "report_json must stay private to output/mod.rs")
                    )
                for fn_name in ("scan", "findings"):
                    ranges = _function_body_ranges(syntax, (fn_name,))
                    if ranges and not any("disclosure::report(" in syntax[start:end] for start, end in ranges):
                        raise RuntimeError(
                            f"{rel}: Out::{fn_name} must project its report through disclosure::report before rendering"
                        )
            if crate_rel != "app/src-tauri":
                for match in WIRE_SERIALIZE_HEAD.finditer(syntax):
                    delim = match[1]
                    pairs = PARENTHESES if delim == "(" else (BRACES if delim == "{" else BRACKETS)
                    end = after_balanced(syntax, match.end(), pairs, delim) - 1
                    if re.search(r"\.\s*wire\s*\(", syntax[match.end():end]):
                        raise RuntimeError(
                            location(rel, code, match.start(),
                                     "serializing ResolvedReport::wire() directly bypasses report disclosure")
                        )


def verify_browser_catalog_ownership(root, *, strict=False):
    map_path = root / "dev/catalog-owners.toml"
    manifest_path = root / "crates/culprit-model/browser-catalog.keys"
    if not map_path.is_file() or not manifest_path.is_file():
        if strict:
            raise RuntimeError("missing dev/catalog-owners.toml or crates/culprit-model/browser-catalog.keys")
        return
    try:
        ownership = catalog_ownership.Ownership.read(map_path)
        if nonzero := {owner: limit for owner, limit in ownership.browser_limits.items() if limit > 0}:
            raise RuntimeError(
                f"{map_path.relative_to(root)}: browser_limit must be 0 ({nonzero}); "
                "browser catalog keys must belong to catalogs shipped in the browser build"
            )
        english = catalog_ownership.read_locale(root, ownership, "en")
        owners = ownership.resolve(english, map_path)
        keys = manifest_path.read_text(encoding="utf-8").splitlines()
        if not keys or keys != sorted(set(keys)):
            raise RuntimeError(f"{manifest_path.relative_to(root)}: expected a nonempty sorted list of unique keys")
        findings = ownership.browser_findings(keys, owners)
        ownership.check_browser_limits(findings, map_path)
        if findings:
            preview = ", ".join(f"{key} ({owner})" for key, owner in findings[:10])
            raise RuntimeError(f"browser catalog keys outside browser-shipped owners: {preview}")
        inputs_index = root / catalog_ownership.INPUT_INDEX
        if inputs_index.is_file():
            data = json.loads(inputs_index.read_text(encoding="utf-8"))
            if leaked := sorted(set(data.get("browser_owners", ())) - ownership.browser_owners):
                raise RuntimeError(
                    f"{catalog_ownership.INPUT_INDEX}: browser_owners includes non-browser owner(s): {', '.join(leaked)}"
                )
    except (OSError, ValueError) as error:
        raise RuntimeError(f"browser catalog ownership: {error}") from error


def verify_no_global_language_state(root, rust):
    root_resolved, sources = _workspace_all_non_unit_test_sources(root, rust)
    for path, code in sources:
        rel = path.relative_to(root_resolved)
        syntax = mask_tokens(code, literals=True)
        thread_locals = []
        for macro in THREAD_LOCAL_MACRO.finditer(syntax):
            end = after_balanced(syntax, macro.end(), BRACES, "{")
            thread_locals.append((macro.start(), end))
        scoped = blank_ranges(syntax, thread_locals) if thread_locals else syntax
        for match in STATIC_ITEM.finditer(scoped):
            modifier, name, raw_type = match[1], match[2], match[3].strip()
            if (
                rel.as_posix() == "crates/culprit-model/src/i18n/mod.rs"
                and not modifier
                and name == "ALL"
                and IMMUTABLE_CATALOG_CACHE_TYPE.fullmatch(raw_type)
            ):
                continue
            if LANGUAGE_STATE_TYPE.search(raw_type):
                raise RuntimeError(
                    location(rel, code, match.start(),
                             f"process-global language state forbidden: static {name}: {raw_type}")
                )
            if (modifier or MUTABLE_OR_LAZY_STATIC.search(raw_type)) and LANGUAGE_STATE_NAME.search(name):
                raise RuntimeError(
                    location(rel, code, match.start(),
                             f"process-global language selection forbidden: static {name}: {raw_type}")
                )


def _cfg_without_unit_tests(expr):
    """Evaluate cfg predicates keeping feature = "test-support" active and excluding only #[cfg(test)]."""
    expr = expr.strip()
    if expr == "test":
        return False
    group = re.fullmatch(r"(any|all|not)\s*\((.*)\)", expr, re.S)
    if not group:
        return None
    values = [_cfg_without_unit_tests(arg) for _, arg in comma_separated(group[2]) if arg.strip()]
    if group[1] == "not":
        return not values[0] if len(values) == 1 and values[0] is not None else None
    decisive = group[1] == "any"
    if decisive in values:
        return decisive
    return None if None in values else not decisive


def _unit_test_only_ranges(body):
    if "test" not in body or "#" not in body:
        return []
    syntax = mask_tokens(body, literals=True)
    excluded = []
    skip_to = 0
    for attr in ATTR.finditer(syntax):
        if attr.start() < skip_to:
            continue
        end = after_balanced(syntax, attr.end(), BRACKETS, "[")
        contents = body[attr.end():end - 1].strip()
        cfg = re.fullmatch(r"cfg\s*\((.*)\)", contents, re.S)
        if not TEST_ATTR.fullmatch(contents) and not (cfg and _cfg_without_unit_tests(cfg[1]) is False):
            continue
        if attr[1]:
            start, end = containing_block(syntax, attr.start())
            if start:
                end -= 1
        else:
            start = attr.start()
            while other := FOLLOWING_ATTRIBUTE.match(syntax, end):
                end = after_balanced(syntax, other.end(), BRACKETS, "[")
            end = item_end(syntax, end)
        excluded.append((start, end))
        skip_to = end
    return excluded


def _load_collector_host_modules(lib):
    """Load every non-unit-test Host or binding module, including feature-gated and #[path] targets."""
    if not lib.is_file():
        return []
    loaded = []
    visited = set()

    def walk(path, module_name, module_dir):
        key = (path.resolve(), module_name)
        if key in visited:
            return
        visited.add(key)
        raw = path.read_text()
        masked = mask_tokens(raw)
        code = blank_ranges(masked, _unit_test_only_ranges(masked))
        group = list(modules_in_file(path, module_name, code, mask_tokens(code, literals=True)))
        for mod in group:
            loaded.append((path, code, mod))
        for mod in group:
            inline = mod.name[len(module_name):]
            base = module_dir.joinpath(*inline)
            for decl in MOD.finditer(mod.surface):
                if decl[2] != ";":
                    continue
                prefix = mod.body[:decl.start()].rsplit(";", 1)[-1].rsplit("}", 1)[-1]
                override = PATH_ATTR.search(prefix)
                if override:
                    child = ((base if inline else path.parent) / override[1]).resolve()
                    if not child.is_file():
                        raise RuntimeError(f"{path}: #[path] target {override[1]!r} does not exist at {child}")
                    child_dir = child.parent if child.name == "mod.rs" else child.with_suffix("")
                else:
                    child_dir = base / decl[1]
                    candidates = [p for p in (child_dir.with_suffix(".rs"), child_dir / "mod.rs") if p.is_file()]
                    if len(candidates) != 1:
                        raise RuntimeError(f"{path}: expected one source for mod {decl[1]}, found {candidates}")
                    child, = candidates
                walk(child, (*mod.name, decl[1]), child_dir)

    walk(lib, (), lib.parent)
    return loaded


def _collector_root(root, bindings):
    workspace = root / "crates/culprit-workspace"
    return workspace / ("src/collector/mod.rs" if bindings else "collector-host/src/lib.rs")


def collector_host_module_edges(root, rust, loaded=None, *, workspace_bindings=False):
    lib = _collector_root(root, workspace_bindings)
    if loaded is None:
        loaded = _load_collector_host_modules(lib)
    if not loaded:
        if rust.strict:
            raise RuntimeError(f"missing ceiling input {lib.relative_to(root)}")
        return {}

    module_names = {mod.name for _, _, mod in loaded}
    discovered = {mod.name[0] for _, _, mod in loaded if mod.name}
    required = COLLECTOR_BINDING_CYCLE_MODULES if workspace_bindings else COLLECTOR_HOST_CYCLE_MODULES
    if rust.strict and (missing := sorted(set(required) - discovered)):
        raise RuntimeError(
            f"{lib.relative_to(root)}: missing tracked production module(s) for cycle check: {', '.join(missing)}"
        )
    tracked = discovered

    def normalize_crate_path(module_name, parts):
        if not parts:
            return None
        if parts[0] == "crate":
            cur = []
            rest = parts[1:]
            if workspace_bindings:
                if not rest or rest[0] != "collector":
                    return None
                rest = rest[1:]
        elif parts[0] in ("self", "super"):
            cur = list(module_name)
            rest = parts
        elif (*module_name, parts[0]) in module_names or (module_name == () and parts[0] in tracked):
            cur = list(module_name)
            rest = parts
        else:
            return None
        for seg in rest:
            if seg == "self":
                continue
            if seg == "super":
                if not cur:
                    return None
                cur.pop()
            else:
                cur.append(seg)
        return tuple(cur) if cur else None

    defined_items = {}
    bindings = {}
    glob_bindings = {}
    for _, _, mod in loaded:
        items = defined_items.setdefault(mod.name, set())
        for decl in DECL.finditer(mod.surface):
            items.add(decl[3])
        syntax = mod.syntax
        for use in USE.finditer(syntax):
            end = syntax.find(";", use.end())
            if end < 0:
                continue
            for parts, alias in import_paths(syntax[use.end():end]):
                if parts[-1] == "*":
                    target = normalize_crate_path(mod.name, parts[:-1])
                    if target:
                        glob_bindings.setdefault(mod.name, set()).add(target)
                else:
                    target = normalize_crate_path(mod.name, parts)
                    if target:
                        bindings.setdefault((mod.name, alias), set()).add(target)

    def resolve_target_modules(start_path):
        targets = set()
        queue = [(start_path, 0)]
        seen = {start_path}
        while queue:
            current, depth = queue.pop(0)
            if not current:
                continue
            if current[0] in tracked:
                targets.add(current[0])
            if depth >= 16:
                continue
            for idx in range(len(current)):
                scope = current[:idx]
                name = current[idx]
                suffix = current[idx + 1:]
                for bound in bindings.get((scope, name), ()):
                    nxt = bound + suffix
                    if nxt not in seen:
                        seen.add(nxt)
                        queue.append((nxt, depth + 1))
                for glob_scope in glob_bindings.get(scope, ()):
                    if (
                        name in defined_items.get(glob_scope, ())
                        or (glob_scope, name) in bindings
                        or (*glob_scope, name) in module_names
                    ):
                        nxt = glob_scope + (name,) + suffix
                        if nxt not in seen:
                            seen.add(nxt)
                            queue.append((nxt, depth + 1))
        return targets

    edges = {module: {} for module in sorted(tracked)}
    for path, code, mod in loaded:
        if not mod.name or mod.name[0] not in tracked:
            continue
        source = mod.name[0]
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path.resolve().relative_to(root.resolve())
        syntax = mod.syntax
        for use in USE.finditer(syntax):
            end = syntax.find(";", use.end())
            if end < 0:
                continue
            for parts, _ in import_paths(syntax[use.end():end]):
                raw_parts = parts[:-1] if parts[-1] == "*" else parts
                normalized = normalize_crate_path(mod.name, raw_parts)
                if not normalized:
                    continue
                for target in sorted(resolve_target_modules(normalized)):
                    if target != source:
                        edges[source].setdefault(
                            target,
                            location(rel, code, mod.offset + use.start(), f"{source} -> {target}"),
                        )
        for token in PATH.finditer(syntax):
            parts = path_parts(token[0])
            normalized = normalize_crate_path(mod.name, parts)
            if not normalized and len(parts) >= 1 and (mod.name, parts[0]) in bindings:
                for bound in sorted(bindings[(mod.name, parts[0])]):
                    for target in sorted(resolve_target_modules(bound + parts[1:])):
                        if target != source:
                            edges[source].setdefault(
                                target,
                                location(rel, code, mod.offset + token.start(), f"{source} -> {target}"),
                            )
                continue
            if not normalized:
                continue
            for target in sorted(resolve_target_modules(normalized)):
                if target != source:
                    edges[source].setdefault(
                        target,
                        location(rel, code, mod.offset + token.start(), f"{source} -> {target}"),
                    )
    return edges


def strongly_connected_cycles(edges):
    index = {}
    lowlink = {}
    stack = []
    on_stack = set()
    counter = 0
    cycles = []

    def strongconnect(node):
        nonlocal counter
        index[node] = lowlink[node] = counter
        counter += 1
        stack.append(node)
        on_stack.add(node)
        for neighbor in sorted(edges.get(node, ())):
            if neighbor not in index:
                strongconnect(neighbor)
                lowlink[node] = min(lowlink[node], lowlink[neighbor])
            elif neighbor in on_stack:
                lowlink[node] = min(lowlink[node], index[neighbor])
        if lowlink[node] == index[node]:
            component = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            if len(component) > 1:
                cycles.append(sorted(component))

    for node in sorted(edges):
        if node not in index:
            strongconnect(node)
    return sorted(cycles)


def collector_host_capture_table_sites(root, loaded, *, workspace_bindings=False):
    """Only outbox::repository and its children issue SQL against the shared capture tables."""
    for path, code, module in loaded:
        # The file body already contains inline modules. Unit-test-only fault injection was stripped by the loader.
        if module.offset or (not workspace_bindings and module.name[:2] == ("outbox", "repository")):
            continue
        for offset, sql in rust_string_literals(without_doc_attributes(code)):
            sql = sql.replace(r'\n', '\n').replace(r'\r', '\r').replace(r'\t', '\t').replace(r'\"', '"')
            sql = re.sub(r"/\*.*?\*/|--[^\n]*|'(?:''|[^'])*'", lambda match: (
                match[0] if match[0][1:-1].lower() in COLLECTOR_CAPTURE_TABLES else " "
            ), sql, flags=re.S)
            if not re.search(r"\b(?:SELECT|INSERT|REPLACE|DELETE|UPDATE|CREATE|DROP|ALTER|REFERENCES)\b"
                             r"|^\s*(?:FROM|JOIN|LEFT JOIN)\b", sql, re.I):
                continue
            sql = re.sub(r"""["'`\[\]]""", "", sql)
            for match in COLLECTOR_TABLE_REFERENCE.finditer(sql):
                yield location(path.resolve().relative_to(root.resolve()), code, offset,
                               f"{match[1].lower()} belongs to outbox::repository")


def collector_host_ceilings(root, rust):
    for scope, bindings in (("culprit-collector-host", False), ("culprit-workspace::collector", True)):
        loaded = _load_collector_host_modules(_collector_root(root, bindings))
        edges = collector_host_module_edges(root, rust, loaded, workspace_bindings=bindings)
        yield "module cycle", scope, COLLECTOR_HOST_MODULE_CYCLE_CEILING, _collector_cycle_sites(edges)
        yield "capture table outside repository", scope, 0, list(
            collector_host_capture_table_sites(root, loaded, workspace_bindings=bindings)
        )


def _collector_cycle_sites(edges):
    sites = []
    for component in strongly_connected_cycles(edges):
        members = set(component)
        witnesses = [
            edges[source][target]
            for source in component
            for target in sorted(edges.get(source, ()))
            if target in members
        ]
        sites.append(f"{' <-> '.join(component)} ({'; '.join(witnesses)})")
    return sites


def adapter_glob_ceilings(root):
    for area in ADAPTER_GLOB_AREAS:
        directory = root / "crates" / area
        globs = []
        if directory.is_dir():
            for path in sorted(directory.rglob("*.rs")):
                syntax = mask_tokens(path.read_text(), literals=True)
                for declaration in USE.finditer(syntax):
                    end = syntax.find(";", declaration.end())
                    if end < 0:
                        continue
                    tree = syntax[declaration.end():end]
                    if "*" not in tree:
                        continue
                    for parts, _ in import_paths(tree):
                        if parts[-1] != "*":
                            continue
                        globs.append(location(path.relative_to(root), syntax, declaration.start(), "::".join(parts)))
        yield "glob import", f"crates/{area}", ADAPTER_GLOB_CEILING, globs


def core_namespace_ceilings(root):
    public_globs = []
    parent_globs = []
    for path in sorted((root / "crates/culprit-core/src").rglob("*.rs")):
        syntax = mask_tokens(path.read_text(), literals=True)
        for declaration in USE.finditer(syntax):
            end = syntax.find(";", declaration.end())
            if end < 0:
                continue
            tree = syntax[declaration.end():end]
            if "*" not in tree:
                continue
            for parts, _ in import_paths(tree):
                if parts[-1] != "*":
                    continue
                site = location(path.relative_to(root), syntax, declaration.start(), "::".join(parts))
                if declaration[1]:
                    public_globs.append(site)
                if parts[:-1] and all(part == "super" for part in parts[:-1]):
                    parent_globs.append(site)
    yield "glob re-export", "culprit-core", CORE_PUBLIC_GLOB_CEILING, public_globs
    yield "parent glob import", "culprit-core", CORE_PARENT_GLOB_CEILING, parent_globs


def _redaction_stamp_constructors(syntax):
    """Include renamed imports of the model receipt, including nested use groups."""
    names = {"RedactionStamps"}
    for decl in USE.finditer(syntax):
        end = syntax.find(";", decl.end())
        if end >= 0:
            names.update(alias for parts, alias in import_paths(syntax[decl.end():end])
                         if parts[-1] == "RedactionStamps")
    for call in re.finditer(r"\b(\w+)\s*::\s*from_entries\b", syntax):
        if call[1] in names:
            yield call.start()
    for call in re.finditer(r"(?:\.|::)\s*extend_derived\b", syntax):
        yield call.start()


def redaction_producer_sites(root, rust):
    """Only Workspace ingress issues stamps. Projectors consume the issued labels."""
    workspace = Path("crates/culprit-workspace/src")
    for path in workspace_production_rust_paths(root, rust):
        rel = path.relative_to(root)
        if rel == workspace / "redaction_ingress.rs":
            continue
        code = rust.read(path).code
        projection = ("redact" in rel.parts or rel.stem in {"redact", "redaction_token", "file_identity"}
                      or rel == workspace / "presentation/mask.rs")
        # Native evidence admission uses the shared model digest to validate
        # custody receipts. Neither Knowledge nor Protocol owns a hash primitive.
        native = ("knowledge" in rel.parts or "culprit-protocol" in rel.parts)
        if not projection and not any(word in code for word in (
            "redact", "RedactionIngress", "from_entries", "extend_derived", "stamp_kind", "concat", r"\x", r"\u{",
        )) and not (native and any(word in code for word in ("Sha256", "sha2", "Hmac", "hmac", "DefaultHasher"))):
            continue
        code = without_doc_attributes(code)
        syntax = mask_tokens(code, literals=True)
        for offset, literal in rust_string_literals(code):
            if literal == "redacted-" and rel == Path("crates/culprit-model/src/redaction_token.rs"):
                continue  # The model validates the public wire prefix.
            if literal.startswith(("culprit:redaction:", "workspace-redaction:", "redacted-")):
                yield location(rel, code, offset, "redaction token domain belongs to Workspace ingress")
        for offset in _redaction_stamp_constructors(syntax):
            yield location(rel, code, offset, "only Workspace ingress can issue redaction stamps")
        if not rel.is_relative_to(workspace):
            for match in re.finditer(r"\b(?:RedactionIngress|redaction_ingress|stamp_kind)\b", syntax):
                yield location(rel, code, match.start(), "the redaction key stays in Workspace")
        if projection or native:
            for match in re.finditer(r"\b(?:Sha256|sha2|Hmac|hmac|DefaultHasher)\b|\bsha256\s*\(", syntax):
                yield location(rel, code, match.start(), "redaction must consume stamps without hashing labels")
        if projection:
            for match in re.finditer(r"\bdigest\s*(?:\(|as\b)", syntax):
                yield location(rel, code, match.start(), "redaction must consume stamps without hashing labels")


def architecture_ceilings(root, rust=None):
    rust = rust or RustSources(root)
    crates = root / "crates"
    if rust.strict:
        for directory in sorted(ENGINE_REFERENCE_CEILINGS.keys() | CHECK_ID_CEILINGS.keys() | {"culprit-core/src"}):
            if not any(rust.under(crates / directory)):
                raise RuntimeError(f"no production Rust sources in required ceiling scope crates/{directory}")
        if not (root / "Cargo.toml").is_file():
            raise RuntimeError("missing workspace Cargo.toml")
        if not (crates / "culprit-cli/Cargo.toml").is_file():
            raise RuntimeError("missing ceiling input crates/culprit-cli/Cargo.toml")
    yield "check-ID string switch forbidden", "culprit-checks/src/{refine,views}", REFINE_VIEW_SWITCH_CEILING, list(legacy_switch_sites(root, rust))
    yield from check_id_ceilings(root, rust)
    # A new authentication crate starts with a zero allowance.
    scopes = {path.parent.relative_to(crates).as_posix(): 0 for path in (crates / "authentication").glob("*/Cargo.toml")}
    for scope, ceiling in sorted((scopes | ENGINE_REFERENCE_CEILINGS).items()):
        yield "Engine:: reference", scope, ceiling, list(engine_reference_sites(root, crates / scope, rust))
    projector = crates / "culprit-plans/src/insights/catalog/snapshot.rs"
    if projector.is_file():
        body = rust.read(projector).code
        sites = [location(projector.relative_to(root), body, match.start(), match[0])
                 for match in ENGINE_NAME.finditer(without_doc_attributes(body))]
        yield "engine name", projector.relative_to(root).as_posix(), 0, sites
    for package in FOUNDATION_LAYERS:
        scope, owner = (MSSQL_KNOWLEDGE_SCOPE, "mssql") if package == "culprit-mssql" else (package, None)
        sites = foundation_engine_sites(root, crates / scope, rust, owner=owner)
        yield "engine name", scope, 0, list(sites)
    if (crates / "culprit-core/src/analysis").is_dir():
        scope = "culprit-checks/src"
        yield "engine name", scope, 0, list(foundation_engine_sites(root, crates / scope, rust))
        for knowledge in sorted((crates / "engines").glob("*/knowledge/src")):
            scope = knowledge.relative_to(crates).as_posix()
            owner = knowledge.parent.parent.name
            yield "foreign engine name", scope, 0, list(foundation_engine_sites(root, knowledge, rust, owner=owner))
    yield from core_namespace_ceilings(root)
    yield from adapter_glob_ceilings(root)
    yield from collector_host_ceilings(root, rust)
    yield "redaction outside ingress", "workspace", 0, list(redaction_producer_sites(root, rust))
    yield "raw process spawn", "workspace", RAW_PROCESS_SPAWN_CEILING, raw_process_spawn_sites(root, rust)
    yield "core-cut bridge", "workspace", CORE_CUT_BRIDGE_CEILING, core_cut_bridge_sites(root)
    yield from core_model_ceilings(root, rust)
    yield "direct concrete store", "culprit-cli", CLI_DIRECT_STORE_CEILING, cli_store_sites(root)
    yield from secret_access_ceilings(root, rust, location)


def verify_ceilings(root, report=False, rust=None):
    errors = []
    for rule, scope, ceiling, sites in architecture_ceilings(root, rust):
        summary = f"{scope}: {len(sites)} {rule} (ratchet ceiling {ceiling})"
        if report:
            print(summary)
            for site in sites:
                print(f"  {site}")
        elif rust and rust.strict and rule == "engine-named spec result variant":
            print(summary)
        if len(sites) > ceiling:
            errors.append(summary if report else summary + "\n  " + "\n  ".join(sites))
            if rule in ACCESS_METHODS and GRAPH_LIMIT not in errors:
                errors.append(GRAPH_LIMIT)
    if errors:
        raise RuntimeError("\n".join(errors))


DEMO_MODULE = re.compile(r"""\b(?:from|import(?:\s*\()?)\s*["'`](?:[^"'`\n]*/)?demo-api(?:\.[cm]?[jt]sx?)?(?:[?#][^"'`\n]*)?["'`]""")


def verify_archive_demo_boundary(path, root):
    # A literal can carry the export name or call. Put prose examples in comments.
    source = TypeScriptSource(path.read_text())
    code = source.without_comments
    match = re.search("demoApi", code) or DEMO_MODULE.search(code)
    if match:
        raise RuntimeError(location(path.relative_to(root), source.text, match.start(), "must fail closed and cannot delegate to demoApi"))
    # Preserve the original guard even if removing a block comment joins two pieces of the name.
    original = re.sub(r"/\*.*?\*/", "", source.text, flags=re.S)
    if any("demoApi" in line.split("//", 1)[0] for line in original.splitlines()):
        raise RuntimeError(f"{path.relative_to(root)} must fail closed and cannot delegate to demoApi")


UI_SOURCE_LITERAL = re.compile(r"""(["'`])(?:%s)\1""" % alternatives(name.strip('"') for name in FORBIDDEN_SOURCE_LITERALS))


SOURCE_DESCRIPTOR_LITERAL = re.compile(r"\bSource\s*\{\s*(?:name|reads|delivers)\s*[:,}]")


def verify_declared_source_descriptors(root, rust):
    """Built-in scan coverage takes its Source descriptors from the provider's source list.

    A reader that builds a descriptor of its own can record an outcome under an id no list declares.
    Reads every non-test Rust file of each provider crate with comments removed and literals visible.
    It cannot see a descriptor built by a macro or a function, or one built outside an engine provider.
    """
    for provider in sorted(root.glob("crates/engines/*/provider")):
        src = provider / "src"
        for path in legacy_rust_files(src):
            if path != src / "sources.rs" and SOURCE_DESCRIPTOR_LITERAL.search(rust_line_source(rust, path)):
                raise RuntimeError(f"ad hoc Source descriptor in {path.relative_to(root)}; use a declared source")


CLICKHOUSE_SQL = re.compile(
    r"^(?:\s|/\*.*?\*/|--[^\n]*\n)*(?:SELECT|WITH|SHOW|EXISTS|DESCRIBE|EXPLAIN)\s"
    r"|\b(?:FROM|JOIN)\s+system\.",
    re.IGNORECASE | re.DOTALL,
)


CLICKHOUSE_READ_POLICY = re.compile(
    r"\b(?:SnapshotBase(?:Fields)?|Coverage|StateSourceCoverage|ClickHouseObservation|IDENTITY_READS"
    r"|scan_health_reads|query_rows|decode_response|decode_row|QueryFamilies)\b"
    r"|\.\s*(?:rows|capture_health)\s*(?:\(|::)"
)


def verify_clickhouse_read_ownership(root, rust):
    """Keep SQL in the declaring owner and source selection out of the selected-capture host."""
    provider = root / driver_safety_inputs.provider("clickhouse")
    if (provider / "src/lib.rs").is_file():
        for path, code in rust.under(provider):
            if match := CLICKHOUSE_READ_POLICY.search(mask_tokens(code, literals=True)):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "ClickHouse read selection and decoding belong to Knowledge"))
            for literal in RUST_TOKENS.finditer(code):
                if not literal[0].startswith(('"', "r")):
                    continue
                value = rust_ascii_string(literal[0])
                if CLICKHOUSE_SQL.search(value) or value.endswith(".sql"):
                    raise RuntimeError(location(path.relative_to(root), code, literal.start(),
                                                "ClickHouse read SQL belongs to its Knowledge declaration"))
    verify_registered_capture_host(root, rust, "ClickHouse", r"click_?house")


def verify_registered_capture_host(root, rust, engine, spelling):
    route = root / "crates/culprit-workspace/src/native_capture.rs"
    if route.is_file():
        code = rust.read(route).code
        # Build feature selection can name the warehouse destination. It says nothing about a native read.
        syntax = mask_tokens(code, literals=True)
        conditions = [(attr.start(), after_balanced(syntax, attr.end(), BRACKETS, "["))
                      for attr in ATTR.finditer(syntax) if re.match(r"\s*cfg\s*\(", syntax[attr.end():])]
        if match := re.search(spelling, blank_ranges(code, conditions), re.IGNORECASE):
            raise RuntimeError(location(route.relative_to(root), code, match.start(),
                                        f"{engine} capture selection belongs to the registered read"))


SQLITE_READ = re.compile(
    r"^(?:\s|/\*.*?\*/|--[^\n]*\n)*(?:SELECT|WITH|EXPLAIN|PRAGMA)\s",
    re.IGNORECASE | re.DOTALL,
)
SQLITE_SESSION_SETUP = {"/* culprit */ PRAGMA query_only=1", "/* culprit */ PRAGMA trusted_schema=OFF"}


def verify_sqlite_read_ownership(root, rust):
    provider = root / "crates/engines/sqlite/provider"
    if (provider / "src/lib.rs").is_file():
        for path, code in rust.under(provider):
            relative = path.relative_to(root)
            syntax = mask_tokens(code, literals=True)
            if match := re.search(r"\bSnapshotDraft\b|\bSnapshotAcquisition\s*::\s*from_snapshot\b", syntax):
                raise RuntimeError(location(relative, code, match.start(),
                                            "SQLite scan must return its declared acquisition"))
            for literal in RUST_TOKENS.finditer(code):
                if not literal[0].startswith(('"', "r")):
                    continue
                value = rust_ascii_string(literal[0])
                if value.endswith(".sql") or SQLITE_READ.search(value):
                    if path == provider / "src/read.rs" and value in SQLITE_SESSION_SETUP:
                        continue
                    raise RuntimeError(location(relative, code, literal.start(),
                                                "SQLite read SQL belongs to its Knowledge declaration"))
    verify_registered_capture_host(root, rust, "SQLite", r"sqlite")

    projector = root / "crates/culprit-core/src/retained_synthesis/collected_evidence/catalogs/projection.rs"
    if projector.is_file():
        source = rust.read(projector).code
        syntax = mask_tokens(source, literals=True)
        binding = re.search(r"\bfn\s+project_sqlite_catalog\b[^{]*\{", syntax)
        if binding:
            end = after_balanced(syntax, binding.end(), BRACES, "{")
            for literal in RUST_TOKENS.finditer(source, binding.end(), end):
                if literal[0].startswith(('"', 'r"')) or re.match(r'r#+"', literal[0]):
                    raise RuntimeError(location(projector.relative_to(root), source, literal.start(),
                                                "SQLite retained catalog interpretation belongs to Knowledge"))



def verify_mssql_scan_ownership(root, rust):
    provider = root / "crates/engines/mssql/provider"
    if not (provider / "src/lib.rs").is_file():
        return
    for path, code in rust.under(provider):
        syntax = mask_tokens(code, literals=True)
        if match := re.search(r"\b(?:SnapshotDraft|PopulationSnapshots|from_snapshot|into_draft|checked_pair)\b",
                              syntax):
            raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                        "SQL Server scan must return its paired acquisition"))


def verify_family_scan_ownership(root, rust):
    for engine, label in (("postgres", "PostgreSQL"), ("yugabyte", "YugabyteDB")):
        provider = root / "crates/engines" / engine / "provider"
        if not (provider / "src/lib.rs").is_file():
            continue
        for path, code in rust.under(provider):
            syntax = mask_tokens(code, literals=True)
            if match := re.search(r"\bSnapshotDraft\b|\bSnapshotAcquisition\s*::\s*from_snapshot\b", syntax):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            f"{label} scan must return its declared acquisition"))
            if path.name in {"catalog.rs", "indexes.rs", "relations.rs", "schema.rs"}:
                if match := re.search(r"\b(?:yb_table_properties|pg_total_relation_size|pg_get_indexdef)\s*\(", code):
                    raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                                f"{label} catalog SQL belongs to its Knowledge declaration"))

            if label == "PostgreSQL" and path.name in {"operations.rs", "sequences.rs"}:
                if match := re.search(r"\bFROM\s+(?:pg_sequences|pg_stat_subscription_stats|pg_stat_database_conflicts)\b",
                                      code):
                    raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                                "PostgreSQL counter SQL belongs to its Knowledge declaration"))

def verify_mysql_native_ownership(root, rust):
    core = root / "crates/culprit-core/src"
    declarations = re.compile(
        r"\b(?:struct|enum)\s+(?:MysqlFact|MysqlCurrentRequestWorkObservation|MetadataLockContextDescription|"
        r"MysqlMetadataLock(?:Availability|Origin|Point|Resource|Ticket)|MysqlMetadataTransactionEvent|"
        r"MysqlSessionContext|MysqlStatusReading|MysqlConnectionRefusalInterval|MysqlEventsMetadata|"
        r"MysqlEventsSnapshot|MysqlDigestReading|MysqlDigestRegression|MysqlQuestion|MysqlPrerequisite|"
        r"MysqlAnswer|MetadataLockContextAnswer|MysqlDataset|MariadbThreadGroup|MysqlPurgedGtids|"
        r"ReplicationMember(?:Reading|Identity|Interval|Counters|Condition)|"
        r"(?:Galera|GroupReplication)(?:Report|Origin))\b"
    )
    catalog_projections = re.compile(r"\bfn\s+(?:apply_(?:mysql_)?mixed_collations|(?:mysql_)?delete_rule|(?:mysql_)?index_key_part)\s*\(")
    if (core / "lib.rs").is_file():
        for path, code in rust.under(core):
            masked = mask_tokens(code, literals=True)
            if match := declarations.search(masked):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "MySQL native fact declaration belongs to Knowledge"))
            if path.name == "catalog_projection.rs" and (match := catalog_projections.search(masked)):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "MySQL native catalog projection belongs to Knowledge"))
    channel_incidents = core / "telemetry/diagnostics/originals/provider/replication.rs"
    if channel_incidents.is_file():
        code = rust.read(channel_incidents).code
        if match := re.search(r"\bfn\s+(?:channel_gauge|stopped_thread)\s*\(", mask_tokens(code, literals=True)):
            raise RuntimeError(location(channel_incidents.relative_to(root), code, match.start(),
                                        "MySQL receiver verdict belongs to Knowledge"))
    mysql_settings = core / "telemetry/settings/mysql.rs"
    if mysql_settings.is_file():
        code = rust.read(mysql_settings).code
        if match := re.search(r"\b(?:global_variables|setting_names|numeric_triplet)\s*\(", mask_tokens(code, literals=True)):
            raise RuntimeError(location(mysql_settings.relative_to(root), code, match.start(),
                                        "MySQL settings projection belongs to Knowledge"))
    for name in ("galera", "group_replication"):
        for directory in ("analysis/views/mysql", "analysis/pipeline/mysql"):
            path = core / directory / f"{name}.rs"
            if path.is_file():
                code = rust.read(path).code
                if match := re.search(rf'"view\.{name}\.', code):
                    raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                                "MySQL native replication report interpretation belongs to Knowledge"))
    history_bindings = {
        "telemetry/counter_history/mysql/mysql_admission.rs": re.compile(
            r'"(?:counter_member|Connection_errors_max_connections|Uptime_since_flush_status)"'
        ),
        "telemetry/counter_history/mysql/mysql_digest.rs": re.compile(
            r'"(?:first_seen_us|mysql\.rows-examined)"'
        ),
    }
    for relative, pattern in history_bindings.items():
        path = core / relative
        if path.is_file():
            code = rust.read(path).code
            if match := pattern.search(code):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "MySQL native history interpretation belongs to Knowledge"))
    provider = root / "crates/engines/mysql/provider/src"
    if (provider / "lib.rs").is_file():
        for path, code in rust.under(provider):
            if match := re.search(r"\b(?:SnapshotDraft|from_snapshot)\b", mask_tokens(code, literals=True)):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "MySQL scan must return its declared acquisition"))
            if match := re.search(r"FROM performance_schema\.events_stages_current|"
                                  r"OCTET_LENGTH\(e\.SQL_TEXT\) <= \?|"
                                  r"JOIN performance_schema\.events_transactions_current tx ON tx\.THREAD_ID=m\.OWNER_THREAD_ID|"
                                  r"FROM information_schema\.THREAD_POOL_GROUPS WHERE GROUP_ID", code):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "MySQL native read SQL belongs to Knowledge"))


def verify_family_fact_ownership(root, rust):
    core = root / "crates/culprit-core/src"
    declarations = re.compile(
        r"\b(?:struct|enum)\s+(?:PostgresFact|YugabyteFact|PostgresQuestion|PostgresDataset|"
        r"PostgresSettingsRead|TimescaleJobsSnapshot|MaintenanceProgressSnapshot|PostgresTransactionMetadata|"
        r"PostgresReadableSecondaryRecoveryPoint)\b"
    )
    if (core / "lib.rs").is_file():
        for path, code in rust.under(core):
            if match := declarations.search(mask_tokens(code, literals=True)):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "native family fact declaration belongs to Knowledge"))
    postgres = root / "crates/engines/postgres/provider/src"
    if (postgres / "lib.rs").is_file():
        recovery_query = re.compile(r"\b(?:recovery_reader|startup) AS MATERIALIZED\b")
        for path, code in rust.under(postgres):
            if match := recovery_query.search(code):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "PostgreSQL recovery SQL belongs to Knowledge"))


def verify_family_catalog_wire_binding(root, rust):
    bindings = {
        "crates/culprit-pgwire-host/src": {"catalog.rs"},
        "crates/engines/postgres/provider/src": {"catalog.rs", "signals.rs", "telemetry/mod.rs"},
        "crates/engines/yugabyte/provider/src": {"catalog.rs", "native/schema.rs", "telemetry.rs"},
    }
    native_read = re.compile(r'"(?:native_values|has_definition)"|\bpg_catalog\.row_security_active\(')
    for directory, files in bindings.items():
        directory = root / directory
        if not (directory / "lib.rs").is_file():
            continue
        for path, code in rust.under(directory):
            if path.relative_to(directory).as_posix() in files and (match := native_read.search(code)):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "family catalog read and decoding belong to Knowledge"))


def verify_family_read_ownership(root, rust):
    # These are native query shapes, not transport or source-registration names.
    templates = re.compile(
        r"name\s*=\s*ANY\(\$1::text\[\]\)|"
        r"SELECT\s+a\.pid::text\s+AS\s+pid,\s*CASE\s+WHEN\s+pg_catalog\.octet_length\(a\.query\)|"
        r"CASE\s+WHEN\s+pg_catalog\.octet_length\(s\.query\)|"
        r"to_jsonb\(a\)::text\s+AS\s+sample\s+FROM|"
        r"row_number\(\)\s+OVER\s*\(ORDER BY total_ms DESC\)|"
        r"CASE\s+WHEN\s+count\(\*\)=1\s+THEN\s+min\(userid\)", re.IGNORECASE,
    )
    for crate in ("culprit-pgwire-host", "engines/postgres/provider", "engines/yugabyte/provider"):
        directory = root / "crates" / crate / "src"
        if not (directory / "lib.rs").is_file():
            continue
        for path, code in rust.under(directory):
            if match := templates.search(code):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            "family native statement belongs to Knowledge"))


LOCATE_ERROR = re.compile(r"\blocate_error\s*!\s*([({\[])")
LOCATOR_MACRO = re.compile(r"\bmacro_rules!\s+locate_error\s*\{")
LOCATOR_CTOR = re.compile(r"\b__new_code_rule_locator\b")
LOCATOR_ERROR = Path("crates/culprit-model/src/error.rs")
LOCATOR_SOURCE = LOCATOR_ERROR.with_suffix("") / "locator.rs"
TOKEN_GROUP_END = {"(": PARENTHESES, "{": BRACES, "[": BRACKETS}


RUST_EXPR_DELIMITERS = re.compile(r"::\s*<|->|[<>,({\[]")
PATH_SEPARATOR = re.compile(r"\s*::")
RUST_INCLUDE = re.compile(r"\binclude\s*!\s*([({\[])")
INCLUDE_ALIAS = re.compile(r"\binclude\s+as\b")
RUST_SOURCE_INCLUDES = {
    # Model compiles its local storage diagnostic wire data alongside its catalogs.
    ("crates/culprit-model/src/error/classification.rs", 'concat!(env!("OUT_DIR"), "/storage_wire.rs")'),
    # Model's build script generates the embedded language catalogs.
    ("crates/culprit-model/src/i18n/mod.rs", 'concat!(env!("OUT_DIR"), "/catalogs.rs")'),
    ("crates/culprit-model/src/i18n/mod.rs", 'concat!(env!("OUT_DIR"), "/catalog_policy.rs")'),
    # The plan decoder shares a hand-maintained integer expression with the WASM builder.
    ("crates/culprit-model/src/plan/mod.rs", '"decode_stack_mib.txt"'),
}


def qualified_path_end(syntax, start, end):
    """Recognize `<T as Trait<A, B>>::member` without treating a lone comparison as a type."""
    depth, skip = 1, start
    for token in RUST_EXPR_DELIMITERS.finditer(syntax, start, end):
        if token.start() < skip:
            continue
        kind = token[0]
        if kind in TOKEN_GROUP_END:
            skip = after_balanced(syntax, token.end(), TOKEN_GROUP_END[kind], kind)
        elif kind == "<" or kind.startswith("::"):
            depth += 1
        elif kind == ">":
            depth -= 1
            if not depth:
                return token.end() if PATH_SEPARATOR.match(syntax, token.end(), end) else start
    return start


def locator_arguments(syntax, start, end):
    """Split expressions at commas outside token groups, turbofish and qualified paths."""
    argument, generic_depth, skip = start, 0, start
    for token in RUST_EXPR_DELIMITERS.finditer(syntax, start, end):
        at = token.start()
        if at < skip:
            continue
        kind = token[0]
        if kind in TOKEN_GROUP_END:
            skip = after_balanced(syntax, token.end(), TOKEN_GROUP_END[kind], kind)
        elif kind.startswith("::") or kind == "<" and generic_depth:
            generic_depth += 1
        elif kind == "<":
            skip = qualified_path_end(syntax, token.end(), end)
        elif kind == ">" and generic_depth:
            generic_depth -= 1
        elif kind == "," and not generic_depth:
            yield argument, at
            argument = token.end()
    yield argument, end


# Dynamic readers are shared with native code. These reviewed sinks select
# already-marked keys or render a Message built from them. New dynamic readers
# need a key-origin review. Rust, rather than this scan, checks literal keys.
BROWSER_CATALOG_PATH = re.compile(
    r"\b(?:r#)?(i18n|Message)\s*::\s*(?:r#)?(t|catalog|Catalog)\b(?!\s*!)"
)
BROWSER_CATALOG_INTERNAL = re.compile(r"\b(super|Self)\s*::\s*(t|catalog|Catalog)\b(?!\s*!)")
CHECKED_KEY = re.compile(r'(?:(?:\$crate|crate|culprit_model|culprit_core)\s*::\s*)?(?:catalog_)?key!\(\s*(?:"[^"\\]*"|\$key)\s*\)')


def browser_catalog_accesses(code, *, recorded=False):
    syntax = mask_tokens(code, literals=True)
    for use in USE.finditer(syntax):
        end = syntax.index(";", use.end())
        for path, binding in import_paths(syntax[use.end():end]):
            path = tuple(part.removeprefix("r#") for part in path)
            binding = binding.removeprefix("r#")
            if (("i18n" in path and path[-1] in {"t", "*"})
                    or ("Message" in path and path[-1] in {"catalog", "Catalog", "*"})
                    or (path[-1] in {"i18n", "Message"} and path[-1] != binding)):
                yield "import " + "::".join(path)
    readers = list(BROWSER_CATALOG_PATH.finditer(syntax))
    if recorded:
        readers.extend(BROWSER_CATALOG_INTERNAL.finditer(syntax))
    for match in readers:
        path, method = match.groups()
        if method not in {"i18n": ("t",), "super": ("t",), "Message": ("catalog", "Catalog"),
                          "Self": ("catalog", "Catalog")}[path]:
            continue
        tail = re.match(r"\s*\(", syntax[match.end():])
        argument = ""
        if tail:
            start = match.end() + tail.end()
            end = after_balanced(syntax, start, PARENTHESES, "(") - 1
            left, right = next(locator_arguments(syntax, start, end))
            argument = code[left:right].strip()
            if CHECKED_KEY.fullmatch(argument):
                continue
        yield f"{path}::{method}" + (f"({''.join(argument.split())})" if tail else "")


def verify_browser_catalog_sources(root=ROOT):
    for directory in browser_catalog_source_dirs(root, BUILTIN_MANIFEST):
        for path in legacy_rust_files(directory):
            relative = path.relative_to(root).as_posix()
            accesses = Counter(browser_catalog_accesses(
                production_source(path.read_text()), recorded=relative == "crates/culprit-model/src/i18n/recorded.rs"
            ))
            if extra := accesses - Counter(BROWSER_CATALOG_RAW.get(relative, ())):
                raise RuntimeError(f"{relative}: unchecked browser catalog access {sorted(extra.elements())}; use a literal key")


def browser_cfg_value(predicate):
    if re.fullmatch(r'feature\s*=\s*"native-profile"', predicate):
        return False
    if predicate == "culprit_browser_catalog":
        return True
    return None


def without_native_browser_items(code):
    syntax = mask_tokens(code, literals=True)
    ranges = []
    for attr in ATTR.finditer(syntax):
        if ranges and attr.start() < ranges[-1][1]:
            continue
        end = after_balanced(syntax, attr.end(), BRACKETS, "[")
        cfg = re.fullmatch(r"\s*cfg\s*\((.*)\)\s*", code[attr.end():end - 1], re.S)
        if not cfg or cfg_without_tests(cfg[1], resolve=browser_cfg_value) is not False:
            continue
        while other := FOLLOWING_ATTRIBUTE.match(syntax, end):
            end = after_balanced(syntax, other.end(), BRACKETS, "[")
        ranges.append((attr.start(), item_end(syntax, end)))
    return blank_ranges(code, ranges)


def named_browser_catalog_keys(root, paths=None):
    inputs = BrowserInputs(root)
    english = set(json.loads(inputs.path("viewer", "english").read_text())) - {"_meta"}
    for relative in sorted(compiled_browser_inputs(root) if paths is None else paths):
        if not relative.endswith(".rs"):
            continue
        code = mask_tokens((root / relative).read_text())
        active = without_native_browser_items(production_source(code))
        literals = {rust_ascii_string(match[0]) for match in RUST_TOKENS.finditer(active)
                    if match[0].startswith(('"', "r"))}
        # Catalog macros and bare lookups follow the same production boundary.
        # An inline test or a native-only item cannot retain a browser message.
        yield relative, literals & english


def verify_named_browser_catalog_keys(root=ROOT, paths=None):
    manifest = set(BrowserInputs(root).path("wasm", "catalog_keys").read_text().splitlines())
    referenced = set()
    for relative, literals in named_browser_catalog_keys(root, paths):
        if missing := literals - manifest:
            raise RuntimeError(f"{relative}: named English keys missing from browser catalog: {', '.join(sorted(missing))}")
        referenced.update(literals)
    if stale := manifest - referenced:
        raise RuntimeError(f"browser catalog keys with no reference in compiler inputs: {', '.join(sorted(stale))}")


def boundary_source_files(root):
    # Test and build targets can also call the hidden constructor or include new source.
    for directory in ("crates", "tests", "app/src-tauri"):
        base = root / directory
        for path in sorted(base.rglob("*.rs")):
            if "target" not in path.relative_to(base).parts:
                yield path


def verify_rust_source_includes(root):
    remaining = set(RUST_SOURCE_INCLUDES)
    for path in boundary_source_files(root):
        body = path.read_text()
        if "include" not in body:
            continue
        body = mask_tokens(body)
        syntax = mask_tokens(body, literals=True)
        rel = path.relative_to(root)
        if alias := INCLUDE_ALIAS.search(syntax):
            site = location(rel, body, alias.start(), "include alias")
            raise RuntimeError(f"Rust source include alias forbidden at {site}")
        for call in RUST_INCLUDE.finditer(syntax):
            end = after_balanced(syntax, call.end(), TOKEN_GROUP_END[call[1]], call[1])
            key = (rel.as_posix(), body[call.end():end - 1].strip())
            if key not in remaining:
                site = location(rel, body, call.start(), "include!")
                raise RuntimeError(f"new Rust source include forbidden at {site}")
            remaining.remove(key)


def explicit_error_locators(rel, body, syntax):
    for call in LOCATE_ERROR.finditer(syntax):
        end = after_balanced(syntax, call.end(), TOKEN_GROUP_END[call[1]], call[1])
        args = [(left, right) for left, right in locator_arguments(syntax, call.end(), end - 1)
                if body[left:right].strip()]
        if len(args) > 1:
            left, right = args[1]
            literal = body[left:right].strip()
            if not (literal.startswith(('"', 'r')) and RUST_TOKENS.fullmatch(literal)):
                site = location(rel, body, left, "locate_error!")
                raise RuntimeError(f"nonliteral error locator forbidden at {site}; use a string literal")
            yield literal, left


def verify_unique_production_error_locators(root, rust):
    # Load production targets and their external modules. The source walk keeps possible
    # feature branches and masks test-only items without shifting source line numbers.
    for crate in sorted({manifest.parent for manifest in (root / "crates").rglob("Cargo.toml")}):
        rust.load_crate(crate)
    app = root / "app/src-tauri"
    if (app / "Cargo.toml").is_file() or (app / "src").is_dir():
        rust.load_crate(app)

    seen = {}
    for path in sorted(rust.modules):
        body = rust.read(path).code
        if "locate_error" not in body:
            continue
        rel = path.relative_to(root)
        for literal, offset in explicit_error_locators(rel, body, mask_tokens(body, literals=True)):
            name = rust_ascii_string(literal)
            site = location(rel, body, offset, "locate_error!")
            if name in seen:
                raise RuntimeError(f"duplicate production error locator {name!r} at {site}; first used at {seen[name]}")
            seen[name] = site


def verify_named_rule_constructor(root):
    source = root / LOCATOR_SOURCE
    if not source.is_file():
        return
    syntax = mask_tokens(mask_tokens(source.read_text()), literals=True)
    if not re.search(r"\bpub\s+struct\s+NamedRule\s*\(\s*Cow\s*<", syntax):
        raise RuntimeError("NamedRule must have a private payload in the locator module")


def verify_error_locators(root, *, rust=None):
    verify_named_rule_constructor(root)
    for path in boundary_source_files(root):
        body = path.read_text()
        if "locate_error" not in body and "__new_code_rule_locator" not in body:
            continue
        body = mask_tokens(body)
        rel = path.relative_to(root)
        syntax = mask_tokens(body, literals=True)
        macro = LOCATOR_MACRO.search(syntax) if rel == LOCATOR_ERROR else None
        macro_end = after_balanced(syntax, macro.end(), BRACES, "{") if macro else 0
        for constructor in LOCATOR_CTOR.finditer(syntax):
            if macro and macro.end() <= constructor.start() < macro_end:
                continue
            if rel == LOCATOR_SOURCE and re.search(r"\bfn\s*$", syntax[:constructor.start()]):
                continue
            site = location(rel, body, constructor.start(), constructor[0])
            raise RuntimeError(f"locator constructor is reserved for locate_error! at {site}")
        for _ in explicit_error_locators(rel, body, syntax):
            pass
    verify_unique_production_error_locators(root, rust if rust is not None else RustSources(root))



NATIVE_ERROR_SINK = re.compile(
    r"\bError\s*::\s*(?:new|invalid|internal|not_found)|"
    r"\.\s*(?:with_message|with_hint|note|partial|partial_table|recorded_message)\b|"
    r"\b(?:CollectorNote|SourceOutcome|SignInEvent\s*::\s*Failed)\s*\{"
)
NATIVE_TEXT_EXPRESSION = re.compile(
    r"\b(?:\w+\s*\.\s*)?(?:stdout|stderr|error_description)\b|"
    r"\b(?:db|server|token|native_error)\s*\.\s*(?:message|detail|hint)\b|"
    r"\b(?:reply|response)\s*\.\s*(?:body|body_mut|message|error)\b(?!\s*\.\s*label\s*\()|"
    r"\b(?:err|error|e|cause|driver_error|native_error|native)\s*\.\s*(?:to_string|as_db_error|into_source)\s*\(|"
    r"\bfull_message\s*\("
)
NATIVE_ERROR_FIELD = re.compile(r"""\b(?:take_text|get)\s*\([^;]*?"(?:error_description|error|message)"|\[\s*"(?:error_description|error|message)"\s*\]""", re.S)
NATIVE_INTERPOLATION = re.compile(r"\{\s*(?:error|err|e|cause|native_error|stderr|stdout)\s*(?:[:}])")
NATIVE_FORMAT_ARGUMENT = re.compile(r"""\bformat\s*!\s*\(\s*"[^"\n]*\{[^"\n]*"\s*,\s*&?\s*(?:err|error|e|cause|native_error)\s*[,)]""")
NATIVE_TEXT_ALIAS = re.compile(r"\blet\s+(?:mut\s+)?(\w+)\s*=\s*([^;]+);")
NATIVE_FIELD_WRITE = re.compile(r"\.\s*(?:message|hint)\s*=(?!=|>)")
NATIVE_DIRECT_STRINGIFICATION = re.compile(r"\s*\w+\s*\.\s*to_string\s*\(\s*\)\s*")
NATIVE_ERROR_MODULE = LOCATOR_ERROR.as_posix()
NATIVE_AGENT_ADMISSION = "crates/culprit-workspace/src/agent.rs"
# A declaration is included in each Core count. Other entries count call sites only.
NATIVE_DETAIL_SITES = {
    "attach_native_detail": {
        NATIVE_ERROR_MODULE: 1,
        "crates/culprit-pgwire-host/src/connect.rs": 4,
        "crates/engines/mssql/provider/src/conn.rs": 5,
        "crates/engines/mysql/provider/src/connect.rs": 4,
        "crates/engines/sqlite/provider/src/lib.rs": 1,
        "crates/engines/sqlite/provider/src/read.rs": 1,
    },
    "attach_storage_detail": {
        NATIVE_ERROR_MODULE: 2,  # Declaration and the shared OS error mapper.
        "crates/culprit-collector/src/failure.rs": 1,  # SQLite journals.
        "crates/culprit-evidence/src/delivery/object_store/bridge.rs": 1,
    },
    "native_detail_for_response": {},
    "with_native_detail": {},
    "local_operation_error_detail": {NATIVE_ERROR_MODULE: 1, "crates/culprit-cli/src/output/mod.rs": 1, "app/src-tauri/src/commands/operation_error.rs": 1},
    "mcp_operation_error": {NATIVE_ERROR_MODULE: 1, "crates/culprit-mcp/src/lib.rs": 1},
    "bind_agent_error_route": {NATIVE_ERROR_MODULE: 1, NATIVE_AGENT_ADMISSION: 1},
    "run_agent_error_route": {NATIVE_ERROR_MODULE: 1, NATIVE_AGENT_ADMISSION: 3},
}
NATIVE_DETAIL_API = re.compile(r"\b(?:" + "|".join(NATIVE_DETAIL_SITES) + r")\b")


def verify_native_detail_sites(rel, body, syntax):
    sites = {}
    for reference in NATIVE_DETAIL_API.finditer(syntax):
        name = reference[0]
        if not re.match(r"\s*(?:<[^\n(]+>)?\s*\(", syntax[reference.end():]):
            raise RuntimeError(location(rel, body, reference.start(), f"native detail function reference: {name}"))
        count = sites[name] = sites.get(name, 0) + 1
        if count > NATIVE_DETAIL_SITES[name].get(rel.as_posix(), 0):
            raise RuntimeError(location(rel, body, reference.start(), f"unexpected native detail call: {name}"))
    for name, allowed in NATIVE_DETAIL_SITES.items():
        expected = allowed.get(rel.as_posix(), 0)
        if sites.get(name, 0) != expected:
            raise RuntimeError(f"{rel}: expected {expected} native detail site(s) for {name}")


def native_sink_expression(syntax, sink):
    if sink.re is NATIVE_FIELD_WRITE:
        end = syntax.find(";", sink.end())
        return sink.end(), len(syntax) if end < 0 else end
    opening = re.match(r"\s*([({])", syntax[sink.end():]) if not sink[0].endswith("{") else None
    if not opening and not sink[0].endswith("{"):
        return None
    start = sink.end() + (opening.end() if opening else 0)
    delimiter = opening[1] if opening else "{"
    return start, after_balanced(syntax, start, TOKEN_GROUP_END[delimiter], delimiter) - 1


def has_native_error_text(body, syntax, aliases):
    if NATIVE_TEXT_EXPRESSION.search(syntax) or NATIVE_ERROR_FIELD.search(body):
        return True
    format_uses = ("format!" in body or "t!(" in body or "message!(" in body)
    literals = tuple(token[0] for token in RUST_TOKENS.finditer(body) if token[0].startswith(('"', 'r')))
    if format_uses and (any(NATIVE_INTERPOLATION.search(literal) for literal in literals)
                        or NATIVE_FORMAT_ARGUMENT.search(body)):
        return True
    return any(
        re.search(rf"\b{re.escape(alias)}\b", syntax)
        or format_uses and any(re.search(rf"\{{\s*{re.escape(alias)}\s*[:}}]", literal) for literal in literals)
        for alias in aliases
    )


def verify_native_failure_text(root, rust):
    """Ratchet explicit native-detail API identifiers and selected public diagnostic writes.

    In production provider, pgwire, and auth Rust this checks Error::{new,invalid,internal,not_found},
    .with_message/.with_hint, .note/.partial/.partial_table/.recorded_message, .message/.hint assignments,
    and CollectorNote/SourceOutcome/SignInEvent::Failed literals. It sees direct receiver.to_string()
    arguments to those constructors (any receiver name) and simple let aliases in the enclosing block.
    It recognizes stdout/stderr/error_description, db/server/token/native_error message/detail/hint,
    reply/response body/message/error, known formatting names (err/error/e/cause/native_error),
    driver_error/native stringification, full_message, literal JSON field accesses and simple aliases.
    It does not resolve types, flow across functions, destructuring, macro expansion, or dependency logging.
    The rest of the guarantee rests on the error and admission types and review.
    """
    sources = tuple(path.relative_to(root).as_posix() + "/" for path in root.glob("crates/engines/*/provider/src"))
    authentication = tuple(path.relative_to(root).as_posix() + "/"
                           for path in (root / "crates/authentication").glob("*/src"))
    adapters = (*sources, *authentication, "crates/culprit-pgwire/src/", "crates/culprit-pgwire-host/src/")
    for path in boundary_source_files(root):
        rel = path.relative_to(root)
        adapter = rel.as_posix().startswith(adapters)
        if "tests" in rel.parts or "examples" in rel.parts:
            continue
        if not adapter and not any(rel.as_posix() in sites for sites in NATIVE_DETAIL_SITES.values()):
            if not NATIVE_DETAIL_API.search(path.read_text()):
                continue
        body = rust.read(path).code
        syntax = mask_tokens(body, literals=True)
        verify_native_detail_sites(rel, body, syntax)
        if not adapter:
            continue
        for sink in (*NATIVE_ERROR_SINK.finditer(syntax), *NATIVE_FIELD_WRITE.finditer(syntax)):
            expression = native_sink_expression(syntax, sink)
            if expression is None:
                continue
            start, end = expression
            block, _ = containing_block(syntax, sink.start())
            aliases = set()
            direct_constructor = sink[0].startswith("Error")
            for binding in NATIVE_TEXT_ALIAS.finditer(syntax, block, sink.start()):
                left, right = binding.span(2)
                if (has_native_error_text(body[left:right], syntax[left:right], aliases)
                        or direct_constructor and NATIVE_DIRECT_STRINGIFICATION.fullmatch(syntax[left:right])):
                    aliases.add(binding[1])
            arguments = syntax[start:end]
            direct_string = direct_constructor and any(
                NATIVE_DIRECT_STRINGIFICATION.fullmatch(syntax[left:right])
                for left, right in locator_arguments(syntax, start, end)
            )
            if direct_string or has_native_error_text(body[start:end], arguments, aliases):
                raise RuntimeError(location(rel, body, sink.start(), "native failure text reaches a public diagnostic"))


# Source-level regression guard. Rust visibility and the external signature probes enforce capability types.
# This scans ordinary spellings in every source file, including tests, and does not resolve aliases or expand macros.
RETIRED_INPUT_TYPES = r"(?:CheckEngines|PlanInput|DiscoveryScope)"
RETIRED_ENGINE_ENTRIES = re.compile(
    rf"\b(?:for_legacy_entry|builtin_profile)\b|\b{RETIRED_INPUT_TYPES}\s*::\s*(?:Saved\b|\{{[^{{}}]*\bSaved\b[^{{}}]*\}})"
    r"|\b(?:Engine\s*::\s*ALL|EngineId\s*::\s*(?:ALL|spec))\b"
)


def verify_retired_engine_entries(root):
    for path in boundary_source_files(root):
        body = path.read_text()
        syntax = mask_tokens(body, literals=True)
        relative = path.relative_to(root)
        if use := RETIRED_ENGINE_ENTRIES.search(syntax):
            raise RuntimeError(location(relative, body, use.start(), "retired engine entry; use admitted input"))
        for declaration in re.finditer(rf"\b(enum|impl(?:\s*<[^>]*>)?)\s+{RETIRED_INPUT_TYPES}"
                                       r"(?:\s*<[^>]*>)?\s*\{", syntax):
            start = declaration.end()
            end = after_balanced(syntax, start, BRACES, "{") - 1
            contents = syntax[start:end]
            if declaration[1] == "enum":
                retired = re.search(r"\bSaved\b", module_surface(contents))
            else:
                retired = re.search(r"\bSelf\s*::\s*Saved\b", contents)
            if retired:
                raise RuntimeError(location(relative, body, start + retired.start(),
                                            "retired saved input; use admitted input"))


def verify_engine_fact_catalogs(root, rust):
    facts_dir = root / "crates/culprit-core/src/facts"
    pub_enum = re.compile(r"^\s*pub\s+enum\s+([A-Za-z0-9_]+)", re.MULTILINE)
    for engine in sorted(ENGINE_DIRS):
        fact_file = facts_dir / f"{engine}.rs"
        if not fact_file.is_file():
            continue
        fact = f"{engine.capitalize()}Fact"
        facade = rust.read(fact_file).code
        enums = pub_enum.findall(facade)
        knowledge_crate = "culprit_mssql" if engine == "mssql" else f"culprit_{engine}_knowledge"
        knowledge_import = rf"(?m)^\s*use\s+{knowledge_crate}\s*::\s*(evidence|facts)\s*::\s*{fact}\s*;"
        knowledge_binding = (
            rf"\bpub\s+type\s+{fact}\s*=\s*{knowledge_crate}\s*::"
            rf"\s*(evidence|facts)\s*::\s*{fact}\s*<[^;]+>;")
        binding = knowledge_binding if engine in {"mssql", "mysql", "postgres"} else knowledge_import
        imports = re.findall(binding, facade)
        if not enums and len(imports) == 1:
            knowledge = root / "crates/engines" / engine / "knowledge"
            modules = [module for path, _ in rust.under(knowledge / "src") for module in rust.modules[path]]
            names = RustNames(modules, knowledge / "Cargo.toml")
            namespace = (imports[0],)
            identity = names.exports.get(namespace, {}).get(fact)
            if identity and identity[:1] == namespace and names.items.get(identity) == "enum":
                declaration = next(module for module in modules if module.name == identity[:-1])
                if "serde(untagged)" in declaration.body:
                    path = declaration.path.relative_to(root)
                    raise RuntimeError(f"serde(untagged) forbidden in {path}; keep EngineFact catalogs explicitly tagged")
                continue
        raise RuntimeError(f"{fact_file.relative_to(root)} must bind {fact} to its Knowledge declaration")


# Current wire types have one declaration. Core and engine adapters may import the owners' types.
NATIVE_FAILURE_BATCHES = {
    "MssqlExtendedEventsSnapshot": ("engines/mssql/knowledge", "MssqlExtendedEventObservation"),
    "MysqlErrorLogSnapshot": ("engines/mysql/knowledge", "MysqlErrorLogObservation"),
    "PostgresLogFailuresSnapshot": ("engines/postgres/knowledge", "PostgresLogFailureObservation"),
}


CAPTURE_TYPE_OWNERS = {
    "CaptureIdentity": "culprit-model",
    "CaptureRevision": "culprit-model",
    "SharedResourceIdentity": "culprit-model",
    "SharedResourceKind": "culprit-model",
    "NativeReadContext": "culprit-protocol",
    "ObservationReadContext": "culprit-protocol",
    "SourcePartition": "culprit-protocol",
    "IntervalDiscoveryPage": "culprit-protocol",
    "CollectionTarget": "culprit-protocol",
    "CollectionSubject": "culprit-protocol",
    "NativeIdentity": "culprit-model",
    "CounterEndpoint": "culprit-protocol",
    "SessionMemoryContext": "engines/mysql/knowledge",
    "SessionMemoryObservation": "engines/mysql/knowledge",
    "SessionMemorySnapshot": "engines/mysql/knowledge",
    "MysqlErrorLogObservation": "engines/mysql/knowledge",
    "NativeFailureBatch": "culprit-model",
    "MssqlExtendedEventObservation": "engines/mssql/portable",
    "PostgresLogFailureObservation": "engines/postgres/knowledge",
    "MariadbGaleraPoint": "engines/mysql/knowledge",
    "MariadbGaleraMetadata": "engines/mysql/knowledge",
    "ClusterHealth": "engines/mysql/knowledge",
    "InnodbWait": "engines/mysql/knowledge",
    "InnodbWaitReading": "engines/mysql/knowledge",
    "InnodbWaitInterval": "engines/mysql/knowledge",
    "InnodbPurgeReading": "engines/mysql/knowledge",
    "InnodbPurgeBacklog": "engines/mysql/knowledge",
    "MssqlCurrentRequestWorkObservation": "engines/mssql/knowledge",
    "MssqlSessionReadInterval": "engines/mssql/knowledge",
    "FileIoCounters": "culprit-model",
    "MssqlAgentJob": "engines/mssql/knowledge",
    "MssqlAgentStep": "engines/mssql/knowledge",
    "ReportedMssqlAgentStep": "engines/mssql/knowledge",
    "TransactionMetadataWait": "engines/postgres/knowledge",
    "PostgresSlruChange": "engines/postgres/knowledge",
    "PostgresSlruChangeGap": "engines/postgres/knowledge",
    "PostgresSlruCounterChange": "engines/postgres/knowledge",
    "PostgresSlruCounters": "engines/postgres/knowledge",
    "PostgresSlruKind": "engines/postgres/knowledge",
    "MssqlAgentHistory": "engines/mssql/knowledge",
    "MssqlAgentContext": "engines/mssql/knowledge",
    "MssqlAgentJobsMetadata": "engines/mssql/knowledge",
    "MssqlDatabaseFile": "engines/mssql/knowledge",
    "DatabasePropertiesObservation": "engines/mssql/knowledge",
    "MssqlInstanceResourceObservation": "engines/mssql/knowledge",
    "MssqlPoolCurrentAuthority": "engines/mssql/knowledge",
    "MssqlPoolSettingsMembership": "engines/mssql/knowledge",
    "PerformanceCounterProfile": "engines/mssql/knowledge",
    "NativeCounterSet": "culprit-model",
    "NativeTuningRecommendation": "engines/mssql/knowledge",
    "NativeForcedPlan": "engines/mssql/knowledge",
    "NativeQueryHint": "engines/mssql/knowledge",
    "MssqlManagedInstanceResourceHistory": "engines/mssql/knowledge",
    "MssqlManagedInstanceResourceLayout": "engines/mssql/portable",
    "MssqlManagedInstanceResourceSample": "engines/mssql/knowledge",
    "ManagedInstanceResourceField": "engines/mssql/portable",
    "ManagedInstanceResourceInterval": "engines/mssql/portable",
    "ManagedInstanceResourceReport": "engines/mssql/portable",
    "MssqlReplicationScope": "engines/mssql/knowledge",
    "MssqlHyperscaleReplica": "engines/mssql/knowledge",
}
MYSQL_PRODUCT_TYPES = {
    "Flavor": "engines/mysql/knowledge",
    "GlobalVariable": "engines/mysql/knowledge",
}


# Both completed files and saved-id lookups produce an owner-bound, one-shot operation.
# Shared code may select an owner or a transport shape, never a concrete source or native slot.
PER_SOURCE_SCAN = re.compile(r"\bfn\s+(?:r#)?scan_(?:populations_)?with_(?:captured_\w+|completed_(?!captures?\b)\w+)\b")
CAPTURE_DOWNCAST = re.compile(r"\b(?:Any|TypeId|downcast(?:_ref|_mut)?|transmute|unsafe)\b")
SHARED_CAPTURE_SOURCE = re.compile(
    r"\b(?:facts|analysis|SnapshotDataset|(?!CompletedCaptureAnalysis\b)\w+CaptureAnalysis)\s*::"
    r"|\b(?:Captured(?!OperationalRead\b)\w+Read|Recorded\w+Read|engine_ids)\b"
    r"|\benum\s+(?:r#)?CapturedScanEvidence\b"
)


def verify_capture_admission(module, relative):
    """Check fallible calls in execution order. Comments, strings and tests cannot fulfill a check."""
    def require(function, *steps):
        body = re.sub(r"\s+", "", rust_function_body(module.syntax, function))
        for pattern, reason in steps:
            match = re.search(pattern, body)
            if not match:
                raise RuntimeError(f"{relative}: {function} must {reason}")
            body = body[match.end():]

    require("authenticate",
            (r"\.into_scan_analysis\(\w+,\w+,self\.analysis,?\)\?", "authenticate the saved route and selection"),
            (r"\(self\.evidence\)\(", "dispatch the selected capture only after authentication"))
    require("admit",
            (r"\.require_owner\(&?self\.engine\)\?", "enforce the registered capture owner"),
            (r"\(self\.validate\)\(&?\w+,\w+,?\)\?", "propagate original validation failure"),
            (r"::authenticated\(\w+,\w+,self\.append,?\)", "bind the validated read to its registered append operation"))
    require("authenticated",
            (r"\.require_owner\(&?\w+\.server\.engine\)\?", "check the settled snapshot owner"),
            (r"append\(", "append only after checking the settled snapshot"))


def verify_capture_registrations(root, rust):
    crate = root / "crates/culprit-workspace"
    rust.load_crate(crate)
    modules = [module for (owner, _), group in rust.target_modules.items() if owner == crate for module in group]
    if any("scan_with_completed_capture" in module.syntax for module in modules) and not any(
        module.name == ("scan", "captured") for module in modules
    ):
        raise RuntimeError("the completed scan must reach its typed capture registry")
    for module in modules:
        relative = module.path.relative_to(root)
        syntax = module.syntax
        if PER_SOURCE_SCAN.search(syntax):
            raise RuntimeError(f"{relative}: register the original instead of adding a per-source scan method")
        if module.name[:2] == ("scan", "captured") or module.name[:2] == ("scan", "completed_capture"):
            native = module.name[2] if len(module.name) >= 3 and module.name[2] in ENGINE_DIRS else None
        elif module.name[:1] == ("local_capture_actions",):
            native = None
        else:
            continue
        if CAPTURE_DOWNCAST.search(syntax):
            raise RuntimeError(f"{relative}: captured originals must remain typed through attachment")
        if native:
            if re.search(r"::\s*authenticated\s*\(", syntax):
                raise RuntimeError(f"{relative}: native attachments must use the registered validator")
            for owner in re.findall(r"\bengine_ids\s*::\s*(\w+)", syntax):
                if owner.lower() != native:
                    raise RuntimeError(f"{relative}: cannot claim another capture owner {owner}")
            continue
        if SHARED_CAPTURE_SOURCE.search(syntax):
            raise RuntimeError(f"{relative}: a concrete source or slot belongs in its capture owner")
        for declaration in re.finditer(r"\benum\s+\w+[^;{]*\{", syntax):
            end = after_balanced(syntax, declaration.end(), BRACES, "{")
            if re.search(r"\bCapturedOperationalRead\b", syntax[declaration.end():end]):
                raise RuntimeError(f"{relative}: a per-source capture enum cannot own original reads")
        if module.name == ("scan", "captured"):
            verify_capture_admission(module, relative)


def verify_capture_type_ownership(root, rust):
    crates = root / "crates"
    verify_type_declarations(root, rust, crates, CAPTURE_TYPE_OWNERS, NATIVE_FAILURE_BATCHES)
    verify_type_declarations(root, rust, crates / "engines/mysql", MYSQL_PRODUCT_TYPES)


def verify_type_declarations(root, rust, scope, owners, batches=None):
    batches = batches or {}
    owners = owners | {name: owner for name, (owner, _) in batches.items()}
    pattern = re.compile(r"\b(struct|enum|type|union)\s+(?:r#)?(" + "|".join(owners) + r")\b")
    declared = set()
    for path, code in rust.under(root / "crates"):
        if not path.is_relative_to(scope) or not pattern.search(code):
            continue
        for match in pattern.finditer(mask_tokens(code, literals=True)):
            name = match[2]
            owner = owners[name]
            if name in batches:
                event = batches[name][1]
                target = rf"\s*=\s*culprit_model\s*::\s*native_failures\s*::\s*NativeFailureBatch\s*<\s*{event}\s*>\s*;"
                if match[1] != "type" or not re.match(target, match.string[match.end():]):
                    raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                                f"{name} must bind the native failure batch to {event}"))
            elif match[1] not in {"struct", "enum"}:
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            f"{name} must be declared once in {owner}"))
            if not path.is_relative_to(root / "crates" / owner / "src") or name in declared:
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            f"{name} must be declared once in {owner}"))
            declared.add(name)
    if rust.strict and (missing := owners.keys() - declared):
        raise RuntimeError(f"missing production declarations: {', '.join(sorted(missing))}")


def verify_semantic_boundaries(root=ROOT, *, strict=None):
    rust = RustSources(root, strict=strict)
    verify_secret_holders(root, rust, report=print)
    verify_shared_analysis_policy(root, rust)
    verify_core_report_bindings(root, rust)
    verify_cli_roster(root, rust)
    verify_dataset_owners(root, rust)
    verify_capture_type_ownership(root, rust)
    verify_capture_registrations(root, rust)
    verify_declared_source_descriptors(root, rust)
    # Source fragments in the unit fixtures have no resolved Cargo graph.
    if rust.strict:
        driver_safety_inputs.synchronize(root)
    verify_clickhouse_read_ownership(root, rust)
    verify_sqlite_read_ownership(root, rust)
    verify_family_catalog_wire_binding(root, rust)
    verify_family_scan_ownership(root, rust)
    verify_mssql_scan_ownership(root, rust)
    verify_family_fact_ownership(root, rust)
    verify_mysql_native_ownership(root, rust)
    verify_family_read_ownership(root, rust)
    verify_pgwire_drivers(root, rust)
    verify_driver_reads(root, rust)
    verify_error_locators(root, rust=rust)
    verify_native_failure_text(root, rust)
    verify_retired_engine_entries(root)
    verify_front_door_ownership(root, rust)
    verify_process_spawn_boundary(root, rust)
    verify_http_agent_boundary(root, rust)
    verify_mcp_single_route_admission(root, rust)
    verify_ui_component_layer(root)
    verify_front_door_window_boundary(root, rust)
    verify_report_disclosure_exit(root, rust)
    verify_browser_catalog_ownership(root, strict=rust.strict)
    verify_no_global_language_state(root, rust)
    plans = root / "crates/culprit-plans"
    if (plans / "Cargo.toml").is_file():
        verify_generic_package_names(root, rust, plans, "portable plan code")
    verify_engine_owner_implementations(root, rust)
    native_selector = verify_native_spec_boundary(root, rust)
    if rust.strict or (root / ROSTER_PATH / "engines.toml").is_file():
        verify_portable_profile_boundary(root, rust)
    verify_ceilings(root, rust=rust)

    # 2. Forbid raw provider source-ID literals in core diagnostics, dashboard views, and UI views/components.
    dashboard_sources = (source / "views/dashboard" for source in analysis_sources(root / "crates"))
    for directory in (root / "crates/culprit-core/src/telemetry/diagnostics", *dashboard_sources):
        for path in legacy_rust_files(directory):
            for lineno, code in enumerate(rust_line_source(rust, path).splitlines(), 1):
                for literal in FORBIDDEN_SOURCE_LITERALS:
                    if literal in code:
                        rel = path.relative_to(root).as_posix()
                        raise RuntimeError(f"raw provider source literal {literal} forbidden in {rel}:{lineno}")
    for rel_dir in ("app/src/components", "app/src/views"):
        target = root / rel_dir
        if target.is_dir():
            for path in legacy_typescript_files(target):
                if path.name == "facts.ts" and path.parent.name in ENGINE_DIRS:
                    continue
                source = TypeScriptSource(path.read_text())
                code = legacy_line_source(source.text, source.without_comments)
                if match := UI_SOURCE_LITERAL.search(code):
                    site = location(path.relative_to(root), source.text, match.start(), match[0])
                    raise RuntimeError(f"raw provider source literal forbidden at {site}")

    # 3. Fail-closed archive-web API & strict script CSP (no demoApi fallback, no inline <script> injection).
    archive_ts = root / "app/src/lib/api/archive-web.ts"
    if archive_ts.is_file():
        verify_archive_demo_boundary(archive_ts, root)
    for path in legacy_rust_files(root / "crates/culprit-archive-web/src"):
        body = rust.read(path).raw
        if "<script" in body or "script-src 'self' 'unsafe-inline'" in body:
            rel = path.relative_to(root).as_posix()
            raise RuntimeError(f"inline script or unsafe-inline script CSP forbidden in {rel}")

    # 4. Zero Engine:: / <Engine>Fact leaks outside <engine>/ directories in culprit-checks, execution, catalog selection, and UI.
    for zero_engine_file in (
        "crates/culprit-workspace/src/execution.rs",
        "crates/culprit-core/src/retained_synthesis/collected_evidence/catalogs/selection.rs",
    ):
        target = root / zero_engine_file
        if target.is_file():
            body = rust_line_source(rust, target)
            for lineno, line in enumerate(body.splitlines(), 1):
                if "Engine::" in line:
                    raise RuntimeError(f"Engine:: branch forbidden in {zero_engine_file}:{lineno}; use the engine profile")

    engine_fact_re = engine_fact_pattern()
    other_engine_fact_res = {owner: engine_fact_pattern(owner) for owner in ENGINE_DIRS}
    for checks_src, path in ((source, path) for source in analysis_sources(root / "crates")
                             for path in legacy_rust_files(source)):
        body = rust_line_source(rust, path)
        rel_checks = path.relative_to(checks_src)
        rel = path.relative_to(root).as_posix()
        if owner := engine_path_owner(rel_checks):
            foreign_re = other_engine_fact_res[owner]
            for lineno, line in enumerate(body.splitlines(), 1):
                match = foreign_re.search(line)
                if match:
                    raise RuntimeError(
                        f"{rel}:{lineno} ({owner}) references foreign engine fact {match.group(0)}"
                    )
            continue
        for lineno, code in enumerate(body.splitlines(), 1):
            if ENGINE_REFERENCE.search(code):
                raise RuntimeError(f"{rel}:{lineno} references Engine:: outside <engine>/; use the engine profile or move to <engine>/")
            if engine_fact_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references engine-specific facts outside <engine>/; move to <engine>/")

    # Hosts may enumerate engine catalogs. Native variants and their aliases belong to their engine.
    engine_name = rf"({alternatives(ENGINE_NAMES)})"
    catalog_name = (r"(Question|Prerequisite|Answer|Dataset|DiagnosticFocus|FocusedRecipeKind|"
                    r"CaptureAnalysis|CapturedAnalysis|SnapshotReport)")
    native_variant = re.compile(
        rf"\b{engine_name}{catalog_name}\s*(?:::\s*(?!ALL\b)(?=[A-Z{{*])|as\b)"
    )
    native_alias = re.compile(rf"\btype\s+\w+\s*=\s*(?:\w+::)*{engine_name}{catalog_name}\b")
    native_fact = re.compile(rf"\b{engine_name}(Fact)\b")
    for crate in ("culprit-core", "culprit-checks", "culprit-evidence", "culprit-collector",
                  "culprit-synthesis", "culprit-warehouse", "culprit-cli", "culprit-mcp", "culprit-workspace"):
        source = root / "crates" / crate / "src"
        # Core and Checks also enforce their own model and check-registration constraints below.
        patterns = [native_variant, native_alias]
        if crate not in ("culprit-core", "culprit-checks"):
            patterns.append(native_fact)
        for path in legacy_rust_files(source):
            body = rust_line_source(rust, path)
            relative = path.relative_to(source)
            owner = engine_path_owner(relative)
            # Catalog patterns may span lines. Check the original joined tokens too when a
            # recovered literal suffix would separate tokens that were adjacent in that view.
            historical = re.sub(r"//[^\n]*", "", rust.read(path).raw)
            for view in (historical, body) if historical != body else (body,):
                for pattern in patterns:
                    for match in pattern.finditer(view):
                        engine, kind = engine_tag(match[1]), match[2].lower()
                        if engine != owner:
                            line_number = view.count("\n", 0, match.start()) + 1
                            raise RuntimeError(f"{path.relative_to(root)}:{line_number} inspects {engine} {kind} outside {engine}/")

    core_src = root / "crates/culprit-core/src"
    fact_variant_re = re.compile(rf"\b(?:{alternatives(ENGINE_NAMES)})Fact::")
    for path in legacy_rust_files(core_src):
        body = rust_line_source(rust, path)
        rel_core = path.relative_to(core_src)
        rel = path.relative_to(root).as_posix()
        if owner := engine_path_owner(rel_core):
            foreign_re = other_engine_fact_res[owner]
            for lineno, line in enumerate(body.splitlines(), 1):
                match = foreign_re.search(line)
                if match:
                    raise RuntimeError(
                        f"{rel}:{lineno} ({owner}) references foreign engine fact {match.group(0)}"
                    )
            continue
        if rel == "crates/culprit-core/src/engines/mod.rs":
            for lineno, line in enumerate(body.splitlines(), 1):
                if engine_fact_re.search(line):
                    raise RuntimeError(f"{rel}:{lineno} references engine-specific facts in the engine facade")
            continue
        if native_selector and path == native_selector[0]:
            body = blank_ranges(body, (native_selector[1:],))
        if rel_core == Path("engines/roster.rs"):
            # The selector check above already verified this exact declaration's shape and membership.
            order = re.search(r"\bconst\s+BUILTIN_ORDER\s*:\s*\[\s*EngineId\s*;\s*\d+\s*\]"
                              r"\s*=\s*\[[^]]*\]\s*;", body)
            if order:
                body = blank_ranges(body, (order.span(),))
        if rel == "crates/culprit-core/src/facts/mod.rs":
            for lineno, line in enumerate(body.splitlines(), 1):
                if fact_variant_re.search(line):
                    raise RuntimeError(
                        f"{rel}:{lineno} inspects <Engine>Fact variants directly; delegate to facts/<engine>/"
                    )
            continue
        for lineno, code in enumerate(body.splitlines(), 1):
            if ENGINE_REFERENCE.search(code):
                raise RuntimeError(f"{rel}:{lineno} references Engine:: outside <engine>/; use the engine profile or move to <engine>/")
            if engine_fact_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references engine-specific facts outside <engine>/; move to <engine>/")

    for path in legacy_rust_files(root / "crates"):
        rel = path.relative_to(root).as_posix()
        body = rust_line_source(rust, path)
        if rel != "crates/culprit-pgwire-host/src/connect.rs" and "connect_unsettled_for_test" in rust.read(path).raw:
            raise RuntimeError(f"connect_unsettled_for_test forbidden in production code ({rel}); use connect_settled")
        for lineno, line in enumerate(body.splitlines(), 1):
            match = RETIRED_MODEL_RE.search(line)
            if match:
                raise RuntimeError(f"{match.group(0)} is retired ({rel}:{lineno}); use Observation and <Engine>Fact")

    verify_engine_fact_catalogs(root, rust)

    for enum_rel, enum_name, allowed_variants in (
        ("crates/culprit-core/src/observation.rs", "ObservationBody", PORTABLE_OBSERVATION_BODIES),
        # A declared sample is a typed owner read, not a second catalog for generic engine facts.
        ("crates/culprit-core/src/observation.rs", "DeclaredSample", {"SuspectPages"}),
        ("crates/culprit-core/src/telemetry/observation.rs", "SourceObservation", STRUCTURAL_SOURCE_OBSERVATIONS),
        (
            "crates/culprit-core/src/telemetry/observation.rs",
            "SourceObservationEnvelope",
            STRUCTURAL_OBSERVATION_ENVELOPES,
        ),
        ("crates/culprit-protocol/src/source_observation.rs", "SourceObservation", STRUCTURAL_SOURCE_OBSERVATIONS),
        ("crates/culprit-protocol/src/source_observation.rs", "SourceObservationEnvelope", STRUCTURAL_OBSERVATION_ENVELOPES),
        ("crates/culprit-protocol/src/collection_selection.rs", "CollectionSelection", STRUCTURAL_COLLECTION_SELECTIONS),
        ("crates/culprit-protocol/src/collection_selection.rs", "SnapshotInput", {"Source", "Focused", "Target"}),
        ("crates/culprit-core/src/telemetry/observation.rs", "CollectionSelection", STRUCTURAL_COLLECTION_SELECTIONS),
        ("crates/culprit-core/src/telemetry/recipes.rs", "RecipeSelector", STRUCTURAL_RECIPE_SELECTORS),
        ("crates/culprit-core/src/telemetry/source_read/question.rs", "SourceReadQuestion",
         ENGINE_VARIANTS | {"ReadableSecondaryRecovery"}),
        ("crates/culprit-core/src/telemetry/source_read.rs", "SourceReadPrerequisite",
         ENGINE_VARIANTS | {"ObservedReadableSecondaryReader"}),
        ("crates/culprit-core/src/telemetry/source_read/answer.rs", "SourceReadAnswer",
         ENGINE_VARIANTS | {"ReadableSecondaryRecovery"}),
        ("crates/culprit-core/src/telemetry/focus/question.rs", "DiagnosticFocus",
         {"RecordedExecution", "SourceRead", "CurrentRequestWork", "Blocking"} | ENGINE_VARIANTS),
        ("crates/culprit-core/src/telemetry/recipes.rs", "FocusedRecipeKind",
         {"RecordedExecution", "MaintenanceProgress", "CurrentRequestWork", "Blocking"} | ENGINE_VARIANTS),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalCaptureAnalysisKind",
         {"IncidentHistory", "SourceOverhead", "QueryWaitFragments", "RuntimeFragments", "ConnectionOutcomes",
          "Jobs", "Replication", "CurrentRequestWork", "StatementWork", "MaintenanceProgress", "Storage",
          "Blocking", "SessionCensus", "CatalogObjects", "CatalogMeasurements"} | ENGINE_VARIANTS),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalCaptureReadPlan",
         {"IncidentHistory", "SourceOverhead", "ResourceSamples", "Replication", "Activity", "QueryRuntime",
          "QueryWaits", "Snapshot", "Blocking"}),
        ("crates/culprit-workspace/src/local_captures.rs", "LocalCapturedAnalysis",
         {"IncidentHistory", "SourceOverhead", "QueryWaitFragments", "RuntimeFragments", "Replication",
          "Snapshot", "Blocking", "SessionCensus", "Catalog"} | ENGINE_VARIANTS),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalSnapshotReport",
         {"ConnectionOutcomes", "Jobs", "CurrentRequestWork", "StatementWork", "MaintenanceProgress",
          "Storage"} | ENGINE_VARIANTS),
        ("crates/culprit-protocol/src/capture.rs", "SourceCompletionFields", STRUCTURAL_SOURCE_COMPLETIONS),
        ("crates/culprit-protocol/src/capture.rs", "ObservationFrame", {"Snapshot", "History"}),
        ("crates/culprit-protocol/src/capture.rs", "CollectionReadFields", {"Page", "Stopped"}),
    ):
        enum_file = root / enum_rel
        if enum_file.is_file():
            variants = _extract_pub_enum_variants(rust.read(enum_file).raw, enum_name)
            if variants is not None and not (variants <= allowed_variants):
                extra = sorted(variants - allowed_variants)
                raise RuntimeError(
                    f"{enum_rel} adds non-portable variant(s) to {enum_name}: {extra}; "
                    "keep engine-specific facts in their owner"
                )

    for tagged_rel in (
        "crates/culprit-protocol/src/capture.rs",
        "crates/culprit-protocol/src/source_observation.rs",
        "crates/culprit-protocol/src/collection_selection.rs",
        "crates/culprit-core/src/observation.rs",
        "crates/culprit-core/src/telemetry/observation.rs",
    ):
        tagged_file = root / tagged_rel
        if tagged_file.is_file() and "serde(untagged)" in rust.read(tagged_file).raw:
            raise RuntimeError(f"serde(untagged) forbidden in {tagged_rel}; keep observation/telemetry catalogs explicitly tagged")
    facts_dir = root / "crates/culprit-core/src/facts"
    if facts_dir.is_dir():
        for path in legacy_rust_files(facts_dir):
            if "serde(untagged)" in rust.read(path).raw:
                rel = path.relative_to(root).as_posix()
                raise RuntimeError(f"serde(untagged) forbidden in {rel}; keep EngineFact catalogs explicitly tagged")

    # Literals can spell the forbidden engine switch or user-facing name. Put examples in a line comment.
    ui_engine_switch = re.compile(r"\bengine\b\s*(?:===|!==)\s*(['\"])(?!(?:string|undefined|object|number|boolean|function|symbol|bigint)\1)")
    # Only each panel's tagged-union projection may select its own native payload.
    # No panel selects policy from the saved plan's engine ID.
    native_plan_projection = {
        "engines/yugabyte/DocdbWork.tsx": 'plan?.native?.engine === "yugabyte" ? plan.native.facts : undefined',
        "engines/mssql/PlanTypeSchema.tsx": 'plan.native?.engine === "mssql" ? plan.native.facts.current_type_schema : undefined',
    }
    native_prefixes = alternatives(ENGINE_DIRS | PRODUCT_TAGS | {"hyperscale"})
    ui_engine_fact = re.compile(
        rf"\b(?:{alternatives(ENGINE_NAMES)})(?:Fact|OperationalFact|SourceObservation)\b"
        rf"""|fact\??\.kind\s*(?:===|!==)\s*['"](?:{native_prefixes})-"""
    )
    app_shared_engine_type = re.compile(
        rf"\b(?:{alternatives(ENGINE_NAMES | PRODUCT_NAMES)})[A-Za-z0-9_]+\b"
    )
    for rel_dir in ("app/src", "packages/culprit-plan-viewer/src"):
        target = root / rel_dir
        if not target.is_dir():
            continue
        for path in legacy_typescript_files(target):
            if "gen" in path.parts or "test" in path.parts:
                continue
            rel = path.relative_to(root).as_posix()
            source = TypeScriptSource(path.read_text())
            text = legacy_line_source(source.text, source.without_comments)
            if "snapshot.operations" in source.text:
                raise RuntimeError(f"{rel} references retired snapshot.operations; use observations.ts")
            for lineno, line in enumerate(text.splitlines(), 1):
                retired_match = RETIRED_MODEL_RE.search(line)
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
            if rel_dir == "packages/culprit-plan-viewer/src":
                if projection := native_plan_projection.get(path.relative_to(target).as_posix()):
                    text = text.replace(projection, " " * len(projection), 1)
            if switch := ui_engine_switch.search(text):
                site = location(path.relative_to(root), text, switch.start(), "has engine === switch outside views/<engine>/")
                raise RuntimeError(f"{site}; use can()/EngineFacts")
            for lineno, code in enumerate(text.splitlines(), 1):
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
    verify_ownership_ratchets(root, rust)
    verify_rust_source_includes(root)
    verify_test_workspaces(root, boundary_source_files(root))
    print("semantic boundaries: FindingFacts, source-IDs, fail-closed archive-web, and profile ratchets verified")


def _iter_ratchet_targets(root, specs):
    for rel in specs:
        target = root / rel
        if target.is_file():
            yield target
        elif target.is_dir():
            yield from legacy_rust_files(target)


def verify_ownership_ratchets(root=ROOT, rust=None):
    rust = rust or RustSources(root)

    def check_forbidden(specs, pattern, message_fmt):
        for path in _iter_ratchet_targets(root, specs):
            rel = path.relative_to(root).as_posix()
            syntax = mask_tokens(without_doc_attributes(rust.read(path).code), literals=True)
            for lineno, line in enumerate(syntax.splitlines(), 1):
                if match := pattern.search(line):
                    raise RuntimeError(message_fmt.format(rel=rel, lineno=lineno, token=match[0]))

    # 1. Core analysis/refine.rs and analysis/support/** stay 100% engine-neutral in production code.
    check_forbidden(
        ("crates/culprit-core/src/analysis/refine.rs", "crates/culprit-core/src/analysis/support"),
        re.compile(
            r"\b(?:engine_ids|SnapshotNative"
            r"|(?:Postgres|Mysql|Mssql|Yugabyte|ClickHouse|Clickhouse|Sqlite)\w*"
            r"|culprit_(?:postgres|mysql|mssql|yugabyte|clickhouse|sqlite)\w*)\b"
        ),
        "{rel}:{lineno} references engine-specific token {token} in engine-neutral Core refine/support",
    )

    # 2. Workspace connstr and import resolve engines strictly through Roster profiles.
    check_forbidden(
        (
            "crates/culprit-workspace/src/connstr.rs",
            "crates/culprit-workspace/src/connstr",
            "crates/culprit-workspace/src/import.rs",
            "crates/culprit-workspace/src/import",
        ),
        re.compile(r"\b(?:engine_ids|culprit_[a-z0-9_]+_portable)\b"),
        "{rel}:{lineno} bypasses Roster profiles via {token} in Workspace connstr/import",
    )

    # 3. Workspace native_logs and file_feeds never import provider crates or match EngineFact directly.
    check_forbidden(
        (
            "crates/culprit-workspace/src/native_logs",
            "crates/culprit-workspace/src/collector_service/file_feeds.rs",
            "crates/culprit-workspace/src/collector_service/file_feeds",
        ),
        re.compile(r"\b(?:culprit_[a-z0-9_]+_provider|EngineFact)\b"),
        "{rel}:{lineno} couples Workspace native_logs/file_feeds to {token}",
    )

    # 4. Collector diagnostics writer and investigation planner stay free of hardcoded MSSQL page-wait coupling.
    check_forbidden(
        (
            "crates/culprit-workspace/src/collector/diagnostics/store/writer.rs",
            "crates/culprit-workspace/src/collector/fleet/investigations/planning.rs",
            "crates/culprit-workspace/src/collector/fleet/investigations/planning",
        ),
        re.compile(r"\b(?:focused_page_wait|page_wait_writers|plan_page_task_holder_focus)\b"),
        "{rel}:{lineno} hardcodes MSSQL page-wait coupling {token} in collector diagnostics/fleet",
    )

    # 5. Workspace archive presentation routes every collected_resources call through Roster admission.
    archive_pres = root / "crates/culprit-workspace/src/presentation/archive.rs"
    if archive_pres.is_file():
        syntax = mask_tokens(without_doc_attributes(rust.read(archive_pres).code), literals=True)
        for call in re.finditer(r"\bresources::(\w+)\s*\(", syntax):
            end = after_balanced(syntax, call.end(), PARENTHESES, "(")
            args = syntax[call.end():end - 1]
            if not re.search(r"\broster\b", args):
                lineno = syntax.count("\n", 0, call.start()) + 1
                raise RuntimeError(
                    f"crates/culprit-workspace/src/presentation/archive.rs:{lineno} calls "
                    f"resources::{call[1]} without Roster admission"
                )

    # 6. Archive-web /api/archive/* POST endpoints validate inputs, admit via Roster, and redact public payloads.
    archive_lib = root / "crates/culprit-archive-web/src/lib.rs"
    if archive_lib.is_file():
        code = without_doc_attributes(rust.read(archive_lib).code)
        if "fn dispatch_api" in code:
            syntax = mask_tokens(code, literals=True)
            arms = {}
            for route in re.finditer(r'\(\s*"POST"\s*,\s*"(/api/archive/[a-z-]+)"\s*\)\s*=>\s*\{', code):
                # verify the match pattern itself isn't commented out (opening brace exists at same offset in syntax)
                if syntax[route.end() - 1] != "{":
                    continue
                end = after_balanced(syntax, route.end(), BRACES, "{")
                arms[route[1]] = syntax[route.end():end - 1]
            expected_routes = {
                "/api/archive/fleet",
                "/api/archive/resources",
                "/api/archive/incident",
                "/api/archive/window",
                "/api/archive/artifacts",
            }
            missing = sorted(expected_routes - arms.keys())
            if missing:
                raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs missing archive POST route guard(s): {missing}")
            for endpoint, arm in sorted(arms.items()):
                if not re.search(r"\.validate\s*\(\s*\)", arm):
                    raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs {endpoint} must call .validate() on its request")
                if not re.search(r"\bself\.roster\b", arm):
                    raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs {endpoint} must enforce self.roster admission")
            for endpoint in ("/api/archive/incident", "/api/archive/window"):
                arm = arms[endpoint]
                if not re.search(r"\bdisclosure::incident_report\s*\(", arm):
                    raise RuntimeError(f"crates/culprit-archive-web/src/lib.rs {endpoint} must redact via disclosure::incident_report")
                if not (
                    re.search(r"\bpresent_json_for_owners\s*\(", arm)
                    and re.search(r"\bAdviceDisclosure::Redacted\b", arm)
                ):
                    raise RuntimeError(
                        f"crates/culprit-archive-web/src/lib.rs {endpoint} must serialize via present_json_for_owners with AdviceDisclosure::Redacted"
                    )
            artifacts_arm = arms["/api/archive/artifacts"]
            if not (
                re.search(r"\bdisclosure::artifact_plans\s*\(", artifacts_arm)
                and re.search(r"\bself\.respond_with_plans\s*\(", artifacts_arm)
            ):
                raise RuntimeError(
                    "crates/culprit-archive-web/src/lib.rs /api/archive/artifacts must redact via disclosure::artifact_plans and respond_with_plans"
                )


def verify_source_only(*, overlay=None):
    verify_retired_telemetry_feature()
    verify_lower_transport_manifests()
    verify_semantic_boundaries(strict=True)
    guard = runpy.run_path(str(WAREHOUSE_GUARD))
    knowledge_rules = list(final_knowledge_rules(ROOT))
    workspace = guard["Workspace"](ROOT, overlay)
    verify_final_manifest_graphs(workspace, FINAL_ROOTS | STORES | RECOVERY, knowledge_rules)
    verify_isolated_source_manifests(workspace)
    verify_sqlite_knowledge_manifests(workspace, knowledge_rules)
    verify_warehouse_reader_manifests(guard, workspace)
    verify_final_source(ROOT, RustSources(ROOT, strict=True), knowledge_rules)
    command = [sys.executable, "-B", WAREHOUSE_GUARD]
    if overlay is not None:
        command.extend(["--overlay", str(overlay)])
    subprocess.run(command, cwd=ROOT, check=True)


def main(*, final=False):
    verify_semantic_boundaries(strict=True)
    verify_lower_transport_manifests()
    verify_foundation_dependencies(include_knowledge=not final)
    verify_owner_derive_target()
    subprocess.run([sys.executable, "-B", WAREHOUSE_GUARD], cwd=ROOT, check=True)
    if final:
        verify_final_graphs()
    rules = default_rules()
    for package, forbidden in sorted(rules.items()):
        verify(package, None, forbidden)
    for features, forbidden in engine_compositions():
        verify("culprit-workspace", features, forbidden)
        if features.startswith("warehouse-"):
            verify_read_features("culprit-workspace", features)
    for package, forbidden in sorted(read_adapter_rules().items()):
        verify(package, "", forbidden)
        verify_read_features(package, "")
    verify_read_features("culprit-app")
    verify_read_features("culprit-archive-web")
    verify(
        "culprit-archive-web",
        "",
        rules["culprit-archive-web"] | AUTHENTICATION | {"culprit-process", "process-wrap"},
    )
    verify_read_features("culprit-archive-web", "")
    verify("culprit-read", "", {"roxmltree"})
    verify("culprit-core", "", rules["culprit-core"])
    verify_portable_graphs()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--report", action="store_true", help="List measured architecture ceilings and all counted sites without resolving dependencies")
    mode.add_argument("--portable", action="store_true", help="Check only pure Plans/Wasm normal/build graphs and standalone selection")
    mode.add_argument("--wasm-artifacts", action="store_true", help="Verify the actual built standalone browser distribution")
    mode.add_argument("--browser-catalog-keys", action="store_true", help="Print catalog manifest candidates from the last successful Wasm build")
    mode.add_argument("--plan-viewer-artifacts", action="store_true", help="Verify the built @culpritsql/plan-viewer React distribution")
    mode.add_argument("--source-only", action="store_true", help="Check source and reader manifests without invoking Cargo")
    mode.add_argument("--final-architecture", action="store_true", help="Run the final architecture checks (the default)")
    parser.add_argument("--overlay", type=Path, help="Optional manifest overlay directory for --source-only")
    options = parser.parse_args()
    if options.overlay and not options.source_only:
        parser.error("--overlay is only valid with --source-only")
    if options.report:
        verify_ceilings(ROOT, report=True, rust=RustSources(ROOT, strict=True))
    elif options.wasm_artifacts:
        verify_wasm_artifacts()
        verify_named_browser_catalog_keys()
        verify_browser_filters(compiled=True)
    elif options.browser_catalog_keys:
        keys = set().union(*(literals for _, literals in named_browser_catalog_keys(ROOT)))
        print("\n".join(sorted(keys)))
    elif options.plan_viewer_artifacts:
        verify_plan_viewer_artifacts()
    elif options.portable:
        verify_portable_graphs()
    elif options.source_only:
        verify_source_only(overlay=options.overlay.resolve() if options.overlay else None)
    else:
        main(final=True)
