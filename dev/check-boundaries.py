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

from boundary_archive import verify_archive_http, verify_archive_presentation
from boundary_cargo import MODEL_PACKAGE, dependency_entries, resolve_spec, resolved_dependency_entries
from boundary_native import verify_native_spec_boundary
from boundary_portable import (
    PROFILE_MODULE, PROFILE_PORTABLE_INPUTS, PROFILE_RECORDS, PROFILE_SURFACE_TYPES, profile_model_names,
    profile_site, verify_owner_profile, verify_owner_statics, verify_profile_consumers, verify_profile_literals,
)
from boundary_driver_reads import verify_driver_reads
from boundary_pgwire import verify_pgwire_drivers
from boundary_rust import (
    ATTR, BRACES, BRACKETS, DECL, FOLLOWING_ATTRIBUTE, MOD, PARENTHESES, PATH, PATH_ATTR, RUST_TOKENS, TEST_ATTR, USE,
    INHERENT_IMPL, RUST_FUNCTION, TYPE_ALIAS, alias_type, function_params_end, location, return_type, type_boundary,
    RustNames, RustSources, RustText, after_balanced, blank_ranges, cfg_without_tests, comma_separated, containing_block,
    import_paths, item_end, manifest_site, mask_tokens, module_surface, modules_in_file,
    path_parts, production_source, rust_ascii_string, rust_string_literals, without_doc_attributes,
)
from boundary_test_home import verify_test_workspaces
from boundary_typescript import TypeScriptSource
from browser_inputs import BrowserInputs, export_map
from catalog import BROWSER_CATALOG_RAW, browser_catalog_source_dirs
import catalog_ownership
import driver_safety_inputs

ROOT = Path(__file__).resolve().parent.parent


def source_packages(root):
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
# The generated list of the engines' Knowledge. Only Core reads it, and every line in it comes from engines.toml.
KNOWLEDGE_ROSTER = "culprit-knowledge-roster"
FAMILY_PACKAGE = "culprit-postgres-family-portable"
FAMILY_PATH = Path("crates/engines/postgres-family/portable")
FAMILY_CLIENTS = {"postgres", "yugabyte"}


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
NATIVE_COLLECTOR = "culprit-native-collector"
COLLECTION_HOSTS = {"culprit-collector", "culprit-collector-host"}
COLLECTION = COLLECTION_HOSTS | {NATIVE_COLLECTOR}
FLEET = STORES | RECOVERY | COLLECTION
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
    archive_host_forbidden = COLLECTION | {"culprit-read", DRIVER_STREAM, "culprit-workspace", "culprit-querylog", "keyring", "dirs", "toml"}
    rules = {
        "culprit-mcp": FLEET | NOTIFICATIONS | {"culprit-warehouse"},
        "culprit-app": COLLECTION | NOTIFICATIONS,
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
    rules.update({package: SOURCES | PGWIRE_SHARED | CLOUD | AUTHENTICATION | NOTIFICATIONS | lower_than_synthesis for package in STORES | RECOVERY | {NATIVE_COLLECTOR}})
    rules.update({package: FLEET | CLOUD | SOURCES | PGWIRE_SHARED | NOTIFICATIONS | {"roxmltree", "culprit-process", "process-wrap"} | lower_than_synthesis for package in AUTHENTICATION})
    rules.update({package: FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | {"roxmltree", "culprit-process", "process-wrap"} | lower_than_synthesis
                  for package in ("culprit-read", DRIVER_STREAM)})
    rules["culprit-core"] = (
        FLEET | SOURCES | PGWIRE_SHARED | AUTHENTICATION | CLOUD | NOTIFICATIONS | LOCAL_DATABASE_FILES | DATABASE_DRIVERS
        | {"culprit-read", DRIVER_STREAM, "culprit-process", "process-wrap"} | lower_than_synthesis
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
    rules["culprit-collector"] = collector_forbidden | {"culprit-collector-host", NATIVE_COLLECTOR}
    rules["culprit-collector-host"] = collector_forbidden | {NATIVE_COLLECTOR}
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
    read_only = COLLECTION | SOURCES | PGWIRE_SHARED | AUTHENTICATION | LOCAL_DATABASE_FILES | NOTIFICATIONS
    return [
        ("store-clickhouse,recovery-s3", {"culprit-store-adx", "culprit-blob-azure"} | NOTIFICATIONS),
        ("store-adx,recovery-azure", {"culprit-store-clickhouse", "culprit-blob-s3"} | NOTIFICATIONS),
        ("warehouse-clickhouse,evidence-s3", read_only | {"culprit-store-adx", "culprit-blob-azure"}),
        ("warehouse-adx,evidence-azure", read_only | {"culprit-store-clickhouse", "culprit-blob-s3"}),
    ]


def read_adapter_rules():
    forbidden = (
        COLLECTION | {"culprit-read", DRIVER_STREAM, "culprit-workspace"}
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
        verify_knowledge_consumers("culprit-mssql", {"culprit-core", KNOWLEDGE_ROSTER, "culprit-mssql-provider"})
        verify_knowledge_consumers(KNOWLEDGE_ROSTER, {"culprit-core"})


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
            consumers = {"culprit-core", KNOWLEDGE_ROSTER, f"culprit-{owner}-provider", f"culprit-{owner}-host"}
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


PROVIDER_CONTRACT = "culprit-provider-contract"  # The traits that an engine's adapter implements, and their data.
HOST_TESTERS = {"culprit-workspace", "culprit-mcp"}  # Their tests bind a driver that they built themselves.


def host_packages(workspace):
    """The package that joins an engine's provider to Core, for each engine that has one."""
    return {package: path.parts[2] for package, path in workspace.manifests.items() if path.match("crates/engines/*/host/Cargo.toml")}


def verify_host_packages(workspace, manifest=BUILTIN_MANIFEST):
    """Only a host package stands above Core, it knows no engine but its own, and Workspace reaches it through the list."""
    hosts = host_packages(workspace)
    declared = {f"culprit-{owner.tag}-host": owner.tag for owner in manifest.owners if owner.host}
    if unknown := declared.items() ^ hosts.items():
        raise RuntimeError(f"engines.toml and crates/engines/*/host disagree about {', '.join(sorted(name for name, _ in unknown))}")
    engine_of = {package: path.parts[2] for package, path in workspace.manifests.items() if path.parts[:2] == ("crates", "engines")}
    for package in sorted({*engine_of, PROVIDER_CONTRACT}):
        own = {hosts.get(package), FAMILY_PATH.parent.name if hosts.get(package) in FAMILY_CLIENTS else None, None}
        direct = workspace.dependencies(package, include_dev=True).items()
        for dependency in {declaration.get("package", alias) for alias, declarations in direct for declaration in declarations}:
            if package == PROVIDER_CONTRACT and dependency in engine_of:
                raise RuntimeError(f"{package} depends on {dependency}, but it may name no engine")
            if package in engine_of and package not in hosts and dependency in {"culprit-core", PROVIDER_CONTRACT}:
                raise RuntimeError(f"{package} depends on {dependency}, which only an engine's host package may do")
            if package in hosts and engine_of.get(dependency) not in own:
                raise RuntimeError(f"{package} depends on {dependency}, a package of another engine")


def verify_direct_owner_dependencies(workspace, knowledge_rules):
    allowed_consumers = {package: consumers for _, package, _, consumers in knowledge_rules}
    hosts = host_packages(workspace)
    # Native paging and connection lifecycle belong to live readers. Cancellation
    # alone must never make evidence, notifications or storage import those readers.
    allowed_consumers["culprit-read"] = SOURCES | set(hosts) | {PROVIDER_CONTRACT, "culprit-workspace", NATIVE_COLLECTOR, "culprit-pgwire", PGWIRE_HOST, DRIVER_STREAM}
    allowed_consumers |= {PROVIDER_CONTRACT: {"culprit-workspace", *hosts}, **{host: {"culprit-workspace"} for host in hosts}}
    allowed_consumers[DRIVER_STREAM] = STREAM_CONSUMERS
    allowed_consumers["culprit-workspace"] = NATIVE_APPLICATIONS
    allowed_consumers[KNOWLEDGE_ROSTER] = {"culprit-core"}
    # Workspace can name neither the journals nor the capture loop, so collector code cannot come back to it.
    allowed_consumers |= {NATIVE_COLLECTOR: {"culprit-workspace", "culprit-cli"}, "culprit-collector-host": {NATIVE_COLLECTOR},
                          "culprit-collector": {"culprit-collector-host", NATIVE_COLLECTOR}}
    for application in NATIVE_APPLICATIONS:
        allowed_consumers[application] = {"culprit-cli"} if application == "culprit-mcp" else set()
    for owner in workspace.packages:
        if (host := f"{owner.removesuffix('-provider')}-host") in hosts and owner in SOURCES:
            allowed_consumers[owner] = {host}
        elif owner in SOURCES or owner.startswith("culprit-notify-"):
            allowed_consumers[owner] = {"culprit-workspace"}
        elif owner != STORE_REGISTRY and owner.startswith(READER_ADAPTER_PREFIXES):
            allowed_consumers[owner] = {"culprit-workspace", STORE_REGISTRY}
    for consumer in workspace.packages:
        for alias, declarations in workspace.dependencies(consumer).items():
            for dependency in declarations:
                owner = dependency.get("package", alias)
                if owner in allowed_consumers and consumer not in allowed_consumers[owner]:
                    raise RuntimeError(f"{consumer} directly depends on {owner} outside its composition boundary")
        for site, kind, alias, declaration in dependency_entries(workspace.packages[consumer]):
            spec = resolve_spec(workspace.workspace, alias, declaration, f"{consumer}: {site}")
            if kind == "dev-dependencies" and spec.get("package", alias) in hosts and (
                    consumer not in HOST_TESTERS or set(spec.get("features", [])) != {"test-support"}):
                raise RuntimeError(f"{consumer} [{site}]: only the tests of {sorted(HOST_TESTERS)} may name a host, for its test-support")
    # Core binds SQL Server's plans, but only their owner parses the XML.
    if "culprit-core" in workspace.packages:
        for alias, declarations in workspace.dependencies("culprit-core", include_dev=True).items():
            for dependency in declarations:
                owner = dependency.get("package", alias)
                if owner in {"culprit-read", DRIVER_STREAM, "roxmltree"}:
                    raise RuntimeError(f"culprit-core directly depends on {owner} outside its composition boundary")


PROCESS_FORBIDDEN_PACKAGES = {
    "culprit-warehouse", "culprit-auth", "culprit-http", "culprit-evidence",
    "culprit-synthesis", "culprit-read", DRIVER_STREAM, "culprit-checks",
} | AUTHENTICATION | COLLECTION


def final_forbidden_dependencies(package, knowledge_rules):
    forbidden = {"culprit-core"}
    if package not in {"culprit-read", DRIVER_STREAM}:
        forbidden.add("culprit-read")
    if package != DRIVER_STREAM:
        forbidden.add(DRIVER_STREAM)
    if package == "culprit-protocol":
        forbidden |= KNOWLEDGE_IO | {"keyring", "process-wrap", "ring"}
    if package in ENGINE_NEUTRAL_GRAPHS:
        forbidden |= SOURCES | PORTABLE_ENGINE_PACKAGES | {ROSTER_PACKAGE, KNOWLEDGE_ROSTER}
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
            for features in ((), ("default",), workspace.all_features(package)):
                workspace.reject_dependencies(package, features, rules[package])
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
    verify_host_packages(workspace)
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
            verify(package, features, rules[package], target=target)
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
    "ShownStatements",
    "SourceAcquisition",
    "Space",
    "StatementCounterBlock",
    "StatementCounters",
    "StatementPopulation",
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


def rust_function_body(syntax, name):
    declaration = re.search(rf"\bfn {re.escape(name)}\s*(?:<[^;{{}}]+?>)?\s*\([^;{{}}]*?\)[^;{{}}]*\{{", syntax)
    if not declaration:
        return ""
    end = after_balanced(syntax, declaration.end(), BRACES, "{")
    return syntax[declaration.end():end - 1]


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
    """Workspace's test counts the engines that registered each shared dataset. Keep its list complete."""
    rust = rust or RustSources(root)
    if not rust.strict:
        return
    model = root / "crates/culprit-protocol/src/dataset.rs"
    variants = _extract_pub_enum_variants(model.read_text(), "DatasetFields") or set()
    if "Native" not in variants or len(variants) < 2:
        raise RuntimeError(f"cannot identify the shared and native dataset variants in {model}")
    binding = root / "crates/culprit-core/src/telemetry/state.rs"
    if not re.search(
        r"\bpub type SnapshotDataset\s*=\s*culprit_protocol::DatasetFields<NativeDataset>\s*;",
        rust.read(binding).code,
    ):
        raise RuntimeError(f"SnapshotDataset must use the shared Protocol dataset inventory in {binding}")
    registry = root / "crates/culprit-workspace/src/registry.rs"
    verify_runtime_dataset_inventory(registry.read_text(), variants - {"Native"})


# Upper bounds for non-test code. --report prints the measured sites even when a bound is exceeded.
REFINE_VIEW_SWITCH_CEILING = 0
CHECK_ID_CEILINGS = {
    # (.check comparisons, other check-ID and plan-rule operations)
    "culprit-checks": (0, 0),
    "culprit-synthesis": (0, 0),
    "culprit-workspace": (0, 0),
    NATIVE_COLLECTOR: (0, 0),
}
CORE_HELPER_CALL_CEILING = 0
SPEC_VARIANT_CEILING = 0
PORTABLE_FIELD_CEILING = 0
CLI_DIRECT_STORE_CEILING = 0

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
CHECK_LIST = re.compile(r"\bcheck_list\s*!\s*\{")
LISTED_CHECK = re.compile(r"\b(\w+)\s*::\s*(\w+)\s*,")
OWN_CHECK = re.compile(r"\bOwnCheck\s*\{")
OWN_CHECK_FIELDS = re.compile(
    rf"\s*declaration\s*:\s*&\s*(?P<path>{PATH.pattern})\s*,.*\bobserved\s*:\s*(?P<observed>None|Some)\b", re.S)


CHECK_REQUIREMENTS = re.compile(r",\s*&\s*\[\s*Requirement\s*::\s*\w+")
ADDITIONAL_OBSERVATION = re.compile(r"\bRequirement\s*::\s*Additional\s*\(")


class RegisteredCheckDeclaration(NamedTuple):
    identity: str
    observation: bool


def lazy_check_initializer(syntax, declaration):
    init = re.compile(r"\s*=\s*LazyLock::new\(").match(syntax, declaration.end())
    if not init:
        return None
    return init.end(), after_balanced(syntax, init.end(), PARENTHESES, "(")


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


def own_check_registrations(path, syntax, *, source, offset=0):
    """An engine's own list registers a check with the declaration and the observation that `check!` would take."""
    registered = {}
    for entry in OWN_CHECK.finditer(syntax):
        position = offset + entry.start()
        fields = OWN_CHECK_FIELDS.match(syntax[entry.end():after_balanced(syntax, entry.end(), BRACES, "{") - 1])
        if not fields:
            raise RuntimeError(location(path, source, position, "unrecognized check in an engine's own list"))
        if fields["path"] in registered:
            raise RuntimeError(location(path, source, position, f"duplicate registered check {fields['path']}"))
        registered[fields["path"]] = position, fields["observed"] == "Some"
    return registered


def registrations(crates, rust, declarations):
    """Each module that registers checks, with the declarations that its paths can name."""
    for source in analysis_sources(crates):
        for path, body in rust.under(source / "checks"):
            for module in rust.modules[path]:
                if found := check_registrations(path, module.syntax, source=body, offset=module.offset):
                    yield path, body, found, imported_check_values(module, declarations)
    for manifest in sorted((crates / "engines").glob("*/knowledge/Cargo.toml")):
        package = declaration_crate(manifest)
        own = {("crate", *item[1:]): value for item, value in declarations.items() if item[0] == package}
        for path, body in rust.under(manifest.parent / "src"):
            for module in rust.modules[path]:
                if found := own_check_registrations(path, module.syntax, source=body, offset=module.offset):
                    yield path, body, found, imported_check_values(module, own)


def declaration_crate(manifest):
    data = tomllib.loads(manifest.read_text())
    return data.get("lib", {}).get("name") or data["package"]["name"].replace("-", "_")


def listed_checks(manifests, rust):
    """The ID of each entry in the owners' lists. The compiler proves that a declaration takes such an entry."""
    identities = {}
    for manifest in manifests:
        for path, code in rust.under(manifest.parent / "src"):
            if "check_list!" not in code:
                continue
            for module in rust.modules[path]:
                for call in CHECK_LIST.finditer(module.syntax):
                    end = after_balanced(module.syntax, call.end(), BRACES, "{")
                    if name := re.search(r"\benum\s+(\w+)", module.syntax[call.end():end]):
                        for entry, identity in re.findall(r'\b(\w+)\s*=\s*"([a-z0-9_-]+)"', module.body[call.end():end]):
                            identities[name[1], entry] = identity
    return identities


def check_declarations(crates, rust):
    """Only direct owner statics in Kit, Checks and Knowledge declare shipped checks."""
    declarations = {}
    manifests = [
        *(crates / "culprit-check-kit").glob("Cargo.toml"),
        *(crates / "culprit-checks").glob("Cargo.toml"),
        *(crates / "engines").glob("*/knowledge/Cargo.toml"),
    ]
    identities = listed_checks(manifests, rust)
    for manifest in sorted(manifests):
        package = declaration_crate(manifest)
        for path, code in rust.under(manifest.parent / "src"):
            if "CheckDecl" not in code:
                continue
            for module in rust.modules[path]:
                for declaration in CHECK_DECLARATION.finditer(module.surface):
                    key = (package, *module.name, declaration[1])
                    if key in declarations:
                        declarations[key] = None
                        continue
                    declarations[key] = registered_declaration(module, declaration, identities)
    return declarations, identities


def registered_declaration(module, declaration, identities):
    initializer = lazy_check_initializer(module.syntax, declaration)
    if not initializer:
        return None
    body, end = initializer
    listed = [identities[entry] for entry in LISTED_CHECK.findall(module.syntax, body, end) if entry in identities]
    if len(listed) != 1 or not CHECK_REQUIREMENTS.search(module.syntax, body, end):
        return None
    additional = ADDITIONAL_OBSERVATION.search(module.syntax, body, end)
    return RegisteredCheckDeclaration(listed[0], additional is not None)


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


def check_owners(crates, rust):
    """Follow each registered path to its unique declaration in the actual import scope."""
    owners = {}
    declarations, identities = check_declarations(crates, rust)
    for path, body, registered, imported in registrations(crates, rust, declarations):
        for name, (position, observed) in registered.items():
            declared = imported.get(path_parts(name))
            if not declared:
                raise RuntimeError(location(path, body, position, f"cannot identify the registered CheckDecl {name}"))
            if declared.observation != observed:
                raise RuntimeError(location(path, body, position, f"observation binding disagrees with {name}"))
            if declared.identity in owners:
                raise RuntimeError(location(path, body, position, f"duplicate registered check {declared.identity}"))
            owners[declared.identity] = {path}
    if rust.strict and not owners:
        raise RuntimeError("no production check IDs found in analysis checks")
    # The compiler proves this for the lists that Core's table names, but not for the list of a new engine.
    for (owner, entry), identity in identities.items() if rust.strict else ():
        if identity not in owners:
            raise RuntimeError(f"{owner}::{entry} ({identity}) is listed, but neither Core nor its engine registers it")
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
    owners = check_owners(crates, rust)
    for scope, (comparison_ceiling, operation_ceiling) in CHECK_ID_CEILINGS.items():
        comparisons, operations = [], []
        directories = analysis_sources(crates) if scope == "culprit-checks" else (crates / scope,)
        for directory in directories:
            for path, body in rust.under(directory):
                for field, offset, excerpt in check_id_operations(body, owners, path):
                    site = location(path.relative_to(root), body, offset, excerpt)
                    if field == "comparison":
                        comparisons.append(site)
                    else:
                        operations.append(site)
        yield "check-ID comparison", scope, comparison_ceiling, comparisons
        yield "other check-ID or rule operation", scope, operation_ceiling, operations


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
SPEC_RESULT_TRAITS = {("engines", "native"): "NativeEngineSpec"}
PRIMITIVE_TYPES = set("bool char str f32 f64 i8 i16 i32 i64 i128 isize u8 u16 u32 u64 u128 usize".split())
PORTABLE_STD_TYPES = {"Option": "option", "String": "string", "Vec": "vec", "Result": "result", "Box": "boxed"}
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


FRONT_DOOR_MANIFESTS = (
    "crates/culprit-cli/Cargo.toml", "crates/culprit-mcp/Cargo.toml",
    "app/src-tauri/Cargo.toml", "crates/culprit-archive-web/Cargo.toml",
)


NATIVE_ENGINE_OR_PRODUCT = re.compile(
    alternatives(
        set(ENGINE_BY_SPELLING) | PRODUCT_NAMES | {name for tag in PRODUCT_TAGS for name in tag_spellings(tag)}
        | {"SQL Server", "CockroachDB", "Percona", "Aurora", "HypoPG", "Kusto"}
    ),
    re.IGNORECASE,
)


def verify_front_door_ownership(root, rust=None):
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
    wide = (r"culprit_core|builtin_roster|builtin_subset|Engine|Roster|Profile|PROFILE"
            r"|ConnectionProfile|ReportingProfile|CapabilityProfile|CONNECTION|REPORTING|CAPABILITIES")
    profile_reference = re.compile(rf"\b(?:{wide})\b")
    for path in entries:
        source = mask_tokens((root / path).read_text(), literals=True)
        if forbidden := profile_reference.search(source):
            raise RuntimeError(f"{path}: narrow browser plan surface references {forbidden[0]}")

    crates = root / "crates"
    sources = set((crates / "culprit-plans/src").rglob("*.rs"))
    for portable in (crates / "engines").glob("*/portable/src"):
        for stem in ("plan", "dialect"):
            sources.update(portable.glob(f"{stem}.rs"))
            sources.update((portable / stem).rglob("*.rs"))
    for path in sorted(sources):
        source = without_native_browser_items(production_source(path.read_text()))
        # Quoting an identifier uses an enum variant without admitting an engine profile.
        code = mask_tokens(source, literals=True)
        code = re.sub(r"\bAdviceIdentifierQuote\s*::\s*Engine\b", "", code)
        if forbidden := profile_reference.search(code):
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
COLLECTOR_HOST_CYCLE_MODULES = ("fleet", "object_store", "outbox")
COLLECTOR_BINDING_CYCLE_MODULES = (
    "analytical", "capture", "collection_files", "delivery", "diagnostics", "fleet", "outbox", "qualifications",
    "record_verification", "service", "store_wiring", "synthesis", "verified_original",
)
COLLECTOR_HOST_MODULE_CYCLE_CEILING = 0
COLLECTOR_CAPTURE_TABLES = frozenset(
    "metadata captures batches range_heads diagnostic_pins capture_discard discarded_quarantines file_feed_heads".split()
)
# What each outbox owner's SQL may name. The repository declares the connection columns in the capture's row.
COLLECTOR_CAPTURE_OWNERS = {"repository": r"(?!file_feed_|connection_)\w+", "file_feeds": r"captures|file_feed_heads",
                            "connection_control": r"captures|connection_\w+"}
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
FILE_LOCK_OWNER = "crates/culprit-admission/src/durable_fs.rs"
FILE_LOCKS = {f"std::fs::File::{name}" for name in ("lock", "lock_shared", "try_lock", "try_lock_shared")}
REQUIRED_CLIPPY_DISALLOWED_METHODS = FILE_LOCKS.union(f"libc::{name}" for name in LIBC_PROCESS_FNS)
DISALLOWED_PROCESS_ALLOW_ATTR = re.compile(r"\bclippy\s*::\s*disallowed_(types|methods)\b")

# Where a read asks a server or a cloud service.
READING = ("crates/engines/", "crates/culprit-cloud/")
FOR_READING_TESTS = re.compile(r"/src/.*(?:test|fixture|scripted)")
# A read whose error is dropped: taken for one that found nothing, or for a value nobody asked for. An error put in place
# of another isn't dropped. A code alone drops the right that the login lacks.
DROPPED_READ = re.compile(
    r"\.await\s*\.(?!unwrap_or_else\(\|\w+\|\s*Err\()(?:unwrap_or\w*|map_or\w*|ok|is_ok\w*|iter|into_iter)\("
    # `let Ok(..) = read.await`, also after `if` or `&&`.
    r"|\blet\s+Ok\((?:[^=;{}]|=>|==)*=(?![=>])[^;{}]*?\.await\b(?!\s*\?)|\.\s*error_code\s*=(?!=)")
AWAITED_MATCH = re.compile(r"\bmatch\b[^;{}]*?\.await\s*\{")
# An arm for the error that only says "nothing" or a fixed value. One that names the gap has more to it.
SILENT_ARM = re.compile(r"\bErr\(_\w*\)\s*=>\s*(?:\{\s*\}|\{?\s*(?:return\s+)?(?:(?:Ok|Some)\()*(?:None|\(\)|true|false|\d[\w.]*"
                        r"|[\w:]+::(?:new|default)\(\)|vec!\[\])\)*\s*[,;}])")
# How many errors these files drop on purpose, because the unknown value gets its words elsewhere.
DROPPED_READS = {
    # A plan whose tables and types can't be proven is withheld as unavailable.
    "crates/engines/mssql/knowledge/src/plan_cache/reads/cached_statements/details.rs": 1,
    # The note says that the deadlock is undated, or may be older than the window.
    "crates/engines/mysql/knowledge/src/reads/acquire/deadlocks.rs": 2,
    # The process list also counts Culprit's sessions, and the summary says which part of a sample is missing.
    "crates/engines/mysql/knowledge/src/reads/acquire/pressure.rs": 4,
    # The reason why there are no plans says that the statement history couldn't be checked.
    "crates/engines/mysql/knowledge/src/reads/acquire/workload.rs": 1,
    # Not a read: a stop that nobody confirmed in time counts as unconfirmed.
    "crates/engines/mysql/provider/src/cancellation.rs": 1,
    # The note about plans says how many statements got none.
    "crates/engines/postgres/knowledge/src/reads/workload.rs": 2,
}
INSTANT_READER = "crates/culprit-model/src/wire_leaves.rs"
INSTANT_PARSER = re.compile(r"\b(?:parse_from_rfc3339|parse_rfc3339\w*|Rfc3339|parse\s*::\s*<\s*(?:chrono\s*::\s*)?DateTime|DateTime\b[\w\s:<>]*::\s*from_str)\b")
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


class RustWithoutUnitTests(RustSources):
    """Leaves out `#[cfg(test)]` code only: feature-gated code, including test-support, stays visible."""
    def read(self, path):
        if path not in self._text:
            masked = mask_tokens(path.read_text())
            code = blank_ranges(masked, _unit_test_only_ranges(masked))
            self._text[path] = RustText(code, code)
        return self._text[path]


def _non_unit_test_workspace_files(root, rust):
    if not hasattr(rust, "_non_unit_test_files"):
        sources = RustWithoutUnitTests(root.resolve(), strict=rust.strict)
        workspace_production_rust_paths(root.resolve(), sources)
        # Shared test support outside `crates` belongs to it too.
        rust._non_unit_test_files = {path.resolve(): sources.read(path).code for path in sources.modules}
    return rust._non_unit_test_files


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


def verify_test_support(manifest, relative, inherited):
    """Only a dev-dependency can enable the test launcher, or the way past the usual start of an engine's host package."""
    guarded = {"culprit-process", *(f"culprit-{owner.tag}-host" for owner in BUILTIN_MANIFEST.owners if owner.host)}
    toggles = {"test-support"} if manifest.get("package", {}).get("name") in guarded else set()
    workspace = manifest.get("workspace", {}).get("dependencies", {})
    entries = [(f"workspace.dependencies.{alias}", "workspace", alias, spec) for alias, spec in workspace.items()]
    entries.extend(dependency_entries(manifest))
    for site, section, alias, declaration in entries:
        spec = declaration if isinstance(declaration, dict) else {}
        shared = inherited.get(alias) if spec.get("workspace") else None
        name = shared.get("package", alias) if isinstance(shared, dict) else spec.get("package", alias)
        if name not in guarded:
            continue
        if relative == "crates/culprit-core/Cargo.toml":
            raise RuntimeError(f"{relative} [{site}]: culprit-core cannot depend on {name!r}")
        if section != "dev-dependencies" and "test-support" in spec.get("features", []):
            raise RuntimeError(f"{relative} [{site}]: {name} test-support is reserved for dev-dependencies")
        toggles |= {f"{alias}/test-support", f"{alias}?/test-support"}
    for feature, activation in manifest.get("features", {}).items():
        if toggles.intersection(activation):
            raise RuntimeError(f"{relative} [features.{feature}]: test-support is reserved for dev-dependencies")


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

    manifests, inherited = [], {}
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
        verify_test_support(manifest, rel, inherited)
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
            owned = {"methods"} if rel.as_posix() == FILE_LOCK_OWNER else set()
            if re.search(r"\b(?:allow|expect)\s*\(", body) and set(DISALLOWED_PROCESS_ALLOW_ATTR.findall(body)) - owned:
                message = "only culprit-process may suppress clippy::disallowed_types or disallowed_methods"
                raise RuntimeError(location(rel, syntax, attr.start(), message))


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


def verify_dropped_reads(root, rust):
    """A failed read that looks like an empty one tells a person that all is well."""
    for path in workspace_production_rust_paths(root, rust):
        relative = path.relative_to(root)
        if not relative.as_posix().startswith(READING) or FOR_READING_TESTS.search(relative.as_posix()):
            continue
        syntax = mask_tokens(rust.read(path).code, literals=True)
        found = [match.start() for match in DROPPED_READ.finditer(syntax)]
        for match in AWAITED_MATCH.finditer(syntax):
            end = after_balanced(syntax, match.end(), BRACES, "{")
            found += [arm.start() for arm in SILENT_ARM.finditer(syntax, match.end(), end)]
        allowed = DROPPED_READS.get(relative.as_posix(), 0)
        if len(found) < allowed:
            raise RuntimeError(f"{relative} drops fewer errors than its {allowed} in DROPPED_READS: {len(found)}. Lower the number")
        if len(found) > allowed:
            raise RuntimeError("\n".join(location(relative, syntax, at, "this read drops its error. Return it, or say in the "
                                                  "report what is missing (Coverage::read_rows, SourceFailure)") for at in sorted(found)))


def verify_instant_reader(root, rust):
    """A second reader of timestamps would accept other text than the first, so two clocks would sort differently."""
    for path in workspace_production_rust_paths(root, rust):
        relative, syntax = path.relative_to(root), mask_tokens(rust.read(path).code, literals=True)
        if relative.as_posix() != INSTANT_READER and (match := INSTANT_PARSER.search(syntax)):
            raise RuntimeError(location(relative, syntax, match.start(), "read an instant with culprit_model::time"))


ADAPTER_CAPTURE_USERS = re.compile(r"crates/(?:culprit-core|engines/[^/]+/host)/")
ADAPTER_CAPTURE_PASSED_ON = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+use\b[^;]*\badapter_capture\b")
COUNTED_BY_HAND = re.compile(r"\bStateSnapshotDescription\s*\{[^{}]*?\brecords\s*:[^,{}]*\blen\s*\(")


def verify_adapter_capture(root):
    """Core builds a capture only for an engine's adapter. Nobody else may call these functions, or give them a second name."""
    for path in sorted(path for folder in ("crates", "app/src-tauri", "tests") for path in (root / folder).rglob("*.rs")):
        relative = path.relative_to(root)
        if "target" in relative.parts or "adapter_capture" not in (text := path.read_text(encoding="utf-8")):
            continue
        syntax = mask_tokens(text, literals=True)
        foreign = None if ADAPTER_CAPTURE_USERS.match(relative.as_posix()) else re.search(r"\badapter_capture\b", syntax)
        if match := foreign or ADAPTER_CAPTURE_PASSED_ON.search(syntax):
            raise RuntimeError(location(relative, syntax, match.start(), "only an engine's host package uses culprit_core::adapter_capture"))


def verify_row_counts(root, rust):
    """`StateSnapshotDescription::of_rows` counts a capture's rows and refuses a number that doesn't fit. By hand it's cut off."""
    for path in workspace_production_rust_paths(root, rust):
        if match := COUNTED_BY_HAND.search(syntax := rust.read(path).code):
            raise RuntimeError(location(path.relative_to(root), syntax, match.start(), "StateSnapshotDescription::of_rows counts the rows"))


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


MASKING_FILES = ("crates/culprit-core/src/redact/**/*.rs", "crates/culprit-workspace/src/presentation/disclosure/*.rs",
                 *(f"crates/culprit-workspace/src/presentation/{name}.rs" for name in ("disclosure", "findings", "mask")))
UNDECIDED_FIELD = re.compile(r"[{,]\s*\.\.\s*\}|[{,]\s*\w+\s*:\s*_\w*\s*(?=[,}])")
MASKING_FUNCTION = re.compile(r"\bfn (?:\w*redact|withdraw|hide|record_definitions)\w*[^;{}]*\{")
UNDECIDED_FACT = re.compile(r"\b_\s*=>\s*(?:\{\s*\}|\(\)|(?:\w+::)*Keep\b)")


def verify_report_disclosure_exit(root, rust):
    projector = root / "crates/culprit-workspace/src/presentation/disclosure.rs"
    if projector.is_file():
        code = rust.read(projector).code
        syntax = mask_tokens(code, literals=True)
        if not re.search(r"\bpub\s+fn\s+report\s*\(", syntax):
            raise RuntimeError("crates/culprit-workspace/src/presentation/disclosure.rs: missing pub fn report")
        if not re.search(r"\blet\s+Report\s*\{", syntax):
            raise RuntimeError(
                "crates/culprit-workspace/src/presentation/disclosure.rs: missing exhaustive let Report destructuring"
            )
        # Sections copied from the original would need a masking of their own.
        if not re.search(r"\*\s*sections\s*=\s*shared_sections\s*\(", rust_function_body(syntax, "report")):
            raise RuntimeError("report disclosure must read its sections from the shared snapshot")
    elif rust.strict:
        raise RuntimeError("missing crates/culprit-workspace/src/presentation/disclosure.rs")
    # rustc makes a pattern name each field. These are the ways to name one, or skip it, without a decision.
    for path in (path for pattern in MASKING_FILES for path in root.glob(pattern) if "/tests" not in str(path)):
        code = rust.read(path).code
        if skipped := UNDECIDED_FIELD.search(mask_tokens(code, literals=True)):
            raise RuntimeError(location(path.relative_to(root), code, skipped.start(),
                                        "masking code must name every field: mask it, or pass it to `public`"))
    for path in (path for path in root.glob("crates/**/*.rs") if "test" not in str(path.relative_to(root))):
        code = rust.read(path).code
        syntax = mask_tokens(code, literals=True) if MASKING_FUNCTION.search(code) else ""
        for masking in MASKING_FUNCTION.finditer(syntax):
            if passed := UNDECIDED_FACT.search(syntax, masking.end(), after_balanced(syntax, masking.end(), BRACES, "{")):
                raise RuntimeError(location(path.relative_to(root), code, passed.start(),
                                            "masking code must name every fact that it lets pass"))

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
    return root / (f"crates/{NATIVE_COLLECTOR}/src/collector/mod.rs" if bindings
                   else "crates/culprit-workspace/collector-host/src/lib.rs")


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
    """Only the owners in COLLECTOR_CAPTURE_OWNERS issue SQL against the shared capture tables."""
    # A file's body already contains its inline modules. Unit-test-only fault injection was stripped by the loader.
    for path, code, module in (source for source in loaded if not source[2].offset):
        parts = module.name[1:3] if module.name[:1] == ("outbox",) and not workspace_bindings else ()
        owned = "|".join(COLLECTOR_CAPTURE_OWNERS[part] for part in parts if part in COLLECTOR_CAPTURE_OWNERS)
        for offset, sql in rust_string_literals(without_doc_attributes(code)):
            sql = sql.replace(r'\n', '\n').replace(r'\r', '\r').replace(r'\t', '\t').replace(r'\"', '"')
            sql = re.sub(r"/\*.*?\*/|--[^\n]*|'(?:''|[^'])*'", lambda match: (
                match[0] if match[0][1:-1].lower() in COLLECTOR_CAPTURE_TABLES else " "
            ), sql, flags=re.S)
            if not re.search(r"\b(?:SELECT|INSERT|REPLACE|DELETE|UPDATE|CREATE|DROP|ALTER|REFERENCES)\b"
                             r"|^\s*(?:FROM|JOIN|LEFT JOIN)\b", sql, re.I):
                continue
            sql = re.sub(r"""["'`\[\]]""", "", sql)
            names = [match[1].lower() for match in COLLECTOR_TABLE_REFERENCE.finditer(sql)]
            if "CREATE TABLE captures" not in sql:
                names += re.findall(r"\bconnection_(?:pending_json|empty_original|result_json)\b", sql)
            yield from (location(path.resolve().relative_to(root.resolve()), code, offset,
                                 f"{name} belongs to another owner in COLLECTOR_CAPTURE_OWNERS")
                        for name in names if not re.fullmatch(owned, name))


def collector_host_ceilings(root, rust):
    for scope, bindings in (("culprit-collector-host", False), (f"{NATIVE_COLLECTOR}::collector", True)):
        loaded = _load_collector_host_modules(_collector_root(root, bindings))
        edges = collector_host_module_edges(root, rust, loaded, workspace_bindings=bindings)
        yield "module cycle", scope, COLLECTOR_HOST_MODULE_CYCLE_CEILING, _collector_cycle_sites(edges)
        tables = list(collector_host_capture_table_sites(root, loaded, workspace_bindings=bindings))
        yield "capture table outside repository", scope, 0, tables


def _collector_cycle_sites(edges):
    sites = []
    for component in strongly_connected_cycles(edges):
        witnesses = [edge for source in component for target, edge in sorted(edges.get(source, {}).items())
                     if target in component]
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


def masking_hash_sites(root, rust):
    """Masking code leaves no digest of what it hides, since a guess can confirm one."""
    for path in workspace_production_rust_paths(root, rust):
        rel = path.relative_to(root)
        masking = ("redact" in rel.parts or rel.stem in {"redact", "file_identity"}
                   or rel == Path("crates/culprit-workspace/src/presentation/mask.rs"))
        # Knowledge and Protocol check a receipt's digest with Model's function and own no other one.
        if not masking and "knowledge" not in rel.parts and "culprit-protocol" not in rel.parts:
            continue
        code = rust.read(path).code
        syntax = mask_tokens(without_doc_attributes(code), literals=True)
        words = r"\b(?:Sha256|sha2|Hmac|hmac|DefaultHasher)\b|\bsha256\s*\("
        for match in re.finditer(words + (r"|\bdigest\s*(?:\(|as\b)" if masking else ""), syntax):
            yield location(rel, code, match.start(), "a hidden value must leave no digest")


def architecture_ceilings(root, rust=None):
    rust = rust or RustSources(root)
    crates = root / "crates"
    if rust.strict:
        for directory in sorted(CHECK_ID_CEILINGS.keys() | {"culprit-core/src"}):
            if not any(rust.under(crates / directory)):
                raise RuntimeError(f"no production Rust sources in required ceiling scope crates/{directory}")
        if not (root / "Cargo.toml").is_file():
            raise RuntimeError("missing workspace Cargo.toml")
        if not (crates / "culprit-cli/Cargo.toml").is_file():
            raise RuntimeError("missing ceiling input crates/culprit-cli/Cargo.toml")
    yield "check-ID string switch forbidden", "culprit-checks/src/{refine,views}", REFINE_VIEW_SWITCH_CEILING, list(legacy_switch_sites(root, rust))
    yield from check_id_ceilings(root, rust)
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
    yield "hash in masking code", "workspace", 0, list(masking_hash_sites(root, rust))
    yield "raw process spawn", "workspace", RAW_PROCESS_SPAWN_CEILING, raw_process_spawn_sites(root, rust)
    yield from core_model_ceilings(root, rust)
    yield "direct concrete store", "culprit-cli", CLI_DIRECT_STORE_CEILING, cli_store_sites(root)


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
CONSTANT_ITEM = re.compile(r"\bconst\s+fn\b|\b(?:const|static)\s+\w+\s*:")


def verify_declared_source_descriptors(root, rust):
    """A reader that builds its own `Source` can record an outcome under a name no list declares. Macro calls stay unseen."""
    for source in sorted(root.glob("crates/engines/*/*/src")):
        for path, code in rust.under(source.parent):
            syntax = mask_tokens(code, literals=True)
            for literal in SOURCE_DESCRIPTOR_LITERAL.finditer(syntax):
                for at in (literal.start(), *reversed(_enclosing_brace_chain(syntax, literal.start()))):
                    header = syntax[max(syntax.rfind(mark, 0, at) for mark in ";{}") + 1:at]
                    if CONSTANT_ITEM.search(header):
                        break
                    if re.search(r"\bfn\b", header):
                        raise RuntimeError(location(path.relative_to(root), code, literal.start(), "use a declared source"))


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
    route = root / "crates/culprit-native-collector/src/collector/native_capture.rs"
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


def verify_family_catalog_sql(root, rust):
    native = re.compile(
        r"\b(?:yb_table_properties|pg_total_relation_size|pg_get_indexdef)\s*\("
        r"|\bFROM\s+(?:pg_catalog\.)?(?:pg_sequences|pg_stat_subscription_stats|pg_stat_database_conflicts)\b"
    )
    for engine, label in (("postgres", "PostgreSQL"), ("yugabyte", "YugabyteDB")):
        provider = root / "crates/engines" / engine / "provider"
        if not (provider / "src/lib.rs").is_file():
            continue
        for path, code in rust.under(provider):
            if match := native.search(code):
                raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                            f"{label} catalog SQL belongs to its Knowledge declaration"))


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
            if match := catalog_projections.search(masked):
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
    history = core / "telemetry/counter_history/mysql"
    fields = re.compile(r'"(?:counter_member|Connection_errors_max_connections|Uptime_since_flush_status|'
                        r'first_seen_us|mysql\.rows-examined)"')
    for path, code in rust.under(history) if history.is_dir() else ():
        if match := fields.search(code):
            raise RuntimeError(location(path.relative_to(root), code, match.start(),
                                        "MySQL native history interpretation belongs to Knowledge"))
    provider = root / "crates/engines/mysql/provider/src"
    if (provider / "lib.rs").is_file():
        for path, code in rust.under(provider):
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
    native_read = re.compile(r'"(?:native_values|has_definition)"|\bpg_catalog\.row_security_active\(')
    for crate in ("culprit-pgwire-host", "engines/postgres/provider", "engines/yugabyte/provider"):
        directory = root / "crates" / crate / "src"
        if not (directory / "lib.rs").is_file():
            continue
        for path, code in rust.under(directory):
            if match := native_read.search(code):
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
            if unused := Counter(BROWSER_CATALOG_RAW.get(relative, ())) - accesses:
                raise RuntimeError(f"{relative}: remove the unused browser catalog exceptions {sorted(unused.elements())}")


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


# A development script hands the first to rustc, and a test the others.
BUILT_WITHOUT_CARGO = ("crates/culprit-process/src/fixture/launcher.rs",
                       "crates/culprit-model/engine-owners-derive/tests/fixtures/")


VERDICT_OWNER = Path("crates/culprit-checks")
VERDICT_TYPES = {
    # Declares the type, and refuses a saved row that claims more than it holds.
    "crates/culprit-model/src/derived_diagnosis.rs",
    "crates/culprit-protocol/src/derived_diagnosis/participants.rs",
    # Saves the verdict that the judge made.
    "crates/culprit-protocol/src/derived_diagnosis.rs",
    "crates/culprit-protocol/src/derived_diagnosis/case.rs",
    "crates/culprit-protocol/src/derived_diagnosis/explanation.rs",
}
# Everybody can pass a status or a verdict on. Naming one of its values, or a new name for the type, would make one.
VERDICT_NAMES = re.compile(r"\bCaseVerdict\b|\bDerivedAttributionStatus\s*(?:::|as\b)")
VERDICT_MADE = re.compile(r"(?<!\bstruct )(?<!\blet )\bCaseVerdict\s*\{")
# Core puts the rows of a scan, a live view or a capture together and has their case judged. Whoever shows it gets the
# answer with them. A second caller would have to choose the rows again, and could get another answer.
CASE_OWNERS = {VERDICT_OWNER, Path("crates/culprit-core")}
CASE_BUILT = re.compile(r"\b(?:CaseExplanation|JudgedExplanation)\b|\bcase\s*::\s*(?:live|scan|finding|Case)\b"
                        r"|\.\s*judge\s*\(")


def modules_outside(root, rust, owners=()):
    """Every module that ships, with its package and path, except those of the packages that own the rule."""
    for crate in sorted({manifest.parent for manifest in (root / "crates").rglob("Cargo.toml")}
                        | {root / "app/src-tauri"}):
        if crate.relative_to(root) in owners or not (crate / "Cargo.toml").is_file():
            continue
        rust.load_crate(crate)
        for (loaded, _), modules in rust.target_modules.items():
            for module in modules if loaded == crate else ():
                relative = module.path.relative_to(root)
                if relative.parts[0] != "tests":  # Saved captures that several crates' tests share.
                    yield crate.relative_to(root), relative, module


def refuse_found(found, relative, module, rust, reason):
    if found:
        raise RuntimeError(location(relative, rust.read(module.path).code, module.offset + found.start(), reason))


def verify_verdict_owner(root, rust):
    """One place decides who is responsible and how sure that is. Every store, view and engine shows what it decided."""
    for crate, relative, module in modules_outside(root, rust, {VERDICT_OWNER}):
        names = VERDICT_MADE if relative.as_posix() in VERDICT_TYPES else VERDICT_NAMES
        refuse_found(names.search(module.syntax), relative, module, rust,
                     "only culprit-checks decides how much is known about a case; pass its verdict on")
        refuse_found(crate not in CASE_OWNERS and CASE_BUILT.search(module.syntax), relative, module, rust,
                     "this builds an answer of its own; show the case that Core had judged")


# A reader's scope leaves values and digests out of what is written in it. Only what writes answers opens one: a record
# that a store got from there would lack them for good.
READER_OWNERS = {Path("app/src-tauri"), *(Path("crates") / f"culprit-{name}" for name in
                                          ("model", "workspace", "cli", "mcp", "archive-web", "wasm"))}
# `with_engine_presentation` only names the engine of a scope that is open.
READER_SCOPE = re.compile(r"\b(?:with_(?:roster_)?presentation(?:_map)?|present_json_\w+|for_any_reader)\b")


def verify_reader_scopes(root, rust):
    """Whoever stores a record writes it whole."""
    for _, relative, module in modules_outside(root, rust, READER_OWNERS):
        refuse_found(READER_SCOPE.search(module.syntax), relative, module, rust,
                     "this writes for a reader; return the record and let a surface write it")


# A written digest of an original confirms a guess of a value in it, so its type is `OriginalDigest`, which withholds
# itself. The digests here are plain text on purpose, each with its reason. An entry is a type and its field.
PLAIN_DIGESTS = {
    "only a store and its delivery read it": {
        "BatchManifest.sha256", "BodyVersion.digest", "CaptureContext.manifest_sha256", "CommitIndex.manifest_digest",
        "DiagnosticHead.manifest_digest", "OriginalHistoryPointer.manifest_digest", "PartialFile.sha256",
        "PublicSourceReadStage.content_sha256", "Publication.manifest_digest", "RangeManifest.capture_manifest_sha256",
        "RowReceipt.payload_digest", "RowReceipt.record_id", "SlowBody.digest", "StagedBatch.sha256",
    },
    "it covers a text whose values are masked": {
        "DefinitionPayload.sha256", "MssqlExecutionOperators.plan_sha256", "Sql.sha256", "StatementFamily.text_digest",
        "StatementId.text_digest", "WarehouseArtifactQuery.expected_sql_sha256", "WarehouseArtifactText.sha256",
        "WarehouseArtifactTextCursor.payload_sha256",
    },
    "a server makes it of a statement without its values": {
        "DigestRow.digest", "DigestRow.digest_text", "HistogramRow.digest", "SummaryRow.digest",
    },
    "it covers names, IDs or the shape of a plan": {
        "ClickHouseOperatorShape.fingerprint", "MssqlAgentCapability.columns_sha256",
        "SynthesisEngines.owners_sha256", "WorkName.sha256",
    },
    "it covers what Culprit itself wrote": {
        "BuiltinRecipeSafety.templates_sha256", "CaptureContext.schema_digest",
        "CollectorConnectionDescription.snapshot_sha256", "Contract.schema_digest", "DeploymentAssets.schema_digest",
        "IncidentCandidateCursor.request_sha256", "PublicObservation.snapshot_sha256",
        "QueryHelperBinding.schema_digest",
    },
    "it has a secret key": {"AuditEntry.sql_fingerprint"},
    "it is hashed again and never written": {"PayloadBinding.native_sha256", "Representation.sha256"},
}
WRITTEN_TYPE = re.compile(r"#\[derive\([^\]]*\bSerialize\b[^\]]*\)\][^{;]*?\b(?:struct|enum)\s+(\w+)[^{;]*\{")
PLAIN_DIGEST = re.compile(r"\b(\w*(?:sha256|digest|md5|fingerprint|definition_version|record_id)\w*)\s*:\s*(?:Option\s*<\s*)?(?:&\s*(?:'\w+\s*)?)?"
                          r"(?:culprit_model\s*::\s*)?(?:String|str|Digest|Value)\b")


def verify_original_digests(root, rust):
    """A digest of an original withholds itself, so a new one has that type or says why it needs none."""
    unseen = {name for names in PLAIN_DIGESTS.values() for name in names}
    allowed = frozenset(unseen)
    for _, relative, module in modules_outside(root, rust):
        for written in WRITTEN_TYPE.finditer(module.syntax):
            end, depth = written.end(), 1
            while depth and end < len(module.syntax):
                depth += {"{": 1, "}": -1}.get(module.syntax[end], 0)
                end += 1
            for field in PLAIN_DIGEST.finditer(module.syntax, written.end(), end):
                name = f"{written[1]}.{field[1]}"
                unseen.discard(name)
                refuse_found(name not in allowed and field, relative, module, rust,
                             f"{name} is written as plain text; if it covers a row, a capture or a text with values, its "
                             "type is OriginalDigest, otherwise PLAIN_DIGESTS says why")
    return unseen


# A name covers what every reader sees of the references in it (`capture_id`, `Digest::id`). A digest there would cover the
# hidden values too, and each guess of one would give another name. These functions make a name of references and show it.
SHOWN_NAMES = {Path("crates") / path: names for path, names in {
    "culprit-protocol/src/custody.rs": {"key"}, "culprit-protocol/src/diagnostic_capture.rs": {"work_key"},
    "culprit-protocol/src/derived_diagnosis/description.rs": {"expected_analysis_id"},
    "culprit-protocol/src/diagnostic_revision.rs": {"expected_id"},
    "culprit-protocol/src/diagnostic_revision/history.rs": {"episode_id"},
    "culprit-protocol/src/diagnostic_revision/investigations.rs": {"key", "population_stage_key"},
    "culprit-protocol/src/activity/focus.rs": {"focus_key"}, "culprit-protocol/src/recipes/cost.rs": {"key"},
    "culprit-core/src/collector_diagnostics.rs": {"step_id"}, "culprit-core/src/telemetry/investigations.rs": {"id"},
    "culprit-core/src/telemetry/source_read.rs": {"key"}, "culprit-warehouse/src/replay/artifacts/text.rs": {"binding"},
    "engines/mssql/knowledge/src/request_work/page_waits.rs": {"task_population_focus_key"},
    "engines/mssql/knowledge/src/request_work/page_waits/focus/holders.rs": {"encoded_key"},
    "engines/mssql/knowledge/src/request_work/page_waits/focus/writers.rs": {"encoded_key"},
    "engines/postgres/knowledge/src/transaction_metadata.rs": {"key"},
}.items()}
PROOF_MADE = re.compile(r"\b(?:Digest\s*::\s*(?:json|sha256)|\w*digest|hash)\s*\(")


def verify_shown_names(root, rust):
    """An ID that somebody is shown never covers a digest, so nobody can try values on it."""
    unseen = {f"{path} {name}" for path, names in SHOWN_NAMES.items() for name in names}
    for _, relative, module in modules_outside(root, rust):
        for name in SHOWN_NAMES.get(relative, ()):
            for made in re.finditer(rf"\bfn\s+{name}\b[^;{{]*\{{", module.syntax):
                unseen.discard(f"{relative} {name}")
                end = after_balanced(module.syntax, made.end(), BRACES, "{")
                refuse_found(PROOF_MADE.search(module.syntax, made.end(), end), relative, module, rust,
                             f"{name} is shown and would cover hidden values; make it with capture_id or Digest::id")
    return unseen


def verify_every_rust_file_is_compiled(root):
    """A rebase can leave a file in a folder that moved, or a test file that `tests/all.rs` doesn't list."""
    rust = RustSources(root, strict=True, include_tests=True)
    rust.under(root / "crates")
    rust.load_crate(root / "app/src-tauri")
    for path in boundary_source_files(root):
        rel = path.relative_to(root).as_posix()
        if path not in rust.modules and not rel.startswith(BUILT_WITHOUT_CARGO):
            raise RuntimeError(f"{rel}: no package compiles this file; declare its module, move it or delete it")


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


LOCATOR_DECISION = re.compile(
    r"\bmatch\b[^;{]*\.\s*(?:locator|code_rule)\s*\(\s*\)|"
    r"\.\s*(?:locator|code_rule|message_source)\s*\(\s*\)[^;{,]*?(?:[!=]=|\.\s*(?:starts_with|ends_with|contains|eq)\b)|"
    r"\b(?:error|err|failure|cause|problem)\s*\.\s*message\s*\.\s*(?:starts_with|ends_with|contains)\b"
)
# The saved rule is all that is left of the reason why a capture was quarantined. The other one reads a cloud's answer.
RULE_READER = "crates/culprit-collector/src/quarantine.rs"
FOREIGN_TEXT_READER = "crates/culprit-cloud/src/metrics/azure.rs"


def verify_no_decision_by_name(root, rust, names):
    """What an error means is its type. The name of its place and its text are for people, and both may change."""
    for path in sorted(rust.modules):
        rel = path.relative_to(root)
        body = rust.read(path).code
        syntax = mask_tokens(body, literals=True)
        decision = LOCATOR_DECISION.search(syntax)
        if decision and rel.as_posix() != FOREIGN_TEXT_READER:
            site = location(rel, body, decision.start(), "")
            raise RuntimeError(f"decision by the name or the text of an error at {site}; give the error a type")
        if not names or rel.as_posix() == RULE_READER:
            continue
        calls = [(call.start(), after_balanced(syntax, call.end(), TOKEN_GROUP_END[call[1]], call[1]))
                 for call in LOCATE_ERROR.finditer(syntax)]
        for literal in RUST_TOKENS.finditer(body):
            named = literal[0].strip('"') in names
            if named and not any(start < literal.start() < end for start, end in calls):
                site = location(rel, body, literal.start(), literal[0])
                raise RuntimeError(f"name of an error outside locate_error! at {site}; give the error a type")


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
    verify_no_decision_by_name(root, rust, seen)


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
    verify_shared_analysis_policy(root, rust)
    verify_core_report_bindings(root, rust)
    verify_cli_roster(root, rust)
    verify_dataset_owners(root, rust)
    verify_capture_type_ownership(root, rust)
    verify_capture_registrations(root, rust)
    verify_declared_source_descriptors(root, rust)
    # Source fragments in the unit fixtures have no resolved Cargo graph.
    if rust.strict:
        verify_every_rust_file_is_compiled(root)
        driver_safety_inputs.synchronize(root)
    verify_clickhouse_read_ownership(root, rust)
    verify_sqlite_read_ownership(root, rust)
    verify_family_catalog_wire_binding(root, rust)
    verify_family_catalog_sql(root, rust)
    verify_family_fact_ownership(root, rust)
    verify_mysql_native_ownership(root, rust)
    verify_family_read_ownership(root, rust)
    verify_pgwire_drivers(root, rust)
    verify_driver_reads(root, rust)
    verify_error_locators(root, rust=rust)
    verify_native_failure_text(root, rust)
    verify_front_door_ownership(root, rust)
    verify_process_spawn_boundary(root, rust)
    verify_http_agent_boundary(root, rust)
    verify_dropped_reads(root, rust)
    verify_instant_reader(root, rust)
    verify_adapter_capture(root)
    verify_row_counts(root, rust)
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
    verify_verdict_owner(root, rust)
    verify_reader_scopes(root, rust)
    if (gone := verify_shown_names(root, rust)) and rust.strict:
        raise RuntimeError(f"SHOWN_NAMES lists functions that are gone: {sorted(gone)}")
    if (gone := verify_original_digests(root, rust)) and rust.strict:
        raise RuntimeError(f"PLAIN_DIGESTS names fields that are gone: {', '.join(sorted(gone))}")
    native_selector = verify_native_spec_boundary(root, rust)
    if rust.strict or (root / ROSTER_PATH / "engines.toml").is_file():
        verify_portable_profile_boundary(root, rust)
    verify_ceilings(root, rust=rust)

    verify_source_id_literals(root, rust)
    verify_archive_delivery(root, rust)
    verify_engine_neutral_checks(root, rust)
    verify_native_variant_owners(root, rust)
    verify_native_dispatch_sites(root, rust, native_selector)
    verify_typed_capture_envelopes(root, rust)
    verify_portable_ui_ownership(root)
    verify_workspace_default_features(root)
    verify_ownership_ratchets(root, rust)
    verify_rust_source_includes(root)
    verify_test_workspaces(root, boundary_source_files(root))
    print("semantic boundaries: FindingFacts, source-IDs, fail-closed archive-web, and profile ratchets verified")


def verify_source_id_literals(root, rust):
    # Forbid raw provider source-ID literals in core diagnostics, dashboard views, and UI views/components.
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


def verify_archive_delivery(root, rust):
    # Fail-closed archive-web API & strict script CSP (no demoApi fallback, no inline <script> injection).
    archive_ts = root / "app/src/lib/api/archive-web.ts"
    if archive_ts.is_file():
        verify_archive_demo_boundary(archive_ts, root)
    for path in legacy_rust_files(root / "crates/culprit-archive-web/src"):
        body = rust.read(path).raw
        if "<script" in body or "script-src 'self' 'unsafe-inline'" in body:
            rel = path.relative_to(root).as_posix()
            raise RuntimeError(f"inline script or unsafe-inline script CSP forbidden in {rel}")


def engine_fact_patterns():
    return engine_fact_pattern(), {owner: engine_fact_pattern(owner) for owner in ENGINE_DIRS}


def verify_engine_neutral_checks(root, rust):
    # Zero <Engine>Fact leaks outside <engine>/ directories in culprit-checks.
    engine_fact_re, other_engine_fact_res = engine_fact_patterns()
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
            if engine_fact_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references engine-specific facts outside <engine>/; move to <engine>/")


def verify_native_variant_owners(root, rust):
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
                  "culprit-synthesis", "culprit-warehouse", "culprit-cli", "culprit-mcp", "culprit-workspace", NATIVE_COLLECTOR):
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


def verify_native_dispatch_sites(root, rust, native_selector):
    engine_fact_re, other_engine_fact_res = engine_fact_patterns()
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
        if rel == "crates/culprit-core/src/facts/mod.rs":
            for lineno, line in enumerate(body.splitlines(), 1):
                if fact_variant_re.search(line):
                    raise RuntimeError(
                        f"{rel}:{lineno} inspects <Engine>Fact variants directly; delegate to facts/<engine>/"
                    )
            continue
        for lineno, code in enumerate(body.splitlines(), 1):
            if engine_fact_re.search(code):
                raise RuntimeError(f"{rel}:{lineno} references engine-specific facts outside <engine>/; move to <engine>/")


def verify_typed_capture_envelopes(root, rust):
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
        ("crates/culprit-protocol/src/collection_selection.rs", "SnapshotInput", {"Source", "Focused", "Target", "After"}),
        ("crates/culprit-core/src/telemetry/observation.rs", "CollectionSelection", STRUCTURAL_COLLECTION_SELECTIONS),
        ("crates/culprit-core/src/telemetry/recipes.rs", "RecipeSelector", STRUCTURAL_RECIPE_SELECTORS),
        ("crates/culprit-core/src/telemetry/source_read/question.rs", "SourceReadQuestion",
         ENGINE_VARIANTS | {"ReadableSecondaryRecovery"}),
        ("crates/culprit-core/src/telemetry/source_read.rs", "SourceReadPrerequisite",
         ENGINE_VARIANTS | {"ObservedReadableSecondaryReader"}),
        ("crates/culprit-core/src/telemetry/source_read.rs", "SourceReadAnswer",
         ENGINE_VARIANTS | {"ReadableSecondaryRecovery"}),
        ("crates/culprit-core/src/telemetry/focus/question.rs", "DiagnosticFocus",
         {"RecordedExecution", "SourceRead", "CurrentRequestWork", "Blocking", "Engine"}),
        ("crates/culprit-core/src/telemetry/recipes.rs", "FocusedRecipeKind",
         {"RecordedExecution", "MaintenanceProgress", "CurrentRequestWork", "Blocking"} | ENGINE_VARIANTS),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalCaptureAnalysisKind",
         {"IncidentHistory", "SourceOverhead", "QueryWaitFragments", "RuntimeFragments", "ConnectionOutcomes",
          "Jobs", "Replication", "CurrentRequestWork", "StatementWork", "MaintenanceProgress", "Storage",
          "Blocking", "SessionCensus", "CatalogObjects", "CatalogMeasurements", "Engine"} | ENGINE_VARIANTS),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalCaptureReadPlan",
         {"IncidentHistory", "SourceOverhead", "ResourceSamples", "Replication", "Activity", "QueryRuntime",
          "QueryWaits", "Snapshot", "Blocking"}),
        ("crates/culprit-workspace/src/local_captures.rs", "LocalCapturedAnalysis",
         {"IncidentHistory", "SourceOverhead", "QueryWaitFragments", "RuntimeFragments", "Replication",
          "Snapshot", "Blocking", "SessionCensus", "Catalog"} | ENGINE_VARIANTS),
        ("crates/culprit-core/src/local_capture_analysis.rs", "LocalSnapshotReport",
         {"ConnectionOutcomes", "Jobs", "CurrentRequestWork", "StatementWork", "MaintenanceProgress",
          "Storage", "Engine"} | ENGINE_VARIANTS),
        ("crates/culprit-protocol/src/capture.rs", "SourceCompletionFields", STRUCTURAL_SOURCE_COMPLETIONS),
        ("crates/culprit-protocol/src/capture.rs", "ObservationFrame", {"Snapshot", "History"}),
        ("crates/culprit-protocol/src/capture.rs", "CollectionReadFields", {"Page", "Stopped"}),
    ):
        enum_file = root / enum_rel
        if enum_file.is_file():
            variants = _extract_pub_enum_variants(rust.read(enum_file).raw, enum_name)
            if variants is not None and (extra := sorted(variants - allowed_variants)):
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


def verify_portable_ui_ownership(root):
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


def verify_workspace_default_features(root):
    # Cargo < 1.86 compatibility (used by cargo-deny-action): member manifests cannot set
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


def _iter_ratchet_targets(root, specs, strict):
    for rel in specs:
        target = root / rel
        if strict and not target.exists():
            raise RuntimeError(f"{rel} is gone, so its ownership rule checks nothing; point the rule at the new place")
        yield from (target,) if target.is_file() else legacy_rust_files(target)


def verify_ownership_ratchets(root=ROOT, rust=None):
    rust = rust or RustSources(root)

    def check_forbidden(specs, pattern, message_fmt):
        for path in _iter_ratchet_targets(root, specs, rust.strict):
            rel = path.relative_to(root).as_posix()
            syntax = mask_tokens(without_doc_attributes(rust.read(path).code), literals=True)
            for lineno, line in enumerate(syntax.splitlines(), 1):
                if match := pattern.search(line):
                    raise RuntimeError(message_fmt.format(rel=rel, lineno=lineno, token=match[0]))

    # Core analysis/refine.rs and analysis/support/** stay 100% engine-neutral in production code.
    check_forbidden(
        ("crates/culprit-core/src/analysis/refine.rs", "crates/culprit-core/src/analysis/support"),
        re.compile(
            r"\b(?:engine_ids|SnapshotNative"
            r"|(?:Postgres|Mysql|Mssql|Yugabyte|ClickHouse|Clickhouse|Sqlite)\w*"
            r"|culprit_(?:postgres|mysql|mssql|yugabyte|clickhouse|sqlite)\w*)\b"
        ),
        "{rel}:{lineno} references engine-specific token {token} in engine-neutral Core refine/support",
    )

    # Workspace connstr and import resolve engines strictly through Roster profiles.
    check_forbidden(
        (
            "crates/culprit-workspace/src/connstr.rs",
            "crates/culprit-workspace/src/import.rs",
            "crates/culprit-workspace/src/import",
        ),
        re.compile(r"\b(?:engine_ids|culprit_[a-z0-9_]+_portable)\b"),
        "{rel}:{lineno} bypasses Roster profiles via {token} in Workspace connstr/import",
    )

    # Workspace native_logs and file_feeds never import provider crates or match EngineFact directly.
    check_forbidden(
        (
            "crates/culprit-workspace/src/native_logs",
            "crates/culprit-native-collector/src/collector_service/file_feeds",
        ),
        re.compile(r"\b(?:culprit_[a-z0-9_]+_provider|EngineFact)\b"),
        "{rel}:{lineno} couples Workspace native_logs/file_feeds to {token}",
    )

    # Collector diagnostics writer and investigation planner stay free of hardcoded MSSQL page-wait coupling.
    check_forbidden(
        (
            "crates/culprit-native-collector/src/collector/diagnostics/store/writer.rs",
            "crates/culprit-native-collector/src/collector/fleet/investigations/planning.rs",
            "crates/culprit-native-collector/src/collector/fleet/investigations/planning",
        ),
        re.compile(r"\b(?:focused_page_wait|page_wait_writers|plan_page_task_holder_focus)\b"),
        "{rel}:{lineno} hardcodes MSSQL page-wait coupling {token} in collector diagnostics/fleet",
    )

    verify_archive_presentation(root, rust)
    verify_archive_http(root, rust)


def verify_source_only(*, overlay=None):
    verify_lower_transport_manifests()
    verify_semantic_boundaries(strict=True)
    guard = runpy.run_path(str(WAREHOUSE_GUARD))
    knowledge_rules = list(final_knowledge_rules(ROOT))
    workspace = guard["Workspace"](ROOT, overlay)
    verify_final_manifest_graphs(workspace, FINAL_ROOTS | STORES | RECOVERY, knowledge_rules)
    verify_host_packages(workspace)
    verify_isolated_source_manifests(workspace)
    verify_sqlite_knowledge_manifests(workspace, knowledge_rules)
    verify_warehouse_reader_manifests(guard, workspace)
    verify_final_source(ROOT, RustSources(ROOT, strict=True), knowledge_rules)
    verify_browser_catalog_sources()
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
