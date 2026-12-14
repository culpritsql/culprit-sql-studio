#!/usr/bin/env python3
"""Check the workspace-only normal and build dependency boundary of warehouse read features.

Cargo compilation and `cargo tree --edges normal,build` remain the authoritative resolved dependency checks.
This small manifest check catches accidental feature/dependency regressions without building or resolving crates.
Reader graphs exclude dev dependencies. The separate Tokio ownership check covers every declaration,
including test fixtures. Neither check reads credentials or opens a source or warehouse.
"""
from __future__ import annotations
import argparse
import copy
from pathlib import Path
import tomllib
import unittest

# These services operate on the caller's runtime and do not open sockets or spawn processes.
RUNTIME_CONSUMERS = ("culprit-admission", "culprit-core", "culprit-driver-stream", "culprit-evidence", "culprit-notify", "culprit-read",
                     "culprit-synthesis", "culprit-warehouse")
FORBIDDEN = frozenset({"culprit-driver-stream", "culprit-collector", "culprit-collector-host", "culprit-mssql-provider", "culprit-postgres-provider", "culprit-yugabyte-provider", "culprit-mysql-provider", "culprit-sqlite-provider", "culprit-clickhouse-provider", "culprit-pgwire", "culprit-auth-aws", "culprit-auth-azure", "rusqlite", "tempfile"})
ADAPTERS = ("culprit-store-adx", "culprit-store-clickhouse", "culprit-blob-azure", "culprit-blob-s3")
WRITER_FEATURES = (
    (("store-adx", "recovery-azure"), "culprit-store-adx", "culprit-blob-azure"),
    (("store-clickhouse", "recovery-s3"), "culprit-store-clickhouse", "culprit-blob-s3"),
)
READ_FEATURES = (
    ("evidence",),
    ("warehouse-adx", "evidence-azure"),
    ("warehouse-adx", "evidence-s3"),
    ("warehouse-clickhouse", "evidence-azure"),
    ("warehouse-clickhouse", "evidence-s3"),
    ("warehouse-adx", "warehouse-clickhouse", "evidence-azure", "evidence-s3"),
)


def selected_adapters(features):
    return {
        adapter for adapter in ADAPTERS
        if adapter.replace("culprit-store-", "warehouse-").replace("culprit-blob-", "evidence-") in features
    }


class Workspace:
    def __init__(self, root: Path, overlay: Path | None = None):
        self.root = root
        self.overlay = overlay
        workspace = self.load(Path("Cargo.toml"))["workspace"]
        self.workspace = workspace["dependencies"]
        self.packages = {}
        # Include composition roots outside crates/, including the desktop app.
        patterns = {"crates/**/Cargo.toml"} | {
            f"{member}/Cargo.toml" for member in workspace.get("members", ())
        }
        paths = {
            path.relative_to(base)
            for base in (root, overlay) if base is not None
            for pattern in patterns for path in base.glob(pattern) if path.is_file()
        }
        for rel in sorted(paths):
            manifest = self.load(rel)
            self.packages[manifest["package"]["name"]] = manifest
    def load(self, path):
        selected = self.overlay / path if self.overlay and (self.overlay / path).exists() else self.root / path
        return tomllib.loads(selected.read_text())
    def dependencies(self, package, *, include_dev=False):
        kinds = ("dependencies", "build-dependencies")
        if include_dev:
            kinds += ("dev-dependencies",)
        manifest = self.packages[package]
        merged = {}
        # Consider all target conditions. Declarations of one alias can enable different features.
        for table in (manifest, *manifest.get("target", {}).values()):
            for kind in kinds:
                for alias, spec in table.get(kind, {}).items():
                    spec = {"version": spec} if isinstance(spec, str) else dict(spec)
                    if spec.get("workspace"):
                        package_name = spec.get("package")
                        key = (
                            package_name
                            if package_name in self.workspace
                            else (alias if alias in self.workspace else (package_name or alias))
                        )
                        parent = self.workspace[key]
                        parent = {"version": parent} if isinstance(parent, str) else dict(parent)
                        features = parent.get("features", []) + spec.get("features", [])
                        spec = {**parent, **spec, "features": features}
                    merged.setdefault(alias, []).append(spec)
        return merged

    def assert_runtime_features(self):
        """Check direct requests, since a host may legitimately inherit Tokio through culprit-process."""
        for package, manifest in self.packages.items():
            if package == "culprit-process":
                continue
            forwarded = {item for members in manifest.get("features", {}).values() for item in members}
            for alias, declarations in self.dependencies(package, include_dev=True).items():
                for spec in declarations:
                    if spec.get("package", alias) != "tokio":
                        continue
                    for feature in ("process", "full"):
                        routes = {f"{alias}/{feature}", f"{alias}?/{feature}"}
                        if feature in spec.get("features", ()) or forwarded & routes:
                            raise RuntimeError(f"{package} enables tokio/process outside culprit-process")

        # Inspect the complete first-party closure, including all feature and target selections.
        for package in RUNTIME_CONSUMERS:
            if package in self.packages:
                graph = self.closure(self.all_features(package), package=package)
                for feature in ("net", "rt-multi-thread"):
                    if feature in graph.get("tokio", ()):
                        raise RuntimeError(f"{package} enables tokio/{feature} through its runtime dependencies")

    def all_features(self, package):
        features = self.packages[package].get("features", {})
        explicit = {value[4:] for members in features.values() for value in members if value.startswith("dep:")}
        implicit = {
            alias for alias, specs in self.dependencies(package).items()
            if any(spec.get("optional", False) for spec in specs) and alias not in explicit
        }
        return tuple(sorted(features.keys() | implicit))

    def direct_requests(self, package, enabled):
        """Expand local features and return the normal and build edges they activate."""
        manifest = self.packages[package]
        dependencies = self.dependencies(package)
        active = {
            alias for alias, specs in dependencies.items()
            if any(not spec.get("optional", False) for spec in specs)
        }
        requested = {}
        frontier = list(enabled)
        visited = set()
        while frontier:
            feature = frontier.pop()
            if feature in visited:
                continue
            visited.add(feature)
            for value in manifest.get("features", {}).get(feature, []):
                if value.startswith("dep:"):
                    active.add(value[4:])
                elif "/" in value:
                    alias, child = value.split("/", 1)
                    weak = alias.endswith("?")
                    alias = alias.removesuffix("?")
                    if not weak:
                        active.add(alias)
                    requested.setdefault(alias, set()).add(child)
                else:
                    if value in dependencies:
                        active.add(value)
                    frontier.append(value)
            if feature in dependencies and feature not in manifest.get("features", {}):
                active.add(feature)
        requirements = {}
        for alias in active:
            for spec in dependencies[alias]:
                name = spec.get("package", alias)
                wanted = set(spec.get("features", [])) | requested.get(alias, set())
                if spec.get("default-features", True):
                    wanted.add("default")
                requirements.setdefault(name, set()).update(wanted)
        return visited, requirements

    def closure(self, selected, *, package="culprit-workspace"):
        states = {package: set(selected)}
        changed = True
        while changed:
            changed = False
            for package, enabled in list(states.items()):
                if package not in self.packages:
                    continue
                _, direct = self.direct_requests(package, enabled)
                for name, wanted in direct.items():
                    if name not in states or not wanted <= states[name]:
                        states.setdefault(name, set()).update(wanted)
                        changed = True
        return states

    def reject_dependencies(self, package, selected, forbidden):
        if unexpected := self.closure(selected, package=package).keys() & forbidden:
            raise RuntimeError(f"{package} {selected}: forbidden manifest dependencies {', '.join(sorted(unexpected))}")

    def assert_reader(self, features):
        states = self.closure(features)
        unexpected = states.keys() & (FORBIDDEN | (set(ADAPTERS) - selected_adapters(features)))
        writer_features = {name for name in ADAPTERS if "write" in states.get(name, set()) or "default" in states.get(name, set())}
        if unexpected or writer_features:
            raise AssertionError(f"{features}: forbidden packages {sorted(unexpected)}, writer features {sorted(writer_features)}")
        assert "culprit-evidence" in states
        assert "culprit-synthesis" in states
        assert "culprit-read" in states
        return states

class BoundaryControls(unittest.TestCase):
    workspace: Workspace

    def test_only_the_process_owner_requests_tokio_process(self):
        self.workspace.assert_runtime_features()
        owner = self.workspace.packages["culprit-process"]["dependencies"]["tokio"]
        self.assertIn("process", owner["features"])
        inherited = copy.deepcopy(self.workspace)
        inherited.workspace["tokio"]["features"].append("process")
        with self.assertRaisesRegex(RuntimeError, r"tokio/process"):
            inherited.assert_runtime_features()

    def test_network_and_multithreaded_runtimes_stay_out_of_shared_services(self):
        for feature in ("net", "rt-multi-thread"):
            for inherited in (False, True):
                with self.subTest(feature=feature, inherited=inherited):
                    altered = copy.deepcopy(self.workspace)
                    if inherited:
                        altered.workspace["tokio"]["features"].append(feature)
                    else:
                        altered.packages["culprit-driver-stream"].setdefault("features", {})["example"] = [f"tokio/{feature}"]
                    with self.assertRaisesRegex(RuntimeError, f"tokio/{feature}"):
                        altered.assert_runtime_features()

    def test_renamed_tokio_cannot_enable_process_by_target_or_feature(self):
        for section, features, forwarding in (
            ("build-dependencies", ["full"], []),
            ("dev-dependencies", ["process"], []),
            ("dependencies", [], ["runtime?/process"]),
            ("dependencies", [], ["runtime/full"]),
        ):
            with self.subTest(section=section, features=features, forwarding=forwarding):
                altered = copy.deepcopy(self.workspace)
                runtime = {"package": "tokio", "features": features, "optional": bool(forwarding)}
                altered.packages["fixture"] = {
                    "target": {"cfg(windows)": {section: {"runtime": runtime}}},
                    "features": {"forward": forwarding},
                }
                with self.assertRaisesRegex(RuntimeError, r"fixture.*tokio/process"):
                    altered.assert_runtime_features()

    def test_all_actual_reader_compositions_exclude_ingestion_sources_and_builtin_auth(self):
        for selected in READ_FEATURES:
            with self.subTest(features=selected):
                self.workspace.assert_reader(selected)
    def test_real_writer_compositions_keep_the_existing_collector_and_adapters(self):
        for selected, adapter, recovery in WRITER_FEATURES:
            states = self.workspace.closure(selected)
            self.assertIn("culprit-collector", states)
            self.assertIn("write", states[adapter])
            self.assertIn("write", states[recovery])
    def test_an_accidental_normal_collector_dependency_is_detected(self):
        for reader in ("culprit-evidence", "culprit-synthesis"):
            for collector in ("culprit-collector", "culprit-collector-host"):
                with self.subTest(reader=reader, collector=collector):
                    altered = copy.deepcopy(self.workspace)
                    altered.packages[reader]["dependencies"][collector] = {"workspace": True}
                    with self.assertRaisesRegex(AssertionError, collector):
                        altered.assert_reader(("evidence",))
    def test_an_accidental_read_adapter_default_is_detected(self):
        altered = copy.deepcopy(self.workspace)
        altered.packages["culprit-workspace"]["dependencies"]["culprit-store-adx"]["default-features"] = True
        with self.assertRaises(AssertionError):
            altered.assert_reader(("warehouse-adx", "evidence-azure"))
    def test_dev_collector_usage_cannot_widen_the_normal_graph(self):
        altered = copy.deepcopy(self.workspace)
        altered.packages["culprit-evidence"].setdefault("dev-dependencies", {})["culprit-collector"] = {"workspace": True}
        self.assertEqual(altered.closure(("evidence",)), self.workspace.closure(("evidence",)))

    def test_member_renamed_workspace_dependency_resolves_package_and_features(self):
        for alias in ("collector_alias", "serde"):
            with self.subTest(alias=alias):
                altered = copy.deepcopy(self.workspace)
                altered.packages["culprit-evidence"]["dependencies"][alias] = {
                    "package": "culprit-collector",
                    "workspace": True,
                }
                with self.assertRaisesRegex(AssertionError, "culprit-collector"):
                    altered.assert_reader(("evidence",))
        altered = copy.deepcopy(self.workspace)
        altered.packages["fixture"] = {
            "dependencies": {"runtime_alias": {"package": "tokio", "workspace": True, "features": ["process"]}},
        }
        resolved = altered.dependencies("fixture")["runtime_alias"][0]
        self.assertEqual(resolved["package"], "tokio")
        self.assertIn("rt", resolved["features"])
        self.assertIn("process", resolved["features"])
        with self.assertRaisesRegex(RuntimeError, r"fixture.*tokio/process"):
            altered.assert_runtime_features()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    workspace = Workspace(args.root.resolve(), args.overlay.resolve() if args.overlay else None)
    if args.self_test:
        BoundaryControls.workspace = workspace
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(BoundaryControls))
        raise SystemExit(not result.wasSuccessful())
    workspace.assert_runtime_features()
    for selected in READ_FEATURES:
        states = workspace.assert_reader(selected)
        print(f"{','.join(selected)}: {len(set(states) & set(workspace.packages))} workspace crates; no Collector/source-provider/builtin-auth/write feature")
