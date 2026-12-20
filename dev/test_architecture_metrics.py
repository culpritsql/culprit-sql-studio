"""Small deterministic probes for the architecture report. No Cargo invocation."""

from itertools import chain
import json
from pathlib import Path
import re
import tempfile
import unittest

import architecture_metrics as metrics
from dependency_atlas import measured_snapshot, measured_totals, read_atlas, refresh_atlas
from dependency_page import Package


def member(name, *, required=(), optional=()):
    return Package(Path(f"crates/{name}/Cargo.toml"), frozenset(required), frozenset(optional))


GRAPH = {
    "engine": member("engine"),
    "registry": member("registry", optional=["engine"]),
    "app": member("app", required=["registry"]),
    "sibling": member("sibling"),
}


def artifact(name):
    return {
        "reason": "compiler-artifact",
        "manifest_path": f"/checkout/{GRAPH[name].manifest}",
        "package_id": name,
        "features": ["a", "b"],
        "target": {"name": name},
        "profile": {"opt_level": "0"},
        "fresh": True,
    }


FINISHED = {"reason": "build-finished", "success": True}


class ArchitectureMetricsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.baseline = self.receipt("warm", [artifact(name) for name in GRAPH] + [FINISHED])
        self.edited = [dict(artifact(name), fresh=name in {"app", "sibling"}) for name in reversed(GRAPH)]

    def receipt(self, name, events):
        path = self.root / name
        path.write_text("".join(json.dumps(event) + "\n" for event in events))
        return path

    def measure(self, events):
        return metrics.rebuild_measurement(GRAPH, "engine", self.baseline, self.receipt("edited", events))

    def test_reverse_closure_counts_optional_paths_but_reports_only_measured_rebuilds(self):
        self.edited[0]["features"].reverse()
        result = self.measure(self.edited + [FINISHED])
        self.assertEqual(["engine", "registry"], result["rebuilt_packages"])
        self.assertEqual(["app", "registry"], result["possible_consumers_including_optional_targets"])
        self.assertEqual(4, result["compiler_artifacts_per_run"])
        self.assertEqual(2, metrics.workspace_counts(GRAPH)["normal_or_build_pairs"])
        self.assertEqual(1, metrics.workspace_counts(GRAPH)["optional_only_pairs"])

    def test_incomplete_or_failed_builds_cannot_supply_rebuild_evidence(self):
        for ending in ([], [dict(FINISHED, success=False)], [FINISHED, FINISHED]):
            with self.subTest(ending=ending), self.assertRaises(ValueError):
                self.measure(self.edited + ending)
        with self.assertRaisesRegex(ValueError, "freshness"):
            self.measure([dict(self.edited[0], fresh=None)] + self.edited[1:] + [FINISHED])
        self.baseline = self.receipt("cold", self.edited + [FINISHED])
        with self.assertRaisesRegex(ValueError, "baseline"):
            self.measure(self.edited + [FINISHED])

    def test_scope_and_features_must_match_between_checks(self):
        for change in ({"target": {"name": "other"}}, {"features": ["b"]}, {"profile": {}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "different"):
                self.measure([dict(self.edited[0], **change)] + self.edited[1:] + [FINISHED])
        with self.assertRaisesRegex(ValueError, "different"):
            self.measure([self.edited[0]] + self.edited + [FINISHED])

    def test_noop_sibling_and_external_rebuilds_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "did not rebuild"):
            self.measure([artifact(name) for name in GRAPH] + [FINISHED])
        self.edited[0]["fresh"] = False
        with self.assertRaisesRegex(ValueError, "reverse dependency"):
            self.measure(self.edited + [FINISHED])
        external = dict(artifact("app"), manifest_path="/other/crates/app/Cargo.toml")
        self.baseline = self.receipt("warm", [artifact(name) for name in GRAPH] + [external, FINISHED])
        with self.assertRaisesRegex(ValueError, "unexpected rebuilt"):
            self.measure(self.edited + [dict(external, fresh=False), FINISHED])

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_production_size_counts_reachable_syntax_separately_from_spelling_matches(self):
        self.write("crates/registry/Cargo.toml", '[package]\nname = "registry"\n')
        self.write("crates/registry/src/lib.rs", """
            //! An explanation.
            #[doc = "not production code"]
            mod adapter;
            #[cfg(test)]
            mod tests;
            const QUERY: &str = r#"
                SELECT 1
            "#;
        """)
        self.write("crates/registry/src/adapter.rs", "pub fn accept() {}")
        self.write("crates/registry/src/tests.rs", "fn not_counted() {}")
        self.write("crates/registry/src/unused.rs", "fn unreachable() {}")
        sources = metrics.rust_sources(self.root, {"registry": GRAPH["registry"]})
        report = metrics.source_inventory(self.root, sources, re.compile("mysql", re.I), True)
        production = report["production"]["registry"]
        self.assertEqual(0, production["occurrences"])
        self.assertEqual(2, production["scanned"])
        self.assertEqual(4, production["code_lines"])
        self.assertEqual({"crates/registry/src/lib.rs": 3, "crates/registry/src/adapter.rs": 1},
                         production["code_lines_by_path"])

    def test_names_include_literals_and_exclude_docs_tests_and_generated_bindings(self):
        self.write("crates/registry/Cargo.toml", '[package]\nname = "registry"\n')
        self.write("crates/registry/src/lib.rs", """
            #[doc = "Mysql"]
            const DIALECT: &str = "mysql";
            // Sqlite
            struct MysqlSession;
            #[cfg(test)]
            fn test_name() { let _ = "Sqlite"; }
        """)
        self.write("crates/registry/examples/trace.rs", '#[path = "../tests/data.rs"] mod data;\nfn main() {}')
        self.write("crates/registry/tests/data.rs", "struct SqliteQuery;")
        self.write("app/src/main.ts", 'const kind = "SQLite" /* mysql */')
        self.write("app/src/gen/engine.ts", "const Mysql = 1")
        self.write("app/src/test/debug.ts", "const Mysql = 2")
        graph = {"registry": GRAPH["registry"], "mysql": member("engines/mysql/provider")}
        sources = chain(metrics.rust_sources(self.root, graph),
                        metrics.browser_sources(self.root, lambda directory: directory.rglob("*.ts")))
        report = metrics.source_inventory(self.root, sources, re.compile("mysql|sqlite", re.I), True)
        production = report["production"]["registry"]
        self.assertEqual({"mysql": 1}, production["files_by_spelling"])
        self.assertEqual({"crates/registry/src/lib.rs": {"mysql": 2}}, production["matched_paths"])
        self.assertEqual({"sqlite": 1}, report["fixture_support"]["registry"]["files_by_spelling"])
        self.assertEqual(0, report["examples"]["registry"]["occurrences"])
        self.assertEqual({"sqlite": 1}, report["typescript"]["app"]["files_by_spelling"])
        self.assertEqual(1, report["typescript"]["app"]["scanned"])


def dependency(name, *kinds):
    return {"pkg": name, "dep_kinds": [{"kind": kind} for kind in kinds]}


class DependencyAtlasTests(unittest.TestCase):
    def setUp(self):
        packages = [
            {"id": name, "name": name, "version": "2", "manifest_path": f"/checkout/{spec.manifest}"}
            for name, spec in GRAPH.items()
        ]
        packages.append({"id": "helper", "name": "helper", "version": "2", "manifest_path": "/ext/Cargo.toml"})
        self.nodes = [
            {"id": "engine", "deps": [dependency("helper", "dev")]},
            {"id": "registry", "deps": [dependency("engine", None, "dev"), dependency("engine", "build")]},
            {"id": "app", "deps": [dependency("registry", None)]},
            {"id": "sibling", "deps": []},
            {"id": "helper", "deps": []},
        ]
        self.metadata = {
            "workspace_root": "/checkout",
            "workspace_members": list(GRAPH),
            "packages": packages,
            "resolve": {"nodes": self.nodes},
        }
        self.original = {
            "sha": "aaaaaaaaa",
            "nodes": [[7, "engine", "1", "old/Cargo.toml"], [9, "helper", "2", ""]],
            "edges": [[7, 9, 4]],
        }
        data = {"staging": self.original, "local": self.original, "cuts": [[7, 9, "Projected removal"]]}
        self.header = '<footer><span id="source"></span></footer>\n'
        self.controls = 'const base=snapshots.staging;\nconst title="Staging baseline";\n'
        self.html = f"{self.header}const DATA={json.dumps(data)};\n{self.controls}"

    def snapshot(self):
        return measured_snapshot(self.metadata, "bbbbbbbbb", GRAPH, baseline=self.original["nodes"])

    def test_graph_uses_resolved_pairs_across_aliases_and_dependency_kinds(self):
        measured = self.snapshot()
        self.assertIn([7, "engine", "2", "crates/engine/Cargo.toml"], measured["nodes"])
        ids = {name: idx for idx, name, _, _ in measured["nodes"]}
        self.assertIn([ids["engine"], ids["helper"], 4], measured["edges"])
        self.assertIn([ids["registry"], ids["engine"], 7], measured["edges"])
        self.assertEqual({
            "revision": "bbbbbbbbb", "resolved_packages": 5, "all_dependency_pairs": 3,
            "runtime_or_build_pairs": 2, "dev_only_pairs": 1,
        }, measured_totals(measured))
        self.nodes.reverse()
        self.metadata["packages"].reverse()
        self.assertEqual(measured, self.snapshot())

    def test_dropped_optional_edge_and_stale_workspace_are_detected(self):
        self.nodes[1]["deps"] = [dependency("engine", "dev")]
        with self.assertRaisesRegex(ValueError, "graph mismatch"):
            self.snapshot()
        self.metadata["packages"][1]["manifest_path"] = "/checkout/wrong/Cargo.toml"
        with self.assertRaisesRegex(ValueError, "manifest paths"):
            self.snapshot()

    def test_missing_resolution_and_ambiguous_identity_are_rejected(self):
        self.nodes.pop()
        with self.assertRaisesRegex(ValueError, "complete dependency resolution"):
            self.snapshot()
        self.metadata["packages"].append(dict(self.metadata["packages"][0], id="duplicate"))
        self.metadata["workspace_members"].append("duplicate")
        with self.assertRaisesRegex(ValueError, "unique ID and identity"):
            self.snapshot()

    def test_refresh_preserves_the_template_and_measured_baseline_and_clears_projected_edges(self):
        current = self.snapshot()
        preview = refresh_atlas(self.html, current)
        self.assertTrue(preview.startswith(self.header))
        self.assertTrue(preview.endswith(self.controls))
        self.assertEqual({"staging": self.original, "local": current, "cuts": []}, read_atlas(preview))
        self.assertEqual(preview, refresh_atlas(preview, current))
        with self.assertRaisesRegex(ValueError, "one const DATA"):
            read_atlas(preview + preview)

    def test_atlas_escapes_literals_and_rejects_unknown_nodes(self):
        current = self.snapshot()
        current["nodes"][0][1] = "</script>"
        preview = refresh_atlas(self.html, current)
        self.assertNotIn("</script>", preview)
        self.assertEqual(current, read_atlas(preview)["local"])
        current["edges"].append([7, 88, 1])
        with self.assertRaisesRegex(ValueError, "invalid atlas edge"):
            refresh_atlas(self.html, current)


if __name__ == "__main__":
    unittest.main()
