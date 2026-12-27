import contextlib
import io
from pathlib import Path
import tempfile
import unittest

import dependency_page as page
from boundary_cargo import resolved_dependency_entries


class DependencyPage(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / page.PAGE
        self.output.parent.mkdir()
        (self.root / "Cargo.toml").write_text("""
[workspace]
members = ["crates/culprit-*", "crates/engines/demo/*", "app/src-tauri"]
exclude = ["crates/culprit-excluded"]

[workspace.dependencies]
reader = { package = "culprit-demo-portable", path = "crates/engines/demo/portable" }
""")
        self.package("crates/culprit-wasm", "culprit-wasm", """
[dependencies]
reader = { workspace = true, optional = true }
external = "1"

[build-dependencies]
builder = { package = "culprit-build", path = "../culprit-build" }

[target.'cfg(target_arch = "wasm32")'.dependencies]
culprit-shared = { path = "../culprit-shared" }

[dev-dependencies]
culprit-app = { path = "../../app/src-tauri" }
""")
        self.package("crates/culprit-shared", "culprit-shared")
        self.package("crates/culprit-build", "culprit-build")
        self.package("crates/culprit-excluded", "culprit-excluded")
        self.package("app/src-tauri", "culprit-app")
        self.portable = self.package("crates/engines/demo/portable", "culprit-demo-portable", """
[dependencies]
culprit-shared = { path = "../../../culprit-shared" }
""")
        self.package("crates/engines/demo/knowledge", "culprit-special")
        manifest = self.root / page.roster["MANIFEST"]
        manifest.parent.mkdir(parents=True)
        manifest.write_text("""
plan_rules = ["demo"]
[answer_groups]
session_work = "What the demo engine counted for the reader."
[union_docs]
Engine = ""
DatabaseProduct = ""

[[engines]]
package = "culprit-demo-portable"
path = "crates/engines/demo/portable"
tag = "demo"
presentation_rank = 0
comparison_rank = 0
sql_syntax = "demo"
products = ["demo", "demodb"]
plan_codecs = []
deadlock_codecs = []
event_formats = ["demo"]
event_batch = "DemoEvents"
[engines.knowledge]
package = "culprit-demo-knowledge"
fact = "DemoFact"
remote_reads = "RemoteReads"
session_work = "SessionWork"
over = []
answers = ["session_work"]
""")

    def package(self, directory, name, declarations=""):
        path = self.root / directory / "Cargo.toml"
        path.parent.mkdir(parents=True)
        path.write_text(f'[package]\nname = "{name}"\n{declarations}')
        return path

    def test_declared_members_respect_overlay_globs_exclusions_and_names(self):
        overlay = self.root / "changes"
        extra = Path("crates/engines/demo/provider/Cargo.toml")
        (overlay / extra).parent.mkdir(parents=True)
        (overlay / extra).write_text('[package]\nname = "demo-provider"\n')
        workspace = page.Workspace(self.root, overlay)
        self.assertEqual(workspace.manifests["demo-provider"], extra)
        self.assertNotIn("culprit-excluded", workspace.manifests)
        (overlay / extra).write_text('[package]\nname = "culprit-shared"\n')
        with self.assertRaisesRegex(ValueError, "duplicate package culprit-shared"):
            page.Workspace(self.root, overlay)

    def test_path_checks_and_graph_see_the_same_inherited_alias_and_features(self):
        with (self.root / "Cargo.toml").open("a") as out:
            out.write('storage = { package = "culprit-shared", path = "crates/culprit-shared", features = ["base"] }\n')
        consumer = self.package("crates/culprit-client", "culprit-client", """
[target.'cfg(windows)'.dependencies]
storage = { workspace = true, features = ["local"] }
""")
        (entry,) = resolved_dependency_entries(self.root, consumer)
        _, _, alias, name, spec, path = entry
        self.assertEqual(alias, "storage")
        self.assertEqual(name, "culprit-shared")
        self.assertEqual(path, (self.root / "crates/culprit-shared").resolve())
        self.assertEqual(spec["features"], ["base", "local"])
        self.assertEqual(page.Workspace(self.root).dependencies("culprit-client"), {alias: [spec]})

    def test_graph_combines_aliases_inherited_target_and_build_edges_without_dev_edges(self):
        graph = page.dependency_graph(page.Workspace(self.root))
        self.assertIn("culprit-app", graph)
        self.assertNotIn("culprit-excluded", graph)
        self.assertEqual(graph["culprit-wasm"].required, {"culprit-shared", "culprit-build"})
        self.assertEqual(graph["culprit-wasm"].optional, {"culprit-demo-portable"})
        diagram = "\n".join(page.diagram(graph, "culprit-wasm"))
        self.assertIn('["wasm"] -.-> p_culprit_demo_portable', diagram)
        self.assertIn('["demo-portable"] --> p_culprit_shared', diagram)
        self.assertNotIn("culprit_app", diagram)

    def test_a_required_alias_prevents_a_second_optional_edge(self):
        path = self.root / "crates/culprit-wasm/Cargo.toml"
        with path.open("a") as out:
            out.write("""
[target.'cfg(unix)'.dependencies]
reader.workspace = true
""")
        package = page.dependency_graph(page.Workspace(self.root))["culprit-wasm"]
        self.assertIn("culprit-demo-portable", package.required)
        self.assertFalse(package.optional)

    def test_owner_links_use_the_actual_package_name_and_allow_an_absent_provider(self):
        guide = page.render(self.root)
        self.assertIn("demo, demodb | demo", guide)
        self.assertIn("[`special`](../crates/engines/demo/knowledge/Cargo.toml) | — |", guide)
        self.portable.unlink()
        with self.assertRaisesRegex(ValueError, "portable owner culprit-demo-portable"):
            page.render(self.root)

    def test_check_is_read_only_for_missing_and_stale_pages(self):
        diagnostics = io.StringIO()
        with contextlib.redirect_stderr(diagnostics):
            self.assertEqual(page.main(["--check"], self.root), 1)
            self.assertFalse(self.output.exists())
            self.assertEqual(page.main(["--write"], self.root), 0)
            self.assertEqual(page.main(["--check"], self.root), 0)
            saved = self.output.read_bytes()
            self.package("crates/culprit-new", "culprit-new")
            self.assertEqual(page.main(["--check"], self.root), 1)
            self.assertEqual(self.output.read_bytes(), saved)
        self.assertIn("dev/dependency_page.py --write", diagnostics.getvalue())


if __name__ == "__main__":
    unittest.main()
