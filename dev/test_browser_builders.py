"""The emitted browser packages must stay closed when a panel moves into an engine."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


def builder(name):
    source = Path(__file__).with_name(f"build-{name}.py")
    spec = importlib.util.spec_from_file_location(name, source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


viewer = builder("plan-viewer")
wasm = builder("wasm")


class BrowserBuildTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.output = self.root / "pkg"

    def write(self, name, contents):
        path = self.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)

    def test_viewer_retargets_nested_facades_at_the_same_generated_models(self):
        source = self.root / "packages/viewer/src"
        binding = self.root / "app/src/gen"
        owner = source / "engines/mssql"
        owner.mkdir(parents=True)
        contract = owner / "types.ts"
        model = "MssqlPlanFacts"
        contract.write_text(f'export type {{ {model} as Facts }} from "../../../../../app/src/gen/{model}";')
        (owner / "Panel.tsx").write_text('import type { Facts } from "./types.js";')
        spec = self.root / "dev/browser-inputs.toml"
        spec.parent.mkdir()
        spec.write_text('[viewer]\npackage = "packages/viewer/"\n')
        modules = viewer.BrowserInputs(self.root).viewer_modules()
        with patch.multiple(viewer, SRC=source, BINDINGS=binding):
            self.assertEqual(viewer.stage_sources(self.output, modules), [model])
            staged = self.output / "engines/mssql"
            self.assertEqual((staged / "Panel.tsx").read_text(), (owner / "Panel.tsx").read_text())
            self.assertEqual(
                (staged / "types.ts").read_text().strip(),
                f'export type {{ {model} as Facts }} from "../../models/{model}.js";',
            )
            contract.write_text(f'export type {{ {model} }} from "../../../app/src/gen/{model}";')
            with self.assertRaisesRegex(ValueError, "unexpected model export"):
                viewer.stage_sources(self.output, modules)

    def test_viewer_allows_nested_imports_only_when_the_target_ships(self):
        self.write("host.js", "export const host = 1;")
        panel = "engines/mssql/Panel.js"
        self.write(panel, 'import { host } from "../../host.js";')
        self.write("models/Plan.d.ts", "export type Plan = {};")
        self.write("types.d.ts", 'export type { Plan } from "./models/Plan.js";')
        with patch.object(viewer, "OUTPUT", self.output):
            viewer.verify_closed_imports()
            self.write(panel, 'import { host } from "../../../host.js";')
            with self.assertRaisesRegex(RuntimeError, "escapes"):
                viewer.verify_closed_imports()
            self.write(panel, 'import { Plan } from "../../models/Plan.js";')
            with self.assertRaisesRegex(RuntimeError, "missing packaged import"):
                viewer.verify_closed_imports()

    def wasm_declarations(self):
        self.write("index.d.ts", 'export type * from "./engines/index.js";')
        self.write("models/MssqlPlanFacts.d.ts", "export type MssqlPlanFacts = {};")
        self.write("engines/index.d.ts", 'export type * from "./mssql/types.js";')
        self.write("engines/mssql/types.d.ts", 'export type { MssqlPlanFacts } from "../../models/MssqlPlanFacts.js";')
        for stub in ["engines/index.js", "engines/mssql/types.js"]:
            self.write(stub, "export {};")

    def test_wasm_forwards_native_types_without_shipping_empty_modules(self):
        self.wasm_declarations()
        wasm.publish_engine_types(self.output)
        self.assertEqual(
            (self.output / "index.d.ts").read_text(),
            'export type { MssqlPlanFacts } from "./models/MssqlPlanFacts.js";',
        )
        self.assertFalse((self.output / "engines").exists())

    def test_wasm_native_facades_cannot_add_code_or_undeclared_models(self):
        for path, invalid in [
            ("engines/mssql/types.js", "export const value = 42;"),
            ("engines/mssql/types.d.ts", 'export type { Missing } from "../../models/Missing.js";'),
            ("engines/mssql/types.d.ts", 'export type { Wrong } from "../../models/MssqlPlanFacts.js";'),
            ("engines/index.d.ts", 'export type * from "../other/types.js";'),
        ]:
            with self.subTest(path=path, invalid=invalid):
                self.wasm_declarations()
                self.write(path, invalid)
                with self.assertRaises(ValueError):
                    wasm.publish_engine_types(self.output)
                self.assertTrue((self.output / "engines").is_dir())
