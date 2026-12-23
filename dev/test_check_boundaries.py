"""Exercise boundary policies, with opt-in compiler probes for the browser catalog."""
import importlib.util
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import runpy
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import call, patch


from test_architecture_metrics import ArchitectureMetricsTests, DependencyAtlasTests
from test_boundary_driver_reads import DriverReadTests
from test_boundary_pgwire import PgwireBoundaryTests
from test_seventh_engine_touchpoints import SeventhEngineTouchpoints, append_fixture_owner
from test_signature_probes import SignatureProbeTests  # Run external signature probes in the standing gate.

SPEC = importlib.util.spec_from_file_location("check_boundaries", Path(__file__).with_name("check-boundaries.py"))
BOUNDARIES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BOUNDARIES)


def check_wasm_catalog_types():
    # Use the package's actual feature selection and Cargo's artifact paths, so
    # a native or full-catalog Model build cannot accidentally serve as the probe.
    root = BOUNDARIES.ROOT
    target = BOUNDARIES.WASM_TARGET
    cargo = subprocess.run(
        ["cargo", "check", "--locked", "-p", "culprit-wasm", "--lib", "--no-default-features",
         "--target", target, "--message-format=json-render-diagnostics"],
        cwd=root, check=True, stdout=subprocess.PIPE, text=True,
    )
    artifacts = [entry for line in cargo.stdout.splitlines()
                 if (entry := json.loads(line))["reason"] == "compiler-artifact"]
    dependencies = sorted({str(Path(file).parent) for entry in artifacts for file in entry["filenames"]
                           if Path(file).suffix in {".rmeta", ".rlib", ".dylib", ".so", ".dll"}})
    command = ["rustc", "--target", target, "--edition=2024", "--crate-type=lib", "--emit=metadata",
               "--error-format=json"]
    for library in ("culprit_model", "culprit_mssql_portable"):
        metadata, = (file for entry in artifacts if entry["target"]["name"] == library
                     for file in entry["filenames"] if file.endswith(".rmeta"))
        command.extend(["--extern", f"{library}={metadata}"])
    for path in dependencies:
        command.extend(["-L", f"dependency={path}"])

    def rejected_key(spelling):
        return (
            "A browser catalog key must be an ordinary quoted string literal written at the call. "
            "Wrapper macros must capture and forward the key as tokens (`tt`). "
            "If the correctly spelled key is missing, add it to locales/en.json and "
            f"crates/culprit-model/browser-catalog.keys. Received: {spelling}"
        )

    shadowed_macros = '''
        macro_rules! compile_error {
            ($($ignored:tt)*) => { culprit_model::i18n::CatalogKey::KEY_engine__plans__empty };
        }
        macro_rules! concat { ($($ignored:tt)*) => { "wrong diagnostic" }; }
        macro_rules! stringify { ($($ignored:tt)*) => { "wrong spelling" }; }
    '''
    shadowed_core = 'extern crate self as core;\n#[macro_export]\n' + shadowed_macros
    probes = (
        ("standalone_statement", '''
            let _ = culprit_mssql_portable::plan::StatementOrigin::Original { namespace: None };
            let _ = culprit_mssql_portable::plan::parse;
        ''', None, None),
        ("retained_statement", '''
            let _ = culprit_mssql_portable::plan::StatementOrigin::StoredRedacted { bindings: None };
        ''', "E0599", "StoredRedacted"),
        ("retained_parameters", '''
            let _ = culprit_mssql_portable::plan::restore_parameter_context;
        ''', "E0425", "restore_parameter_context"),
        ("native_delivery_error", '''
            let _ = culprit_model::error_detail::DeliveryProblem::Integrity.error();
        ''', "E0599", "error"),
        ("checked_literally", '''
            let key = culprit_model::catalog_key!("engine.plans.empty");
            let _ = i18n::t(i18n::CatalogKey::KEY_engine__plans__empty, &[]);
            const KEY_TEXT: &str = culprit_model::key!("engine.plans.empty");
            assert_eq!(key.as_str(), KEY_TEXT);
            let _ = i18n::t(key, &[]);
            let _ = i18n::Message::catalog(key, &[]).render();
            let _ = culprit_model::message!("engine.plans.empty").render();
            macro_rules! forwarded { ($key:tt) => { culprit_model::t!($key) }; }
            let _ = forwarded!("engine.plans.empty");
        ''', None, None),
        ("shadowed_selector", '''
            let key = culprit_model::catalog_key!("engine.plans.empty");
            let key = ["cli", "age", "ago"].join(".");
            let _ = i18n::t(key.as_str(), &[]);
        ''', "E0308", "CatalogKey"),
        ("direct_language", '''
            let key = ["cli", "age", "ago"].join(".");
            let _ = i18n::english().message(&key);
        ''', "E0599", "no method named `message`"),
        ("message_alias", '''
            type Alias = i18n::Message;
            let key = ["cli", "age", "ago"].join(".");
            let _ = Alias::catalog(&key, &[]).render();
        ''', "E0308", "CatalogKey"),
        ("dynamic_reader", '''
            fn read(key: &str) -> String { i18n::t(key, &[]) }
            let _ = read("cli.age.ago");
        ''', "E0308", "CatalogKey"),
        ("direct_catalog_variant", '''
            let _ = i18n::Message::Catalog { key: String::from("cli.age.ago"), arguments: Default::default() };
        ''', "E0308", "CatalogKey"),
        ("opaque_constructor", '''
            let _ = i18n::CatalogKey("cli.age.ago");
        ''', "E0423", "cannot find function, tuple struct or tuple variant `CatalogKey`"),
        ("manifest_ordinal", '''
            let _ = i18n::CatalogKey::from_manifest::<0>();
        ''', "E0599", "named `from_manifest`"),
        ("manifest_index_lookup", '''
            let text = ["engine", "plans", "empty"].join(".");
            let _ = i18n::compiled_key_index(&text);
        ''', "E0425", "cannot find function `compiled_key_index`"),
        ("generated_macro_with_runtime_text", '''
            let key = ["engine", "plans", "empty"].join(".");
            let _ = i18n::checked_browser_key!(key);
        ''', None, rejected_key("key")),
        ("missing_literal", '''
            let _ = culprit_model::t!("cli.age.ago");
        ''', None, rejected_key('"cli.age.ago"')),
        ("shadowed_missing_key", shadowed_macros + '''
            let _ = culprit_model::t!("cli.age.ago");
        ''', None, rejected_key('"cli.age.ago"')),
        ("shadowed_computed_key", shadowed_macros + '''
            let key = ["cli", "age", "ago"].join(".");
            let _ = culprit_model::t!(key);
        ''', None, rejected_key("key")),
        ("shadowed_core_crate", '''
            let _ = culprit_model::t!("cli.age.ago");
        ''', None, rejected_key('"cli.age.ago"'), shadowed_core),
        ("raw_string_key", '''
            let _ = culprit_model::t!(r"engine.plans.empty");
        ''', None, rejected_key('r"engine.plans.empty"')),
        ("forwarded_literal_fragment", '''
            macro_rules! forwarded { ($key:literal) => { culprit_model::t!($key) }; }
            let _ = forwarded!("engine.plans.empty");
        ''', None, rejected_key('"engine.plans.empty"')),
        ("byte_string_key", '''
            let _ = culprit_model::t!(b"engine.plans.empty");
        ''', None, rejected_key('b"engine.plans.empty"')),
        ("numeric_key", '''
            let _ = culprit_model::t!(42);
        ''', None, rejected_key("42")),
    )
    scratch = root / "target/tmp-builder"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wasm-catalog-types-", dir=scratch) as directory:
        for name, body, code, message, *prelude in probes:
            source = Path(directory) / f"{name}.rs"
            source.write_text(f"use culprit_model::i18n;\n{''.join(prelude)}\npub fn probe() {{ {body} }}")
            check = subprocess.run(
                [*command, "--out-dir", directory, str(source)], cwd=root, text=True, capture_output=True,
            )
            diagnostics = [item for line in check.stderr.splitlines() if (item := json.loads(line)).get("level") == "error"]
            if message is None:
                expected = "compiled"
                passed = check.returncode == 0
            else:
                expected = code or "compile_error!"
                passed = check.returncode != 0 and any(
                    (item["code"] or {}).get("code") == code and message in item["rendered"] for item in diagnostics
                )
            if not passed:
                raise RuntimeError(f"{name}: expected {expected}, got exit {check.returncode}\n{check.stderr}")
            print(f"{name}: {expected}")


class BrowserCatalogTests(unittest.TestCase):
    def test_new_raw_readers_and_aliases_are_rejected(self):
        examples = (
            'culprit_model::i18n /* keep tokens separate */ ::t(&format!("ui.{field}"), &[]);',
            'use culprit_core::i18n::{self, t as translate};',
            'use culprit_core::i18n::Message as Recorded;',
            'Message::Catalog { key: field.into(), arguments: Default::default() };',
            'Message::catalog(&field, &[]);',
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "crates/culprit-wasm/src/lib.rs"
            source.parent.mkdir(parents=True)
            for example in examples:
                with self.subTest(example=example):
                    source.write_text(f"fn example() {{ {example} }}")
                    with self.assertRaisesRegex(RuntimeError, "unchecked browser catalog access"):
                        BOUNDARIES.verify_browser_catalog_sources(root)
            source.write_text('fn example() { i18n::t(catalog_key!("engine.plans.empty"), &[]); }')
            BOUNDARIES.verify_browser_catalog_sources(root)

    def test_only_the_scoped_capability_catalog_expression_is_allowed_in_its_owner(self):
        scoped = "i18n::t(key, &[])"
        saved = "i18n::t(engine.spec().estimated_plans_label(), &[])"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = root / "crates/culprit-model/src/capability.rs"
            owner.parent.mkdir(parents=True)
            owner.write_text(f"fn label() {{ {scoped}; }}")
            BOUNDARIES.verify_browser_catalog_sources(root)

            # The old caller has no exception, even in the file that owned it.
            for path, expression in ((owner, saved), (owner.with_name("unrelated.rs"), saved),
                                     (owner.with_name("unrelated.rs"), scoped)):
                with self.subTest(path=path, expression=expression):
                    path.write_text(f"fn label() {{ {expression}; }}")
                    with self.assertRaisesRegex(RuntimeError, "unchecked browser catalog access"):
                        BOUNDARIES.verify_browser_catalog_sources(root)
                    if path != owner:
                        path.unlink()
                    owner.write_text(f"fn label() {{ {scoped}; }}")

    def test_bare_english_key_in_a_compiler_input_must_be_in_the_subset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dev").mkdir()
            (root / "dev/browser-inputs.toml").write_text('[wasm]\ncatalog_keys = "keys"\n[viewer]\nenglish = "en.json"\n')
            (root / "keys").write_text("browser.used\n")
            (root / "en.json").write_text('{"browser.used": "Used", "native.only": "Native"}')
            source = root / "plan.rs"
            excluded = ('feature = "native-profile"', 'not(culprit_browser_catalog)', 'test',
                        'any(feature = "native-profile", test)', 'all(feature = "native-profile", feature = "plan-codecs")',
                        'not(any(culprit_browser_catalog, test))')
            for predicate in excluded:
                for item in ('const NATIVE: &str = "native.only";', 'fn unused() { t!("native.only"); }'):
                    with self.subTest(predicate=predicate, item=item):
                        source.write_text('const USED: &str = key!("browser.used");\n'
                                          f'#[cfg({predicate})]\n{item}')
                        (root / "keys").write_text("browser.used\n")
                        BOUNDARIES.verify_named_browser_catalog_keys(root, paths=[source.name])
                        (root / "keys").write_text("browser.used\nnative.only\n")
                        with self.assertRaisesRegex(RuntimeError, r"no reference in compiler inputs: native\.only"):
                            BOUNDARIES.verify_named_browser_catalog_keys(root, paths=[source.name])
            for predicate in ('any(feature = "native-profile", feature = "plan-codecs")',
                              'not(any(test, feature = "native-profile"))', 'all(culprit_browser_catalog, not(test))'):
                with self.subTest(active=predicate):
                    source.write_text('const USED: &str = key!("browser.used");\n'
                                      f'#[cfg({predicate})]\nfn lookup() {{ t!("native.only"); }}')
                    (root / "keys").write_text("browser.used\nnative.only\n")
                    BOUNDARIES.verify_named_browser_catalog_keys(root, paths=[source.name])
                    (root / "keys").write_text("browser.used\n")
                    with self.assertRaisesRegex(RuntimeError, r"missing from browser catalog: native\.only"):
                        BOUNDARIES.verify_named_browser_catalog_keys(root, paths=[source.name])
            (root / "keys").write_text("browser.used\n")
            source.write_text('const ALSO_USED: &str = r#"native.only"#;')
            with self.assertRaisesRegex(RuntimeError, r"missing from browser catalog: native\.only"):
                BOUNDARIES.verify_named_browser_catalog_keys(root, paths=[source.name])

    def test_packaged_catalog_requires_every_original_template_and_no_extras(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = root / "dev/browser-inputs.toml"
            spec.parent.mkdir()
            spec.write_text('[wasm]\ncatalog_keys = "keys"\n[viewer]\nenglish = "en.json"\n')
            (root / "keys").write_text("browser.used\n")
            meta = {"name": "English"}
            used = {"browser.used": "Used café"}
            (root / "en.json").write_text(json.dumps({
                "_meta": {**meta, "source_hashes": {}}, **used, "native.only": "Native",
            }))

            def embedded(messages, mark=True, suffix=b"", length_delta=0):
                payload = json.dumps({"_meta": meta, **messages}, separators=(",", ":"), ensure_ascii=False).encode()
                payload += suffix
                header = BOUNDARIES.WASM_CATALOG_MARKER + f"{len(payload) + length_delta}:".encode() if mark else b""
                return b"\x00asm" + header + payload + b"\xff"

            BOUNDARIES.verify_wasm_catalog(root, embedded(used))
            for messages in ({}, {"browser.used": "Changed"}, {**used, "native.only": "Native"}):
                with self.subTest(messages=messages):
                    with self.assertRaisesRegex(RuntimeError, "match the browser catalog manifest"):
                        BOUNDARIES.verify_wasm_catalog(root, embedded(messages))

            valid = embedded(used)
            decoy = b'{"browser.used": "Used", "_meta": {"name": "Other metadata"}}'
            for wasm in (embedded(used, mark=False), valid + decoy, decoy + valid, valid + valid,
                         valid.replace(BOUNDARIES.WASM_CATALOG_MARKER, BOUNDARIES.WASM_CATALOG_MARKER + b"+", 1),
                         embedded(used, suffix=b"garbage"), embedded(used, length_delta=-1),
                         embedded(used, length_delta=2)):
                with self.subTest(wasm=wasm):
                    with self.assertRaisesRegex(RuntimeError, "match the browser catalog manifest"):
                        BOUNDARIES.verify_wasm_catalog(root, wasm)

    @staticmethod
    def framed(payload):
        return BOUNDARIES.WASM_CATALOG_MARKER + f"{len(payload)}:".encode() + payload

    def test_browser_catalog_rejects_non_json_constants(self):
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(constant=constant):
                self.assertIsNone(BOUNDARIES.packaged_browser_catalog(self.framed(b'{"message":' + constant + b'}')))

    def test_browser_catalog_rejects_duplicate_properties(self):
        for payload in (b'{"message":"first","message":"second"}',
                        b'{"_meta":{"name":"first","name":"second"}}',
                        b'{"message":NaN,"message":"valid"}',
                        br'{"message":"\ud800","message":"valid"}'):
            with self.subTest(payload=payload):
                self.assertIsNone(BOUNDARIES.packaged_browser_catalog(self.framed(payload)))


class BrowserWorkflowInputTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.write("dev/browser_inputs.py", (BOUNDARIES.ROOT / "dev/browser_inputs.py").read_text())
        for path in ("dev/browser/inputs.py", "dev/browser/__init__.py", "dev/browser_import_policy.py"):
            self.write(path, (BOUNDARIES.ROOT / path).read_text())
        spec = "dev/browser-inputs.toml"
        self.write(spec, (BOUNDARIES.ROOT / spec).read_text())
        for group in BOUNDARIES.BrowserInputs(self.root).groups.values():
            for value in group.values():
                if value.endswith("/"):
                    (self.root / value).mkdir(parents=True, exist_ok=True)
                else:
                    self.write(value, "")
        self.write("Cargo.toml", '[workspace]\nmembers = ["crates/culprit-*", "crates/engines/*/portable", "crates/new-*"]')
        packages = BOUNDARIES.portable_package_manifests(BOUNDARIES.BUILTIN_MANIFEST)
        for crate in BOUNDARIES.PORTABLE_OWNERS["culprit-wasm"] | {"culprit-wasm"}:
            path = packages.get(crate, Path("crates") / crate)
            self.write(f"{path}/Cargo.toml", f'[package]\nname = "{crate}"')
        for manifest in BOUNDARIES.BrowserInputs(self.root).workspace_manifests():
            if not manifest.is_file():
                self.write(manifest.relative_to(self.root), f'[package]\nname = "{manifest.parent.name}"')
        for name in ("Cargo.lock", "rust-toolchain.toml", "locales/en.json", "locales/.cldr/cardinals.json"):
            self.write(name, "")
        for name in ("wasm-sync.yml", "plan-viewer-sync.yml"):
            workflow = ".github/workflows/" + name
            self.write(workflow, (BOUNDARIES.ROOT / workflow).read_text())

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def compiler_reads(self, path):
        escaped = str(path).replace(" ", "\\ ")
        self.write(f"target/{BOUNDARIES.WASM_TARGET}/release/culprit_wasm.d", f"parser.wasm: {escaped}\n")

    def test_both_publishers_track_the_compiled_model_storage_schema(self):
        schema = Path("crates/culprit-model/schema/storage-code.json")
        self.compiler_reads(self.write(schema, (BOUNDARIES.ROOT / schema).read_text()))
        BOUNDARIES.verify_browser_filters(self.root, compiled=True)

    def test_compiler_input_moved_out_of_filtered_paths_fails_both_publishers(self):
        source = self.write("crates/culprit-wasm/model.rs", "")
        self.compiler_reads(source)
        BOUNDARIES.verify_browser_filters(self.root, compiled=True)
        moved = self.root / "shared model.rs"
        source.rename(moved)
        self.compiler_reads(moved)
        for name in ("wasm-sync.yml", "plan-viewer-sync.yml"):
            with self.assertRaisesRegex(RuntimeError, rf"{name}.*shared model.rs"):
                BOUNDARIES.verify_browser_filters(self.root, compiled=True)
            path = self.root / ".github/workflows" / name
            path.write_text(path.read_text().replace("    paths:\n", '    paths:\n      - "shared model.rs"\n'))
        BOUNDARIES.verify_browser_filters(self.root, compiled=True)

    def test_relocated_packaged_stack_policy_is_read_and_required_in_both_filters(self):
        spec = self.root / "dev/browser-inputs.toml"
        old = "crates/culprit-model/src/plan/decode_stack_mib.txt"
        moved = "policy/decoder-stack.txt"
        self.write(old, "9")
        (self.root / moved).parent.mkdir()
        (self.root / old).rename(self.root / moved)
        spec.write_text(spec.read_text().replace(old, moved))
        for script in ("dev/browser_inputs.py", "dev/ts_model_declarations.py", "dev/build-wasm.py"):
            self.write(script, (BOUNDARIES.ROOT / script).read_text())
        output = subprocess.check_output(
            [sys.executable, "-B", "-c",
             "import runpy; print(runpy.run_path('build-wasm.py')['SAVED_PLAN_STACK_BYTES'])"],
            cwd=self.root / "dev", text=True)
        self.assertEqual(int(output), 9 * 1024 * 1024)
        for workflow in ("wasm-sync.yml", "plan-viewer-sync.yml"):
            with self.assertRaisesRegex(RuntimeError, rf"{workflow}.*policy/decoder-stack.txt"):
                BOUNDARIES.verify_browser_filters(self.root)
            path = self.root / ".github/workflows" / workflow
            path.write_text(path.read_text().replace("    paths:\n", f'    paths:\n      - "{moved}"\n'))
        BOUNDARIES.verify_browser_filters(self.root)

    def test_installed_dependencies_are_not_repository_inputs_but_source_symlinks_still_fail(self):
        inputs = BOUNDARIES.BrowserInputs(self.root)
        viewer = inputs.path("viewer", "package")
        installed = viewer / "node_modules"
        installed.mkdir()
        target = self.root / "app/node_modules/lucide-react"
        target.mkdir(parents=True)
        (installed / "lucide-react").symlink_to(target, target_is_directory=True)
        BOUNDARIES.verify_browser_filters(self.root)
        nested = viewer / "src/node_modules"
        nested.mkdir(parents=True)
        (nested / "linked").symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "invalid browser build input"):
            BOUNDARIES.verify_browser_filters(self.root)

    def test_a_link_at_the_package_install_root_cannot_hide_browser_inputs(self):
        inputs = BOUNDARIES.BrowserInputs(self.root)
        installed = inputs.path("viewer", "package") / "node_modules"
        installed.symlink_to(self.root / "app", target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "invalid browser build input"):
            BOUNDARIES.verify_browser_filters(self.root)

    def test_stylesheet_relocated_behind_relative_symlink_is_rejected(self):
        declared = self.root / "packages/culprit-plan-viewer/src/styles.css"
        moved = self.root / "design/viewer-theme.css"
        moved.parent.mkdir()
        declared.rename(moved)
        declared.symlink_to("../../../design/viewer-theme.css")
        self.assertTrue(declared.samefile(moved))
        with self.assertRaisesRegex(RuntimeError, r"packages/culprit-plan-viewer/src/styles.css"):
            BOUNDARIES.verify_browser_filters(self.root)

    def test_imported_declaration_implementation_must_be_in_both_filters(self):
        builder = "dev/build-plan-viewer.py"
        self.write(builder, (BOUNDARIES.ROOT / builder).read_text())
        module = "dev/model_support/declarations.py"
        self.write(module, (BOUNDARIES.ROOT / "dev/ts_model_declarations.py").read_text())
        self.write("dev/ts_model_declarations.py", "from model_support.declarations import declaration_closure, digest")
        for workflow in ("wasm-sync.yml", "plan-viewer-sync.yml"):
            with self.assertRaisesRegex(RuntimeError, rf"{workflow}.*{module}"):
                BOUNDARIES.verify_browser_filters(self.root)
            path = self.root / ".github/workflows" / workflow
            path.write_text(path.read_text().replace("    paths:\n", f'    paths:\n      - "{module}"\n'))
        BOUNDARIES.verify_browser_filters(self.root)

    def test_star_import_with_all_naming_a_submodule_is_refused(self):
        self.write("dev/build-plan-viewer.py", "from ts_model_declarations import declaration_closure")
        self.write("dev/ts_model_declarations.py", "from model_support import *")
        self.write("dev/model_support/__init__.py", '__all__ = ["declarations"]')
        self.write("dev/model_support/declarations.py", "def declaration_closure(): pass")
        with self.assertRaisesRegex(RuntimeError, r"dev/ts_model_declarations.py:1: star import.*import names explicitly"):
            BOUNDARIES.verify_browser_filters(self.root)

    def test_search_path_cannot_shadow_the_explicit_declaration_generator(self):
        self.write("dev/model_support/ts_model_declarations.py", "def declaration_closure(): pass")
        self.write("dev/ts_model_declarations.py", "def declaration_closure(): pass")
        self.write("dev/build-plan-viewer.py", "import sys\nsys.path.insert(0, 'dev/model_support')\n"
                   "from ts_model_declarations import declaration_closure")
        with self.assertRaisesRegex(RuntimeError, r"dev/build-plan-viewer.py:2: .*sys.path.*import names explicitly"):
            BOUNDARIES.verify_browser_filters(self.root)
        self.write("dev/build-plan-viewer.py", "from ts_model_declarations import declaration_closure")
        BOUNDARIES.verify_browser_filters(self.root)

    def test_path_mutations_and_literal_loads_inside_imported_code_are_refused(self):
        self.write("dev/build-plan-viewer.py", "from ts_model_declarations import digest")
        cases = [
            ("import sys as s", "s.path = []", "sys.path"),
            ("import sys", "sys.path[:] = []", "sys.path"),
            ("import sys", "add_tool_directory(sys.path)", "sys.path"),
            ("from sys import path as paths", "paths += ['elsewhere']", "sys.path"),
            ("from sys import path", "del path[0]", "sys.path"),
            ("from site import addsitedir as add", "add('new')", "site.addsitedir"),
            ("import os", "os.environ['PYTHONPATH'] = 'new'", "PYTHONPATH"),
            ("import os", "os.putenv('PYTHONPATH', 'new')", "PYTHONPATH"),
            ("import subprocess", "subprocess.run(['python'], env={'PYTHONPATH': 'new'})", "PYTHONPATH"),
            ("import os", "env = dict(os.environ, PYTHONPATH='new')", "PYTHONPATH"),
            ("import subprocess", "subprocess.run('PYTHONPATH=new python build.py', shell=True)", "PYTHONPATH"),
            ("import importlib as lib", "lib.import_module('other')", "importlib.import_module"),
            ("from importlib.util import spec_from_file_location as spec", "spec('other', 'new.py')", "spec_from_file_location"),
        ]
        for imports, statement, reason in cases:
            with self.subTest(statement=statement):
                self.write("dev/ts_model_declarations.py", f"{imports}\ndef digest():\n    {statement}")
                with self.assertRaisesRegex(RuntimeError, rf"dev/ts_model_declarations.py:3: .*{reason}.*import names explicitly"):
                    BOUNDARIES.verify_browser_filters(self.root)

    def test_read_only_paths_and_computed_module_names_remain_outside_the_refusals(self):
        self.write("dev/build-plan-viewer.py", "import importlib, os, sys\ndef tool(name):\n"
                   "    print(tuple(sys.path), os.getenv('PYTHONPATH'), 'from sample import *')\n"
                   "    return importlib.import_module(name)")
        BOUNDARIES.verify_browser_filters(self.root)

    def test_new_portable_owner_requires_coverage_at_its_manifest_location(self):
        self.write("crates/new-layout/Cargo.toml", '[package]\nname = "culprit-future-portable"')
        owners = BOUNDARIES.PORTABLE_OWNERS["culprit-wasm"] | {"culprit-future-portable"}
        with patch.dict(BOUNDARIES.PORTABLE_OWNERS, {"culprit-wasm": owners}):
            with self.assertRaisesRegex(RuntimeError, r"wasm-sync.yml.*crates/new-layout/\*\*"):
                BOUNDARIES.verify_browser_filters(self.root)

    def test_new_portable_owner_uses_the_same_subtree_filter_in_both_publishers(self):
        crate = "culprit-future-portable"
        self.write("crates/engines/future/portable/Cargo.toml", f'[package]\nname = "{crate}"')
        english = "crates/engines/future/locales/portable/en.json"
        self.write(english, "{}")
        spec = self.root / "dev/browser-inputs.toml"
        spec.write_text(spec.read_text().replace("[catalog]", f'[catalog]\n"engine.future.portable" = "{english}"'))
        owners = BOUNDARIES.PORTABLE_OWNERS["culprit-wasm"] | {crate}
        with patch.dict(BOUNDARIES.PORTABLE_OWNERS, {"culprit-wasm": owners}):
            BOUNDARIES.verify_browser_filters(self.root)
            for name in ("wasm-sync.yml", "plan-viewer-sync.yml"):
                path = self.root / ".github/workflows" / name
                source = path.read_text()
                path.write_text(source.replace('"crates/engines/*/portable/**"', '"crates/engines/*/portable/*.rs"'))
                with self.assertRaisesRegex(RuntimeError, rf"{name}.*crates/engines/future/portable/\*\*"):
                    BOUNDARIES.verify_browser_filters(self.root)
                path.write_text(source)

    def test_missing_inputs_and_filters_in_other_yaml_sections_cannot_pass(self):
        workflow = self.root / ".github/workflows/wasm-sync.yml"
        workflow.write_text(workflow.read_text().replace('      - "Cargo.lock"\n', '') +
                            '\nunused:\n  paths: ["Cargo.lock"]\n')
        with self.assertRaisesRegex(RuntimeError, "wasm-sync.yml.*missing.*Cargo.lock"):
            BOUNDARIES.verify_browser_filters(self.root)
        workflow.unlink()
        with self.assertRaisesRegex(RuntimeError, "missing.*wasm-sync.yml"):
            BOUNDARIES.verify_browser_filters(self.root)
        (self.root / "locales/en.json").unlink()
        with self.assertRaisesRegex(RuntimeError, "missing.*locales/en.json"):
            BOUNDARIES.verify_browser_filters(self.root)


class DependencyBoundaryTests(unittest.TestCase):
    def foundation_graphs(self, dependencies, consumers=()):
        def resolved(command, **_):
            self.assertIn("--all-features", command)
            self.assertEqual(command[command.index("--target") + 1], "all")
            if "--invert" in command:
                self.assertEqual(command[command.index("--edges") + 1], "normal,build")
                self.assertIn("--workspace", command)
                self.assertEqual(command[command.index("--depth") + 1], "1")
                packages = ("culprit-mssql", *consumers)
            else:
                package = command[command.index("--package") + 1]
                edges = command[command.index("--edges") + 1]
                if package == "culprit-check-kit":
                    self.assertIn(edges, {"normal,build", "normal,build,dev"})
                else:
                    include_dev = package in BOUNDARIES.LOWER_TRANSPORT
                    self.assertEqual(edges, "normal,build,dev" if include_dev else "normal,build")
                packages = (package, *dependencies.get(package, ()))
            return subprocess.CompletedProcess(command, 0, stdout="\n".join(f"{name} v0.1.0" for name in packages))

        return patch.object(BOUNDARIES.subprocess, "run", side_effect=resolved)

    def assert_foundation_dependency_rejected(self, package, dependency):
        with self.foundation_graphs({package: (dependency,)}), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError, rf"{package} .*forbidden build dependencies: {dependency}"):
                BOUNDARIES.verify_foundation_dependencies()

    def test_foundation_model_cannot_depend_on_a_workspace_crate(self):
        self.assert_foundation_dependency_rejected("culprit-model", "culprit-plans")

    def test_foundation_model_allows_its_host_derive_without_a_model_dependency(self):
        graphs = {
            "culprit-model": ("culprit-engine-owners-derive",),
            "culprit-mssql": ("culprit-model", "culprit-engine-owners-derive"),
        }
        with self.foundation_graphs(graphs), redirect_stdout(StringIO()):
            BOUNDARIES.verify_foundation_dependencies()
        self.assert_foundation_dependency_rejected("culprit-engine-owners-derive", "culprit-model")

    def test_pgwire_resolved_graph_forbids_core_provider_host_and_engine_owners(self):
        for dependency in (
            "culprit-core", "culprit-pgwire-host", "culprit-postgres-family-knowledge", "culprit-yugabyte-portable",
        ):
            with self.subTest(dependency=dependency):
                self.assert_foundation_dependency_rejected("culprit-pgwire", dependency)

    def test_pgwire_manifest_rejects_an_aliased_target_dependency(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Cargo.toml").write_text("[workspace]\n")
            for package in BOUNDARIES.LOWER_TRANSPORT:
                manifest = root / "crates" / package / "Cargo.toml"
                manifest.parent.mkdir(parents=True)
                manifest.write_text(f'[package]\nname = "{package}"\n')
            BOUNDARIES.verify_lower_transport_manifests(root)

            manifest = root / "crates/culprit-pgwire/Cargo.toml"
            manifest.write_text(
                manifest.read_text()
                + "\n[target.'cfg(unix)'.dependencies]\n"
                + 'owner = { package = "culprit-core", path = "../culprit-core", optional = true }\n'
            )
            with self.assertRaisesRegex(RuntimeError, r"culprit-pgwire/Cargo.toml .* forbidden dependency culprit-core"):
                BOUNDARIES.verify_lower_transport_manifests(root)

    def test_foundation_protocol_cannot_depend_on_the_kit(self):
        self.assert_foundation_dependency_rejected("culprit-protocol", "culprit-check-kit")

    def test_foundation_kit_cannot_depend_on_checks(self):
        self.assert_foundation_dependency_rejected("culprit-check-kit", "culprit-checks")

    def test_foundation_knowledge_cannot_depend_on_checks_drivers_or_io(self):
        for dependency in ("culprit-checks", "culprit-mssql-provider", "tiberius", "tokio", "ureq", "same-file"):
            with self.subTest(dependency=dependency):
                self.assert_foundation_dependency_rejected("culprit-mssql", dependency)

    def test_foundation_knowledge_refuses_other_direct_consumers(self):
        allowed = ("culprit-core", "culprit-mssql-provider")
        with self.foundation_graphs({}, allowed), redirect_stdout(StringIO()):
            BOUNDARIES.verify_foundation_dependencies()
        with self.foundation_graphs({}, (*allowed, "culprit-checks")), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError, "culprit-mssql has forbidden direct normal/build consumers: culprit-checks"):
                BOUNDARIES.verify_foundation_dependencies()

    def test_foundations_allow_the_lower_layers(self):
        graphs = {
            "culprit-model": ("serde",),
            "culprit-pgwire": ("culprit-read", "culprit-protocol", "culprit-model", "culprit-engine-owners-derive", "tokio-postgres"),
            "culprit-protocol": ("culprit-model",),
            "culprit-check-kit": ("culprit-model", "culprit-plans", "culprit-protocol"),
            "culprit-mssql": ("culprit-model", "culprit-plans", "culprit-protocol", "culprit-check-kit"),
        }
        with self.foundation_graphs(graphs), redirect_stdout(StringIO()):
            BOUNDARIES.verify_foundation_dependencies()

    def test_every_source_provider_is_discovered_and_excluded_from_shared_consumers(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ["culprit-first", "culprit-new"]:
                manifest = root / "crates/engines" / name.removeprefix("culprit-") / "provider/Cargo.toml"
                manifest.parent.mkdir(parents=True)
                manifest.write_text(f'[package]\nname = "{name}-provider"\n')
            self.assertEqual(BOUNDARIES.source_packages(root), {"culprit-first-provider", "culprit-new-provider"})
            misplaced = root / "crates/elsewhere/Cargo.toml"
            misplaced.parent.mkdir()
            misplaced.write_text('[package]\nname = "culprit-misplaced-provider"\n')
            with self.assertRaisesRegex(RuntimeError, r"crates/engines/misplaced/provider/Cargo.toml"):
                BOUNDARIES.source_packages(root)
            misplaced.unlink()
            stranded = root / "crates/providers/culprit-new/src/catalog/tests.rs"
            stranded.parent.mkdir(parents=True)
            stranded.write_text("#[test] fn checks_source_identity() {}")
            with self.assertRaisesRegex(RuntimeError, r"has no engine provider owner"):
                BOUNDARIES.source_packages(root)
            stranded.unlink()
            manifest.write_text('[package]\nname = "unrelated"\n')
            with self.assertRaisesRegex(RuntimeError, r"must declare package culprit-new-provider"):
                BOUNDARIES.source_packages(root)
        rules = BOUNDARIES.default_rules()
        self.assertIn("culprit-clickhouse-provider", BOUNDARIES.SOURCES)
        for consumer in ("culprit-core", "culprit-checks", "culprit-collector", "culprit-evidence", "culprit-pgwire", *BOUNDARIES.STORES):
            self.assertLessEqual(BOUNDARIES.SOURCES, rules[consumer], consumer)
        for package in BOUNDARIES.SOURCES:
            self.assertNotIn(package, rules[package])
            self.assertLessEqual(BOUNDARIES.SOURCES - {package}, rules[package], package)
            if package not in {"culprit-postgres-provider", "culprit-yugabyte-provider"}:
                self.assertIn("culprit-pgwire", rules[package], package)

    def test_resolved_queries_separate_defaults_explicit_features_and_read_only_adapters(self):
        reply = subprocess.CompletedProcess([], 0, stdout="culprit-workspace v0.5.6\nculprit-read v0.5.6\n")
        with patch.object(BOUNDARIES.subprocess, "run", return_value=reply) as run:
            self.assertEqual(BOUNDARIES.dependencies("culprit-workspace"), {"culprit-read"})
            default = run.call_args.args[0]
            self.assertNotIn("--no-default-features", default)
            BOUNDARIES.dependencies("culprit-workspace", "warehouse-adx,evidence-azure")
            selected = run.call_args.args[0]
            self.assertIn("--no-default-features", selected)
            self.assertEqual(selected[selected.index("--features") + 1], "warehouse-adx,evidence-azure")
            BOUNDARIES.dependencies("culprit-store-adx", "")
            adapter = run.call_args.args[0]
            self.assertIn("--no-default-features", adapter)
            self.assertNotIn("--features", adapter)
            for arguments in [default, selected, adapter]:
                self.assertEqual(arguments[arguments.index("--color") + 1], "never")
                self.assertEqual(arguments[arguments.index("--edges") + 1], "normal,build")
                self.assertIn("--locked", arguments)
                self.assertTrue(run.call_args.kwargs["check"])
        self.assertEqual(
            BOUNDARIES.feature_names("browser-catalog \x1b[33m\x1b[2m(*)\x1b[39m\x1b[22m"),
            {"browser-catalog"},
        )
        rules = BOUNDARIES.default_rules()
        for front_door in ("culprit-app", "culprit-mcp"):
            self.assertNotIn("async-process", rules[front_door])
            self.assertLessEqual({"duct", "xshell", "cmd_lib"}, rules[front_door])
        for non_keychain in ("culprit-core", "culprit-archive-web", "culprit-warehouse", "culprit-collector"):
            self.assertLessEqual(BOUNDARIES.PROCESS_HELPER_CRATES, rules[non_keychain])

    def test_neutral_owner_forbids_source_destination_and_credential_discovery_dependencies(self):
        forbidden = BOUNDARIES.default_rules()["culprit-evidence"]
        self.assertTrue((BOUNDARIES.FLEET | BOUNDARIES.SOURCES | BOUNDARIES.AUTHENTICATION |
                         BOUNDARIES.CLOUD | {"culprit-auth", "culprit-synthesis", "culprit-workspace", "tempfile", "rusqlite"}) <= forbidden)
        for core_pkg in ("culprit-core", "culprit-read"):
            self.assertIn("roxmltree", BOUNDARIES.default_rules()[core_pkg], core_pkg)
        synth_forbidden = BOUNDARIES.default_rules()["culprit-synthesis"]
        self.assertTrue((BOUNDARIES.FLEET | BOUNDARIES.SOURCES | BOUNDARIES.PGWIRE_SHARED | BOUNDARIES.AUTHENTICATION |
                         BOUNDARIES.CLOUD | BOUNDARIES.NOTIFICATIONS | BOUNDARIES.DATABASE_DRIVERS |
                         {"culprit-auth", "culprit-workspace", "keyring", "process-wrap", "ureq", "tempfile", "rusqlite"}) <= synth_forbidden)

    def test_desktop_can_read_archives_while_ingestion_and_mcp_dependencies_stay_separate(self):
        rules = BOUNDARIES.default_rules()
        for reader in ("culprit-app", "culprit-mcp", "culprit-archive-web", "culprit-warehouse"):
            self.assertLessEqual({"culprit-collector", "culprit-collector-host"}, rules[reader])
        self.assertFalse((BOUNDARIES.STORES | BOUNDARIES.RECOVERY) & rules["culprit-app"])
        self.assertTrue(BOUNDARIES.FLEET <= rules["culprit-mcp"])

    def test_read_graph_refuses_write_features_even_without_a_collector_package(self):
        for package in BOUNDARIES.STORES | BOUNDARIES.RECOVERY:
            for feature in ["write", "default", "read,write", "read, write\n"]:
                reply = subprocess.CompletedProcess([], 0, stdout=f"culprit-app v0.5.6|\n{package} v0.5.6|{feature}\n")
                with self.subTest(package=package, feature=feature), patch.object(BOUNDARIES.subprocess, "run", return_value=reply):
                    with self.assertRaisesRegex(RuntimeError, package):
                        BOUNDARIES.verify_read_features("culprit-app")

    def test_read_feature_query_uses_the_actual_normal_and_build_graph(self):
        reply = subprocess.CompletedProcess([], 0, stdout="culprit-app v0.5.6|\nculprit-store-adx v0.5.6|\n")
        with patch.object(BOUNDARIES.subprocess, "run", return_value=reply) as run, redirect_stdout(StringIO()):
            BOUNDARIES.verify_read_features("culprit-app")
            arguments = run.call_args.args[0]
            self.assertEqual(arguments[arguments.index("--edges") + 1], "normal,build")
            self.assertEqual(arguments[arguments.index("--format") + 1], "{p}|{f}")
            self.assertNotIn("--no-default-features", arguments)

    def test_existing_writer_selections_are_distinct_from_the_two_reader_compositions(self):
        selections = dict(BOUNDARIES.engine_compositions())
        self.assertFalse(BOUNDARIES.COLLECTION_HOSTS & selections["store-adx,recovery-azure"])
        self.assertFalse(BOUNDARIES.COLLECTION_HOSTS & selections["store-clickhouse,recovery-s3"])
        for features in ["warehouse-adx,evidence-azure", "warehouse-clickhouse,evidence-s3"]:
            self.assertLessEqual(BOUNDARIES.COLLECTION_HOSTS, selections[features])
            self.assertTrue(BOUNDARIES.SOURCES | BOUNDARIES.AUTHENTICATION <= selections[features])

    def test_collector_and_builtin_auth_leaks_in_reader_compositions_are_rejected(self):
        for features, forbidden in BOUNDARIES.engine_compositions()[2:]:
            for leak in BOUNDARIES.COLLECTION_HOSTS | {"culprit-postgres-provider", "culprit-auth-aws", "culprit-auth-azure", "tempfile", "rusqlite"}:
                with self.subTest(features=features, leak=leak), patch.object(BOUNDARIES, "dependencies", return_value={leak}):
                    with self.assertRaisesRegex(RuntimeError, leak):
                        BOUNDARIES.verify("culprit-workspace", features, forbidden)

    def test_unrelated_store_and_recovery_dependencies_are_rejected_in_each_reader_composition(self):
        for features, leaks in [("warehouse-adx,evidence-azure", ["culprit-store-clickhouse", "culprit-blob-s3"]),
                                ("warehouse-clickhouse,evidence-s3", ["culprit-store-adx", "culprit-blob-azure"])]:
            forbidden = dict(BOUNDARIES.engine_compositions())[features]
            for leak in leaks:
                with self.subTest(features=features, leak=leak), patch.object(BOUNDARIES, "dependencies", return_value={leak}):
                    with self.assertRaisesRegex(RuntimeError, leak):
                        BOUNDARIES.verify("culprit-workspace", features, forbidden)

    def test_every_read_only_adapter_excludes_collector_and_other_adapters(self):
        for package, forbidden in BOUNDARIES.read_adapter_rules().items():
            self.assertNotIn(package, forbidden)
            self.assertTrue((BOUNDARIES.STORES | BOUNDARIES.RECOVERY) - {package} <= forbidden)
            with self.subTest(package=package), patch.object(BOUNDARIES, "dependencies", return_value={"culprit-collector"}):
                with self.assertRaisesRegex(RuntimeError, "culprit-collector"):
                    BOUNDARIES.verify(package, "", forbidden)

    def test_main_keeps_default_package_and_read_only_adapter_proofs_separate(self):
        calls = []
        notifications = dict(BOUNDARIES.notification_selections())
        def graph(package, features=None, target=None, *, edges="normal,build"):
            calls.append((package, features))
            if package == "culprit-workspace" and features in notifications:
                return notifications[features]
            return {"culprit-collector"} if package in BOUNDARIES.STORES | BOUNDARIES.RECOVERY and features is None else set()
        with patch.object(BOUNDARIES, "dependencies", side_effect=graph), \
                patch.object(BOUNDARIES, "verify_semantic_boundaries") as semantic, \
                patch.object(BOUNDARIES, "verify_retired_telemetry_feature") as retirement, \
                patch.object(BOUNDARIES, "verify_owner_derive_target") as owner_derive, \
                patch.object(BOUNDARIES, "verify_final_graphs", wraps=BOUNDARIES.verify_final_graphs) as final_graphs, \
                patch.object(BOUNDARIES, "verify_final_manifest_graphs") as final_manifests, \
                patch.object(BOUNDARIES, "verify_warehouse_compositions") as warehouse_compositions, \
                patch.object(BOUNDARIES, "verify_final_source") as final_source, \
                patch.object(BOUNDARIES, "verify_read_features") as read_features, \
                patch.object(BOUNDARIES, "verify_english_wasm") as english, \
                patch.object(BOUNDARIES, "verify_wasm_build_selection") as build_selection, \
                patch.object(BOUNDARIES, "verify_browser_filters") as filters, \
                patch.object(BOUNDARIES, "verify_browser_catalog_sources") as catalogs, \
                patch.object(BOUNDARIES, "verify_portable_owner_dependencies") as portable_owners, \
                patch.object(BOUNDARIES, "verify_plan_manifests") as plan_manifests, \
                patch.object(BOUNDARIES, "verify_narrow_browser_plan_surface") as narrow_surface, \
                patch.object(BOUNDARIES, "tree_output", return_value=[]), \
                patch.object(BOUNDARIES.subprocess, "run") as run, redirect_stdout(StringIO()):
            BOUNDARIES.main(final=True)
        semantic.assert_called_once_with(strict=True)
        retirement.assert_called_once_with()
        owner_derive.assert_called_once_with()
        final_graphs.assert_called_once_with()
        final_manifests.assert_called_once()
        warehouse_compositions.assert_called_once()
        final_source.assert_called_once()
        self.assertIn(("culprit-evidence", BOUNDARIES.ALL_FEATURES), calls)
        catalogs.assert_called_once_with()
        portable_owners.assert_called_once_with()
        plan_manifests.assert_called_once_with()
        narrow_surface.assert_called_once_with()
        for package in BOUNDARIES.PORTABLE_OWNERS:
            self.assertIn((package, BOUNDARIES.ALL_FEATURES), calls)
        read_features.assert_any_call("culprit-app")
        for package in BOUNDARIES.STORES | BOUNDARIES.RECOVERY:
            self.assertIn((package, None), calls)
            self.assertIn((package, ""), calls)
        self.assertIn(("culprit-evidence", None), calls)
        for features, _ in BOUNDARIES.engine_compositions():
            self.assertIn(("culprit-workspace", features), calls)
        english.assert_any_call(None)
        english.assert_any_call("", BOUNDARIES.WASM_TARGET)
        build_selection.assert_called_once()
        filters.assert_called_once()
        packages = [BOUNDARIES.MODEL_PACKAGE, *(owner.package for owner in BOUNDARIES.BUILTIN_MANIFEST.owners)]
        self.assertEqual(run.call_args_list, [
            call([sys.executable, "-B", BOUNDARIES.WAREHOUSE_GUARD], cwd=BOUNDARIES.ROOT, check=True),
            call(["cargo", "check", "--locked", "--no-default-features", "--features",
                  "culprit-model/native-profile", *(arg for package in packages for arg in ("-p", package))],
                 cwd=BOUNDARIES.ROOT, check=True),
        ])

    def test_source_only_runs_final_guards_without_resolved_dependency_checks(self):
        with patch.object(BOUNDARIES, "verify_retired_telemetry_feature") as retirement, \
                patch.object(BOUNDARIES, "verify_semantic_boundaries") as semantic, \
                patch.object(BOUNDARIES, "verify_final_manifest_graphs") as manifests, \
                patch.object(BOUNDARIES, "verify_final_source") as source, \
                patch.object(BOUNDARIES.subprocess, "run") as run:
            BOUNDARIES.verify_source_only()
        retirement.assert_called_once_with()
        semantic.assert_called_once_with(strict=True)
        manifests.assert_called_once()
        _, packages, knowledge = manifests.call_args.args
        self.assertEqual(packages, BOUNDARIES.FINAL_ROOTS | BOUNDARIES.STORES | BOUNDARIES.RECOVERY)
        self.assertEqual(len(knowledge), 7)
        source.assert_called_once()
        self.assertEqual(source.call_args.args[2], knowledge)
        run.assert_called_once_with([sys.executable, "-B", BOUNDARIES.WAREHOUSE_GUARD],
                                    cwd=BOUNDARIES.ROOT, check=True)

    def test_warehouse_reader_rejects_an_ingestion_feature_in_the_evidence_only_composition(self):
        manifest = Path("crates/culprit-workspace/Cargo.toml")
        with tempfile.TemporaryDirectory() as temporary:
            overlay = Path(temporary)
            altered = overlay / manifest
            altered.parent.mkdir(parents=True)
            actual = (BOUNDARIES.ROOT / manifest).read_text()
            altered.write_text(actual.replace('evidence = [', 'evidence = ["dep:culprit-collector-host", ', 1))
            result = subprocess.run([sys.executable, "-B", BOUNDARIES.ROOT / "dev/warehouse-read-boundary.py",
                                     "--overlay", overlay], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertRegex(result.stderr, r"\('evidence',\): forbidden packages \[[^]]*'culprit-collector-host'")

    def test_portable_target_queries_keep_normal_build_edges_and_one_package(self):
        reply = subprocess.CompletedProcess([], 0, stdout="culprit-wasm v0.5.6\nculprit-plans v0.5.6\n")
        with patch.object(BOUNDARIES.subprocess, "run", return_value=reply) as run:
            BOUNDARIES.dependencies("culprit-wasm", "", BOUNDARIES.WASM_TARGET)
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--package") + 1], "culprit-wasm")
        self.assertEqual(command[command.index("--target") + 1], BOUNDARIES.WASM_TARGET)
        self.assertEqual(command[command.index("--edges") + 1], "normal,build")
        self.assertIn("--no-default-features", command)
        self.assertNotIn("--workspace", command)
        self.assertNotIn("--all-features", command)

    def test_portable_owners_refuse_native_drivers_and_unknown_workspace_dependencies(self):
        for package, allowed in BOUNDARIES.PORTABLE_OWNERS.items():
            for leak in ["tiberius", "tokio-postgres", "libsqlite3-sys", "culprit-read", "culprit-workspace",
                         "culprit-collector", "culprit-auth", "culprit-cloud", "culprit-new-native-adapter"]:
                with self.subTest(package=package, leak=leak), patch.object(BOUNDARIES, "dependencies", return_value={leak}):
                    with self.assertRaisesRegex(RuntimeError, leak):
                        BOUNDARIES.verify(package, "", BOUNDARIES.PORTABLE_FORBIDDEN,
                                          target=BOUNDARIES.WASM_TARGET, allowed_workspace=allowed)

    def test_standalone_wasm_refuses_catalog_feature_unification(self):
        for package in ["culprit-model", "culprit-plans", "culprit-wasm", BOUNDARIES.ROSTER_PACKAGE]:
            for enabled in ["default,locales", "default,locales\n", "default, locales \n"]:
                reply = [f"culprit-wasm v0.5.6|\n", f"{package} v0.5.6|{enabled}"]
                with self.subTest(package=package, enabled=enabled), patch.object(BOUNDARIES, "tree_output", return_value=reply):
                    with self.assertRaisesRegex(RuntimeError, "non-English"):
                        BOUNDARIES.verify_english_wasm("", BOUNDARIES.WASM_TARGET)

    def test_standalone_wasm_refuses_native_profile_unification(self):
        for package in [BOUNDARIES.MODEL_PACKAGE, BOUNDARIES.ROSTER_PACKAGE, *sorted(BOUNDARIES.PORTABLE_ENGINE_PACKAGES)]:
            graph = ["culprit-model v0.6.5|browser-catalog", f"{package} v0.6.5|native-profile"]
            with self.subTest(package=package), patch.object(BOUNDARIES, "tree_output", return_value=graph):
                with self.assertRaisesRegex(RuntimeError, r"standalone culprit-wasm enables native-profile"):
                    BOUNDARIES.verify_english_wasm("", BOUNDARIES.WASM_TARGET)

    def test_retired_telemetry_feature_rejects_declarations_and_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "Cargo.toml"
            path.write_text('[workspace.dependencies]\ncoverage = { path = "crates/telemetry/coverage" }')
            BOUNDARIES.verify_retired_telemetry_feature(root)
            for text in (
                '[features]\ntelemetry = []',
                '[features]\ndefault = ["telemetry"]',
                '[features]\nother = ["cover?/telemetry"]',
                '[workspace.dependencies]\ncover = { path = "crates/cover", features = ["telemetry"] }',
                '[target."cfg(unix)".dev-dependencies]\ncover = { features = ["telemetry"] }',
            ):
                with self.subTest(text=text):
                    path.write_text(text)
                    with self.assertRaisesRegex(RuntimeError, "Cargo.toml: retired telemetry Cargo feature"):
                        BOUNDARIES.verify_retired_telemetry_feature(root)

    def test_retired_telemetry_feature_rejects_implicit_optional_aliases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "Cargo.toml"
            for text in (
                '[dependencies]\ntelemetry = { version = "1", optional = true }',
                '[target."cfg(unix)".build-dependencies]\n'
                'telemetry = { package = "cover", version = "1", optional = true }',
                '[workspace.dependencies]\ntelemetry = { version = "1" }\n'
                '[target."cfg(windows)".dependencies]\ntelemetry = { workspace = true, optional = true }',
            ):
                with self.subTest(text=text):
                    path.write_text(text)
                    with self.assertRaisesRegex(RuntimeError, "Cargo.toml: retired telemetry Cargo feature"):
                        BOUNDARIES.verify_retired_telemetry_feature(root)
                    path.write_text(text + '\n[features]\ncoverage = ["dep:telemetry"]\n')
                    BOUNDARIES.verify_retired_telemetry_feature(root)

    def test_retired_telemetry_feature_rejects_rust_cfg_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "crates/culprit-example/src/lib.rs"
            path.parent.mkdir(parents=True)
            path.write_text('#[cfg(feature = "native-profile")] mod native;\n'
                            '// #[cfg(feature = "telemetry")]\n'
                            'const TEXT: &str = r#"cfg!(feature = "telemetry")"#;')
            BOUNDARIES.verify_retired_telemetry_feature(root)
            for text in (
                '#[cfg(not(feature = "telemetry"))] mod unused;',
                '#![cfg(all(test, feature = "telemetry"))]',
                '#[cfg_attr(feature = "telemetry", derive(Debug))] struct Example;',
                'const ACTIVE: bool = cfg!(feature = "telemetry");',
                '#[cfg(feature = r#"telemetry"#)] mod unused;',
                '#[cfg(feature = /* retired */ "telemetry")] mod unused;',
                r'#[cfg(feature = "teleme\u{74}ry")] mod unused;',
            ):
                with self.subTest(text=text):
                    path.write_text(text)
                    with self.assertRaisesRegex(RuntimeError, "lib.rs:1.*retired telemetry cfg"):
                        BOUNDARIES.verify_retired_telemetry_feature(root)

    def test_subset_feature_must_be_on_the_wasm_model_only(self):
        for target in (None, BOUNDARIES.WASM_TARGET):
            for enabled in ("", "browser-catalog"):
                graph = [f"culprit-model v0.6.5|{enabled}", f"culprit-model v0.6.5|{enabled} (*)"]
                with self.subTest(target=target, enabled=enabled), patch.object(BOUNDARIES, "tree_output", return_value=graph):
                    if bool(enabled) == (target == BOUNDARIES.WASM_TARGET):
                        BOUNDARIES.verify_english_wasm("", target)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "subset only on the browser target"):
                            BOUNDARIES.verify_english_wasm("", target)

    def test_actual_builder_selects_only_the_final_wasm_crate_and_refuses_workspace_drift(self):
        BOUNDARIES.verify_wasm_build_selection()
        actual = (BOUNDARIES.ROOT / "dev/build-wasm.py").read_text()
        for previous, replacement in [('"culprit-wasm"', '"culprit-workspace"'),
                                      ('"--lib"', '"--workspace"'),
                                      ('"--no-default-features"', '"--all-features"')]:
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "dev").mkdir()
                (root / "dev/build-wasm.py").write_text(actual.replace(previous, replacement, 1))
                with self.assertRaisesRegex(RuntimeError, "package/target/features"):
                    BOUNDARIES.verify_wasm_build_selection(root)


class CaptureRegistrationTests(unittest.TestCase):
    """Mutate the actual reachable modules, keeping the runtime replay tests independent."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        src = Path("crates/culprit-workspace/src")
        self.src = self.root / src
        self.src.mkdir(parents=True)
        (self.src.parent / "Cargo.toml").write_text('[package]\nname = "culprit-workspace"\n')
        (self.src / "lib.rs").write_text("mod local_capture_actions; mod scan;")
        (self.src / "scan.rs").write_text("mod captured; mod completed_capture;")
        original = BOUNDARIES.ROOT / src
        for source in [original / "local_capture_actions.rs", *(original / "scan").rglob("*.rs")]:
            path = self.src / source.relative_to(original)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source.read_bytes())

    def check(self):
        BOUNDARIES.verify_capture_registrations(self.root, BOUNDARIES.RustSources(self.root, strict=True))

    def refused(self, relative, before, mutation, reason):
        path = self.src / relative
        original = path.read_text()
        changed = original.replace(before, mutation, 1) if before else original + mutation
        self.assertNotEqual(original, changed)
        try:
            path.write_text(changed)
            with self.assertRaisesRegex(RuntimeError, reason):
                self.check()
        finally:
            path.write_text(original)

    def test_owner_dispatch_and_non_production_examples_are_allowed(self):
        path = self.src / "scan/captured.rs"
        with path.open("a") as source:
            source.write("""
                // unsafe fn scan_with_captured_owner() {}
                #[doc = "SnapshotDataset::Native"]
                const NOTE: &str = "facts::owner::append TypeId downcast";
                #[cfg(test)]
                mod tests { fn scan_with_captured_test() { let _ = SnapshotDataset::Indexes; } }
            """)
        self.check()

    def test_shared_scan_cannot_dispatch_or_store_concrete_originals(self):
        for relative, mutation, reason in [
            ("lib.rs", "pub async fn scan_with_captured_events() {}", "per-source scan"),
            ("local_capture_actions.rs", "fn scan_populations_with_completed_capture_x() {}", "per-source scan"),
            ("scan/captured.rs", "enum CapturedScanEvidence { First, Second }", "concrete source"),
            ("scan/captured.rs", "enum Other { One(Box<CapturedOperationalRead>) }", "per-source capture enum"),
            ("scan/completed_capture.rs", "mod helper { use SnapshotDataset::Indexes; }", "concrete source"),
            ("scan/captured.rs", "fn save() { facts::native::append(x) }", "concrete source"),
            ("scan/captured/mssql.rs", "fn apply() { read.downcast_ref::<Opaque>(); }", "remain typed"),
        ]:
            with self.subTest(mutation=mutation):
                self.refused(relative, "", mutation, reason)

    def test_named_owner_must_use_its_registered_read(self):
        self.refused("scan.rs", "mod captured;", "", "typed capture registry")
        self.refused("scan/captured/mysql.rs", "engine_ids::MYSQL", "engine_ids::MSSQL", "another capture owner")
        self.refused("scan/captured/mssql.rs", "", "fn apply() { Evidence::authenticated(x) }", "registered validator")

    def test_admission_cannot_be_ignored_or_fulfilled_by_comments(self):
        for required, mutation, reason in [
            ("captured.into_scan_analysis(roster, route, self.analysis)?", "captured.into_analysis()", "saved route"),
            ("access.require_owner(&self.engine)?;", "let _ = access.require_owner(&self.engine);", "registered capture owner"),
            ("(self.validate)(&read, access)?;", "// (self.validate)(&read, access)?;", "validation failure"),
            ("self.append))", "another_slot))", "registered append"),
            ("require_owner(&snapshot.server.engine)?;", "require_owner(owner.id())?;", "settled snapshot owner"),
        ]:
            with self.subTest(mutation=mutation):
                self.refused("scan/captured.rs", required, mutation, reason)


class FinalArchitectureTests(unittest.TestCase):
    def test_new_provider_inherits_the_all_target_core_and_roster_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "crates/engines/example/provider/Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('[package]\nname = "new-source-driver"\n')
            for forbidden in ("culprit-core", "culprit-portable-roster"):
                def dependency_tree(package, features, target, *, edges):
                    self.assertEqual(package, "new-source-driver")
                    self.assertEqual(edges, "normal,build,dev")
                    return {forbidden} if features is BOUNDARIES.ALL_FEATURES and target == "all" else set()
                with self.subTest(forbidden=forbidden), patch.object(BOUNDARIES, "dependencies", dependency_tree):
                    with redirect_stdout(StringIO()), self.assertRaisesRegex(RuntimeError, forbidden):
                        BOUNDARIES.verify_provider_graphs(root)

    def test_isolated_sources_reject_foreign_policy_and_host_dependencies_behind_a_feature(self):
        for provider, allowed in BOUNDARIES.ISOLATED_SOURCE_DEPENDENCIES.items():
            foreign_knowledge = {"culprit-clickhouse-knowledge", "culprit-sqlite-knowledge"} - allowed
            for forbidden in ["culprit-core", "culprit-portable-roster", *sorted(foreign_knowledge)]:
                with self.subTest(provider=provider, forbidden=forbidden):
                    workspace = self.fixture()
                    workspace.packages.update({name: {} for name in BOUNDARIES.ISOLATED_SOURCE_DEPENDENCIES})
                    workspace.packages[provider] = {
                        "dependencies": {"culprit-read": {}},
                        "features": {"probe": ["culprit-read/probe"]},
                    }
                    workspace.packages["culprit-read"] = {}
                    BOUNDARIES.verify_isolated_source_manifests(workspace)
                    workspace.packages["culprit-read"] = {
                        "features": {"probe": ["dep:extra"]},
                        "target": {
                            'cfg(windows)': {
                                "build-dependencies": {"extra": {"package": forbidden, "optional": True}},
                            },
                        },
                    }
                    with self.assertRaisesRegex(RuntimeError, rf"{provider} .*forbidden manifest dependencies {forbidden}"):
                        BOUNDARIES.verify_isolated_source_manifests(workspace)

    def test_sqlite_knowledge_rejects_an_optional_target_build_driver(self):
        guard = runpy.run_path(str(BOUNDARIES.ROOT / "dev/warehouse-read-boundary.py"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Cargo.toml").write_text("[workspace.dependencies]\n")
            knowledge = root / "crates/engines/sqlite/knowledge/Cargo.toml"
            knowledge.parent.mkdir(parents=True)
            package = '[package]\nname = "culprit-sqlite-knowledge"\n'
            rule = ("sqlite", "culprit-sqlite-knowledge", {"culprit-model"}, set())
            knowledge.write_text(package)
            BOUNDARIES.verify_sqlite_knowledge_manifests(guard["Workspace"](root), [rule])
            knowledge.write_text(
                package + '\n[features]\nfile-reader = ["dep:reader"]\n'
                '[target."cfg(windows)".build-dependencies]\n'
                'reader = { package = "rusqlite", version = "1", optional = true }\n'
            )
            with self.assertRaisesRegex(RuntimeError, r"file-reader.*forbidden manifest dependencies rusqlite"):
                BOUNDARIES.verify_sqlite_knowledge_manifests(guard["Workspace"](root), [rule])

    def setUp(self):
        self.guard = runpy.run_path(str(BOUNDARIES.WAREHOUSE_GUARD))

    def fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Cargo.toml").write_text('[workspace.dependencies]\nculprit-core = "1"\n')
            return self.guard["Workspace"](root)

    def test_notification_selections_never_enable_analytical_delivery(self):
        for sink in ("notify", "notify-webhook", "notify-all"):
            with self.subTest(sink=sink):
                workspace = self.guard["Workspace"](BOUNDARIES.ROOT)
                workspace.packages["culprit-core"]["dependencies"].pop("culprit-read", None)
                manifest = workspace.packages["culprit-workspace"]
                manifest["dependencies"]["optional-store"] = {"optional": True, "package": "culprit-store-registry"}
                manifest["features"][sink].append("dep:optional-store")
                with self.assertRaisesRegex(RuntimeError, r"notify.*culprit-store-registry"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])

    def test_transitive_runtime_features_are_checked_in_the_resolved_graph(self):
        for feature in ("net", "rt-multi-thread", "process"):
            graph = ["culprit-read v1|", "external v1|", "tokio v1|rt,time", f"tokio v1|{feature} (*)"]
            with self.subTest(feature=feature), patch.object(BOUNDARIES, "tree_output", return_value=graph) as tree:
                with self.assertRaisesRegex(RuntimeError, f"culprit-read.*tokio/{feature}"):
                    BOUNDARIES.verify_runtime_features("culprit-read")
                tree.assert_called_once_with("culprit-read", BOUNDARIES.ALL_FEATURES, "{p}|{f}", "all")

    def test_each_notification_feature_selects_exactly_its_own_adapter(self):
        workspace = self.guard["Workspace"](BOUNDARIES.ROOT)
        manifest = workspace.packages["culprit-workspace"]
        for feature in ["notify", "notify-webhook", "notify-all"]:
            with self.subTest(feature=feature):
                old = manifest["features"][feature]
                manifest["features"][feature] = (
                    ["notify-slack"] if feature == "notify-all" else old + ["dep:culprit-notify-slack"]
                )
                with self.assertRaisesRegex(RuntimeError, r"notify.*adapter"):
                    BOUNDARIES.verify_feature_dependencies(workspace)
                manifest["features"][feature] = old

    def test_auxiliary_dependencies_require_the_feature_that_uses_them(self):
        for package, feature, dependency in (
            ("culprit-postgres-portable", "plan-codecs", "serde_json"),
            ("culprit-yugabyte-portable", "plan-codecs", "serde_json"),
            ("culprit-yugabyte-provider", "native-test-support", "culprit-pgwire"),
            ("culprit-mssql-provider", "native-test-support", "culprit-plans"),
            ("culprit-mssql-provider", "native-test-support", "serde"),
            ("culprit-workspace", "clickhouse", "culprit-clickhouse-portable"),
        ):
            with self.subTest(package=package, dependency=dependency):
                workspace = self.fixture()
                switches = {feature: ["dep:extra"], "default": [], "relay": []}
                workspace.packages[package] = {
                    "features": switches,
                    "target": {"cfg(unix)": {"dependencies": {"extra": {"optional": True, "package": dependency}}}},
                    "dev-dependencies": {dependency: "1"},
                }
                BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])
                switches["relay"].append("dep:extra")
                with self.assertRaisesRegex(RuntimeError, rf"{package}.*{dependency}.*{feature}"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])

    def test_shared_runtime_services_cannot_acquire_native_readers(self):
        for consumer in ("culprit-archive-web", "culprit-evidence", "culprit-warehouse", "culprit-notify",
                         "culprit-collector", "culprit-collector-host", "culprit-synthesis", "culprit-store-registry"):
            with self.subTest(consumer=consumer):
                workspace = self.fixture()
                workspace.packages[consumer] = {"dev-dependencies": {"culprit-read": "1"}}
                BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])
                workspace.packages[consumer]["target"] = {
                    'cfg(unix)': {"build-dependencies": {"native": {"package": "culprit-read", "optional": True}}}
                }
                with self.assertRaisesRegex(RuntimeError, rf"{consumer} directly depends on culprit-read"):
                    BOUNDARIES.verify_direct_owner_dependencies(workspace, [])
                with self.assertRaisesRegex(RuntimeError, rf"{consumer}.*culprit-read"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])
        for forbidden in ("culprit-read", BOUNDARIES.DRIVER_STREAM):
            for manifest in (
                {"dev-dependencies": {forbidden: "1"}},
                {"dev-dependencies": {"reader_alias": {"package": forbidden, "workspace": True}}},
                {"target": {'cfg(unix)': {"dev-dependencies": {"reader_alias": {"package": forbidden}}}}},
            ):
                with self.subTest(consumer="culprit-core", forbidden=forbidden, manifest=manifest):
                    workspace = self.fixture()
                    workspace.workspace[forbidden] = {"path": f"crates/{forbidden}"}
                    workspace.packages["culprit-core"] = manifest
                    with self.assertRaisesRegex(RuntimeError, rf"culprit-core directly depends on {forbidden}"):
                        BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])

    def test_core_rejects_read_and_driver_stream_across_renamed_optional_target_build_and_indirect_edges(self):
        for target in ("culprit-read", BOUNDARIES.DRIVER_STREAM):
            direct_shapes = (
                ("renamed-direct", {"dependencies": {"reader_alias": {"package": target}}}),
                ("renamed-workspace", {"dependencies": {"reader_alias": {"package": target, "workspace": True}}}),
                ("shadowed-workspace-alias", {"dependencies": {"serde": {"package": target, "workspace": True}}}),
                ("optional-explicit-dep", {
                    "dependencies": {"reader_alias": {"package": target, "optional": True}},
                    "features": {"default": [], "extra": ["dep:reader_alias"]},
                }),
                ("optional-implicit", {
                    "dependencies": {"reader_alias": {"package": target, "optional": True}},
                }),
                ("target-specific", {
                    "target": {'cfg(windows)': {"dependencies": {"reader_alias": {"package": target}}}},
                }),
                ("build", {
                    "build-dependencies": {"reader_alias": {"package": target}},
                }),
                ("target-build", {
                    "target": {'cfg(unix)': {"build-dependencies": {"reader_alias": {"package": target, "optional": True}}}},
                }),
            )
            for label, manifest in direct_shapes:
                with self.subTest(target=target, shape=label):
                    workspace = self.fixture()
                    workspace.workspace["serde"] = "1"
                    workspace.workspace[target] = {"path": f"crates/{target}"}
                    workspace.packages["culprit-core"] = manifest
                    if label == "optional-explicit-dep":
                        workspace.reject_dependencies("culprit-core", (), {target})
                        workspace.reject_dependencies("culprit-core", ("default",), {target})
                    with self.assertRaisesRegex(RuntimeError, rf"culprit-core directly depends on {target}"):
                        BOUNDARIES.verify_direct_owner_dependencies(workspace, [])
                    with self.assertRaisesRegex(RuntimeError, rf"culprit-core .*forbidden manifest dependencies .*{target}"):
                        BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])

            # Indirect via a permitted owner (`culprit-pgwire-host`), where `verify_direct_owner_dependencies` passes.
            with self.subTest(target=target, shape="indirect-permitted-owner"):
                workspace = self.fixture()
                workspace.workspace[target] = {"path": f"crates/{target}"}
                workspace.packages["culprit-core"] = {"dependencies": {"wire": {"package": BOUNDARIES.PGWIRE_HOST}}}
                workspace.packages[BOUNDARIES.PGWIRE_HOST] = {
                    "dependencies": {"reader_alias": {"package": target, "workspace": True}},
                }
                BOUNDARIES.verify_direct_owner_dependencies(workspace, [])
                with self.assertRaisesRegex(RuntimeError, rf"culprit-core .*forbidden manifest dependencies .*{target}"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])

            # Indirect via a neutral relay crate not listed in `default_rules()["culprit-core"]`.
            with self.subTest(target=target, shape="indirect-neutral-relay"):
                workspace = self.fixture()
                workspace.workspace[target] = {"path": f"crates/{target}"}
                workspace.packages["culprit-core"] = {
                    "dependencies": {"relay": {"package": "culprit-neutral-relay"}},
                    "features": {"default": [], "activate": ["relay/hidden"]},
                }
                workspace.packages["culprit-neutral-relay"] = {
                    "features": {"hidden": ["dep:reader_alias"]},
                    "target": {
                        'cfg(windows)': {
                            "build-dependencies": {
                                "reader_alias": {"package": target, "workspace": True, "optional": True},
                            },
                        },
                    },
                }
                self.assertNotIn("culprit-neutral-relay", BOUNDARIES.default_rules()["culprit-core"])
                workspace.reject_dependencies("culprit-core", (), {target})
                workspace.reject_dependencies("culprit-core", ("default",), {target})
                with self.assertRaisesRegex(
                    RuntimeError, rf"culprit-core \('activate', 'default'\): forbidden manifest dependencies {target}$"
                ):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])

    def test_final_graphs_checks_core_and_archive_web_across_all_selections_and_targets(self):
        notifications = dict(BOUNDARIES.notification_selections())

        def run_final(injected_package=None, injected_selection=None, injected_leak=None):
            seen = []

            def graph(package, features=None, target=None, *, edges="normal,build"):
                seen.append((package, features, target, edges))
                if package == "culprit-workspace" and features in notifications:
                    return set(notifications[features])
                if (package, (features, target)) == (injected_package, injected_selection):
                    return {injected_leak}
                if package == "culprit-core" and features is BOUNDARIES.ALL_FEATURES:
                    return {"roxmltree"}
                return set()

            with patch.object(BOUNDARIES, "dependencies", side_effect=graph), \
                    patch.object(BOUNDARIES, "verify_final_manifest_graphs"), \
                    patch.object(BOUNDARIES, "verify_isolated_source_manifests"), \
                    patch.object(BOUNDARIES, "verify_sqlite_knowledge_manifests"), \
                    patch.object(BOUNDARIES, "verify_warehouse_reader_manifests"), \
                    patch.object(BOUNDARIES, "verify_provider_graphs"), \
                    patch.object(BOUNDARIES, "verify_warehouse_compositions"), \
                    patch.object(BOUNDARIES, "verify_final_source"), \
                    patch.object(BOUNDARIES, "verify_read_features") as read_features, \
                    patch.object(BOUNDARIES, "tree_output", return_value=[]), \
                    redirect_stdout(StringIO()):
                BOUNDARIES.verify_final_graphs()
            return seen, read_features

        seen, read_features = run_final()
        for package in ("culprit-core", "culprit-archive-web"):
            for features, target in BOUNDARIES.FINAL_SELECTIONS:
                self.assertIn((package, features, target, "normal,build"), seen)
                if package == "culprit-archive-web":
                    read_features.assert_any_call("culprit-archive-web", features, target=target)

        for selection in ((None, None), ("", None)):
            with self.subTest(package="culprit-core", selection=selection, leak="roxmltree"):
                with self.assertRaisesRegex(RuntimeError, r"culprit-core \[.*\] includes forbidden build dependencies: roxmltree"):
                    run_final("culprit-core", selection, "roxmltree")

        for package, leaks in (
            ("culprit-core", ("culprit-read", BOUNDARIES.DRIVER_STREAM)),
            ("culprit-archive-web", ("culprit-read", BOUNDARIES.DRIVER_STREAM)),
        ):
            for leak in leaks:
                for selection in BOUNDARIES.FINAL_SELECTIONS:
                    with self.subTest(package=package, leak=leak, selection=selection):
                        with self.assertRaisesRegex(
                            RuntimeError, rf"{package} \[.*\] includes forbidden build dependencies: {leak}"
                        ):
                            run_final(package, selection, leak)

    def test_workspace_rejects_direct_normal_and_build_knowledge_while_allowing_dev(self):
        knowledge_rules = list(BOUNDARIES.final_knowledge_rules(BOUNDARIES.ROOT))
        self.assertEqual(len(knowledge_rules), 7)
        for _, knowledge_pkg, _, allowed_consumers in knowledge_rules:
            self.assertNotIn("culprit-workspace", allowed_consumers)
            workspace = self.fixture()
            workspace.workspace[knowledge_pkg] = {"path": f"crates/{knowledge_pkg}"}
            workspace.packages["culprit-workspace"] = {
                "dev-dependencies": {knowledge_pkg: {"workspace": True}},
                "target": {
                    'cfg(unix)': {
                        "dev-dependencies": {"knowledge_alias": {"package": knowledge_pkg, "workspace": True}},
                    },
                },
            }
            BOUNDARIES.verify_direct_owner_dependencies(workspace, knowledge_rules)

            forbidden_shapes = (
                ("normal", {"dependencies": {knowledge_pkg: {"workspace": True}}}),
                ("renamed-workspace", {"dependencies": {"knowledge_alias": {"package": knowledge_pkg, "workspace": True}}}),
                ("optional", {"dependencies": {knowledge_pkg: {"workspace": True, "optional": True}}}),
                ("target-normal", {
                    "target": {'cfg(unix)': {"dependencies": {"knowledge_alias": {"package": knowledge_pkg, "optional": True}}}},
                }),
                ("build", {"build-dependencies": {knowledge_pkg: {"workspace": True}}}),
                ("target-build", {
                    "target": {
                        'cfg(windows)': {
                            "build-dependencies": {
                                "knowledge_alias": {"package": knowledge_pkg, "workspace": True, "optional": True},
                            },
                        },
                    },
                }),
            )
            for label, manifest in forbidden_shapes:
                with self.subTest(knowledge=knowledge_pkg, shape=label):
                    workspace = self.fixture()
                    workspace.workspace[knowledge_pkg] = {"path": f"crates/{knowledge_pkg}"}
                    workspace.packages["culprit-workspace"] = manifest
                    with self.assertRaisesRegex(
                        RuntimeError, rf"culprit-workspace directly depends on {knowledge_pkg} outside its composition boundary"
                    ):
                        BOUNDARIES.verify_direct_owner_dependencies(workspace, knowledge_rules)

            with self.subTest(knowledge=knowledge_pkg, shape="resolved-incoming"):
                with patch.object(BOUNDARIES, "tree_output", return_value=[f"{knowledge_pkg} v0.6.5", "culprit-workspace v0.6.5"]):
                    with self.assertRaisesRegex(
                        RuntimeError, rf"{knowledge_pkg} has forbidden direct normal/build consumers: culprit-workspace"
                    ):
                        BOUNDARIES.verify_knowledge_consumers(knowledge_pkg, allowed_consumers)

    def test_protocol_rejects_transitive_tokio_core_and_drivers_in_manifest_and_resolved_graphs(self):
        forbidden_targets = ("tokio", "culprit-core", "tiberius", "tokio-postgres", "mysql_async", "rusqlite")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            ws_deps = "\n".join(f'{name} = "1"' for name in forbidden_targets)
            (root / "Cargo.toml").write_text(
                f'[workspace.dependencies]\nculprit-model = {{ path = "crates/culprit-model" }}\n{ws_deps}\n'
            )
            for package in BOUNDARIES.LOWER_TRANSPORT:
                manifest = root / "crates" / package / "Cargo.toml"
                manifest.parent.mkdir(parents=True)
                manifest.write_text(f'[package]\nname = "{package}"\n')
            BOUNDARIES.verify_lower_transport_manifests(root)

            protocol_manifest = root / "crates/culprit-protocol/Cargo.toml"
            base_text = protocol_manifest.read_text()
            for leak in forbidden_targets:
                for section in ("dependencies", "dev-dependencies", "target.'cfg(unix)'.build-dependencies"):
                    for declaration in (
                        f'{leak} = "1"\n',
                        f'hidden = {{ package = "{leak}", workspace = true, optional = true }}\n',
                    ):
                        with self.subTest(graph="lower-transport", leak=leak, section=section, declaration=declaration.strip()):
                            protocol_manifest.write_text(f"{base_text}\n[{section}]\n{declaration}")
                            with self.assertRaisesRegex(
                                RuntimeError, rf"culprit-protocol/Cargo\.toml .* forbidden dependency {leak}"
                            ):
                                BOUNDARIES.verify_lower_transport_manifests(root)
            protocol_manifest.write_text(base_text)

        for leak in forbidden_targets:
            for shape in ("direct", "renamed-workspace", "transitive"):
                with self.subTest(graph="final-manifest", leak=leak, shape=shape):
                    workspace = self.fixture()
                    workspace.workspace[leak] = "1"
                    if shape == "direct":
                        workspace.packages["culprit-protocol"] = {"dependencies": {leak: "1"}}
                    elif shape == "renamed-workspace":
                        workspace.packages["culprit-protocol"] = {
                            "dependencies": {"hidden": {"package": leak, "workspace": True}},
                        }
                    else:
                        workspace.packages["culprit-protocol"] = {
                            "dependencies": {"culprit-model": {"path": "../culprit-model"}},
                            "features": {"default": [], "extra": ["culprit-model/hidden"]},
                        }
                        workspace.packages["culprit-model"] = {
                            "features": {"hidden": ["dep:hidden_dep"]},
                            "target": {
                                'cfg(windows)': {
                                    "build-dependencies": {
                                        "hidden_dep": {"package": leak, "workspace": True, "optional": True},
                                    },
                                },
                            },
                        }
                    with self.assertRaisesRegex(
                        RuntimeError, rf"culprit-protocol .*forbidden manifest dependencies .*{leak}"
                    ):
                        BOUNDARIES.verify_final_manifest_graphs(workspace, {"culprit-protocol"}, [])

            with self.subTest(graph="foundation-resolved", leak=leak):
                def foundation_tree(command, **_):
                    if "--invert" in command:
                        packages = ("culprit-mssql", "culprit-core", "culprit-mssql-provider")
                    else:
                        pkg = command[command.index("--package") + 1]
                        packages = (pkg, leak) if pkg == "culprit-protocol" else (pkg,)
                    return subprocess.CompletedProcess(command, 0, stdout="\n".join(f"{name} v0.1.0" for name in packages))

                with patch.object(BOUNDARIES.subprocess, "run", side_effect=foundation_tree), redirect_stdout(StringIO()):
                    with self.assertRaisesRegex(
                        RuntimeError, rf"culprit-protocol .*forbidden build dependencies: {leak}"
                    ):
                        BOUNDARIES.verify_foundation_dependencies()

            forbidden_set = BOUNDARIES.final_forbidden_dependencies("culprit-protocol", [])
            for features, target in BOUNDARIES.FINAL_SELECTIONS:
                with self.subTest(graph="final-resolved", leak=leak, features=features, target=target):
                    with patch.object(BOUNDARIES, "dependencies", return_value={leak}):
                        with self.assertRaisesRegex(
                            RuntimeError, rf"culprit-protocol \[.*\] includes forbidden build dependencies: {leak}"
                        ):
                            BOUNDARIES.verify("culprit-protocol", features, forbidden_set, target=target)

    def test_only_streaming_drivers_and_the_wire_host_can_own_row_delivery(self):
        stream = "culprit-driver-stream"
        owners = {"culprit-mssql-provider", "culprit-mysql-provider", "culprit-pgwire-host"}
        workspace = self.fixture()
        workspace.packages[stream] = {"dependencies": {"culprit-read": "1", "culprit-model": "1"}}
        for owner in owners:
            workspace.packages[owner] = {"dependencies": {stream: "1"}}
        BOUNDARIES.verify_direct_owner_dependencies(workspace, [])
        for consumer in (BOUNDARIES.SOURCES - owners) | {"culprit-core", "culprit-workspace", "culprit-read", "culprit-pgwire"}:
            with self.subTest(consumer=consumer):
                workspace.packages[consumer] = {"target": {
                    "cfg(unix)": {"build-dependencies": {"rows": {"package": stream, "optional": True}}}
                }}
                with self.assertRaisesRegex(RuntimeError, f"{consumer} directly depends on {stream}"):
                    BOUNDARIES.verify_direct_owner_dependencies(workspace, [])
                del workspace.packages[consumer]

    def test_live_provider_execution_stops_at_native_applications(self):
        workspace = self.fixture()
        workspace.packages.update({
            "culprit-workspace": {"dependencies": {
                provider: {"optional": True} for provider in BOUNDARIES.SOURCES
            }},
            "culprit-cli": {"dependencies": {"culprit-workspace": "1", "culprit-mcp": "1"}},
            "culprit-mcp": {"dependencies": {"culprit-workspace": "1"}},
            "culprit-app": {"dependencies": {"culprit-workspace": "1"}},
            "culprit-archive-web": {"dev-dependencies": {"culprit-workspace": "1"}},
            "culprit-core": {},
        })
        BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])
        # Even an inactive platform edge would make an offline reader recheck live drivers.
        for owner in ("culprit-workspace", "culprit-cli", "culprit-mcp", "culprit-app"):
            with self.subTest(owner=owner):
                workspace.packages["culprit-archive-web"]["dependencies"] = {"culprit-relay": "1"}
                workspace.packages["culprit-relay"] = {
                    "target": {'cfg(windows)': {
                        "build-dependencies": {"native": {"package": owner, "optional": True}},
                    }},
                }
                with self.assertRaisesRegex(RuntimeError, rf"culprit-relay directly depends on {owner}"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, set(), [])

    def test_cloud_and_query_log_cannot_import_native_reports_under_any_feature(self):
        for package in ("culprit-cloud", "culprit-querylog"):
            with self.subTest(package=package):
                self.assertIn(package, BOUNDARIES.FINAL_ROOTS)
                self.assertIn("culprit-core", BOUNDARIES.default_rules()[package])
                workspace = self.fixture()
                workspace.packages[package] = {
                    "dependencies": {"reports": {"package": "culprit-core", "optional": True}},
                    "features": {"restore": ["dep:reports"]},
                }
                with self.assertRaisesRegex(RuntimeError, rf"{package} .*forbidden manifest dependencies culprit-core"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, {package}, [])

    def test_engine_neutral_packages_cannot_acquire_a_portable_engine_through_a_feature(self):
        for package in sorted(BOUNDARIES.ENGINE_NEUTRAL_ROOTS | {"culprit-model", "culprit-plans"}):
            with self.subTest(package=package):
                workspace = self.fixture()
                workspace.packages[package] = {
                    "dependencies": {"relay": {"package": "culprit-relay"}},
                    "features": {"profile": ["relay/codec"]},
                }
                workspace.packages["culprit-relay"] = {
                    "features": {"codec": ["dep:extra"]},
                    "target": {
                        'cfg(windows)': {
                            "build-dependencies": {"extra": {"package": "culprit-sqlite-portable", "optional": True}},
                        },
                    },
                }
                workspace.reject_dependencies(package, ("default",), {"culprit-sqlite-portable"})
                with self.assertRaisesRegex(RuntimeError, rf"{package} .*forbidden manifest dependencies culprit-sqlite-portable"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, {package}, [])
                self.assertIn(package, BOUNDARIES.FINAL_ROOTS)

    def test_query_log_reads_dialects_without_selecting_an_engine(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            crate = root / "crates/culprit-querylog"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "culprit-querylog"\n')
            (crate / "src/lib.rs").write_text('const OWNER: &str = "sqlite";\n')
            with self.assertRaisesRegex(RuntimeError, r"culprit-querylog/src/lib\.rs:1"):
                BOUNDARIES.verify_final_engine_sources(root, BOUNDARIES.RustSources(root, strict=True))

    def test_collector_journals_stay_independent_of_native_owners_under_all_features(self):
        for package in ("culprit-collector", "culprit-collector-host"):
            self.assertIn(package, BOUNDARIES.FINAL_SERVICES)
            for forbidden in ("culprit-core", "culprit-portable-roster", "culprit-workspace"):
                with self.subTest(package=package, forbidden=forbidden):
                    self.assertIn(forbidden, BOUNDARIES.default_rules()[package])
                    workspace = self.fixture()
                    workspace.packages[package] = {
                        "dependencies": {"extra": {"package": forbidden, "optional": True}},
                        "features": {"restore": ["dep:extra"]},
                    }
                    with self.assertRaisesRegex(RuntimeError, rf"{package} .*forbidden manifest dependencies {forbidden}"):
                        BOUNDARIES.verify_final_manifest_graphs(workspace, {package}, [])

    def test_collector_journal_driver_does_not_exempt_target_engine_names(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for package in ("culprit-collector", "culprit-evidence"):
                crate = root / "crates" / package
                (crate / "src").mkdir(parents=True)
                (crate / "Cargo.toml").write_text(f'[package]\nname = "{package}"\n')
                (crate / "src/lib.rs").write_text(
                    'use rusqlite::Connection;\n'
                    'const OWNER: &str = "sqlite";\n'
                    'fn route() { let _ = Engine::Sqlite; }\n'
                    'const TEXT: &str = "rusqlite::Connection";\n'
                    'use my_rusqlite::Connection as Other;\n'
                    'fn flags() { let _ = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY; }\n'
                    'fn error() { let _ = rusqlite::Error::SqliteFailure; }\n'
                    'fn own_flags() { let _ = LocalFlags::SQLITE_OPEN_READ_ONLY; }\n'
                    'const UNRELATED_PATH: &str = "journal.sqlite3";\n'
                )
            (root / "crates/culprit-collector/src/journal_open.rs").write_text(
                'pub(crate) const CAPTURE_JOURNAL_FILENAME: &str = "journal.sqlite3";\n'
                'pub(crate) const DELIVERY_JOURNAL_FILENAME: &str = "delivery.sqlite3";\n'
                'pub(crate) const SCHEDULE_JOURNAL_FILENAME: &str = "schedule.sqlite3";\n'
                'const TARGET: &str = "sqlite";\n'
            )
            with (root / "crates/culprit-collector/src/lib.rs").open("a") as source:
                source.write("mod journal_open;\n")
            rust = BOUNDARIES.RustSources(root, strict=True)
            collector = list(BOUNDARIES.foundation_engine_sites(root, root / "crates/culprit-collector", rust))
            evidence = list(BOUNDARIES.foundation_engine_sites(root, root / "crates/culprit-evidence", rust))
            self.assertEqual(sorted(site.rsplit("/", 1)[1] for site in collector),
                             ["journal_open.rs:4 sqlite", "lib.rs:2 sqlite", "lib.rs:3 Sqlite",
                              "lib.rs:4 sqlite", "lib.rs:5 sqlite", "lib.rs:8 SQLITE", "lib.rs:9 sqlite"])
            self.assertEqual(len(evidence), len(collector) + 4)

            protocol = root / "crates/culprit-protocol/src"
            protocol.mkdir(parents=True, exist_ok=True)
            (protocol / "lib.rs").write_text("mod warehouse_connection;\n")
            (protocol / "warehouse_connection.rs").write_text(
                "pub enum WarehouseEndpoint {\n"
                "    Adx { endpoint: String },\n"
                "    Clickhouse { endpoint: String },\n"
                "}\n"
                'const FORBIDDEN_TARGET: &str = "clickhouse";\n'
            )
            rust = BOUNDARIES.RustSources(root, strict=True)
            protocol_sites = list(BOUNDARIES.foundation_engine_sites(root, root / "crates/culprit-protocol", rust))
            self.assertEqual([site.rsplit("/", 1)[1] for site in protocol_sites],
                             ["warehouse_connection.rs:5 clickhouse"])

    def test_final_roots_refuse_core_through_direct_transitive_and_optional_edges(self):
        knowledge = [(tag, f"culprit-{tag}", set(), set())
                     for tag in (*sorted(BOUNDARIES.ENGINE_DIRS), "postgres-family")]
        for root in sorted(BOUNDARIES.FINAL_ROOTS | BOUNDARIES.STORES | BOUNDARIES.RECOVERY | {entry[1] for entry in knowledge}):
            for kind in ("direct", "transitive", "optional-build"):
                with self.subTest(root=root, kind=kind):
                    workspace = self.fixture()
                    manifests = workspace.packages
                    core = {"workspace": True}
                    manifests[root] = {"dev-dependencies": {"culprit-core": core}}
                    BOUNDARIES.verify_final_manifest_graphs(workspace, {root}, [])
                    if kind == "direct":
                        manifests[root]["dependencies"] = {"culprit-core": core}
                    elif kind == "transitive":
                        manifests[root]["dependencies"] = {"relay": {"package": "culprit-relay"}}
                        manifests["culprit-relay"] = {"dependencies": {"culprit-core": core}}
                    else:
                        manifests[root]["target"] = {
                            'cfg(windows)': {"build-dependencies": {"culprit-core": {**core, "optional": True}}}
                        }
                        manifests[root]["features"] = {"feature-a": ["feature-b"], "feature-b": ["dep:culprit-core"]}
                        workspace.reject_dependencies(root, (), {"culprit-core"})
                        workspace.reject_dependencies(root, ("default",), {"culprit-core"})
                    knowledge_root = [entry for entry in knowledge if entry[1] == root]
                    generic_root = set() if knowledge_root else {root}
                    with self.assertRaisesRegex(RuntimeError, rf"{root} .*forbidden manifest dependencies culprit-core"):
                        BOUNDARIES.verify_final_manifest_graphs(workspace, generic_root, knowledge_root)

    def test_direct_owner_edges_include_external_workspace_members_and_inherited_target_aliases(self):
        for owner in (
            "culprit-postgres-provider", "culprit-postgres-knowledge", "culprit-notify-webhook",
            "culprit-auth-aws", "culprit-blob-azure", "culprit-store-adx",
            "culprit-auth-example", "culprit-blob-example", "culprit-store-example", "culprit-notify-example",
        ):
            with self.subTest(owner=owner), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "Cargo.toml").write_text(
                    '[workspace]\nmembers = ["app/desktop", "engines/*"]\n[workspace.dependencies]\n'
                    f'implementation = {{ package = "{owner}", path = "engines/component" }}\n'
                )
                (root / "engines/component").mkdir(parents=True)
                (root / "engines/component/Cargo.toml").write_text(f'[package]\nname = "{owner}"\n')
                app = root / "app/desktop/Cargo.toml"
                app.parent.mkdir(parents=True)
                rules = [("postgres", "culprit-postgres-knowledge", set(), {"culprit-core", "culprit-postgres-provider"})]
                declaration = 'implementation = { workspace = true, optional = true }\n'
                app.write_text('[package]\nname = "desktop"\n[dev-dependencies]\n' + declaration)
                BOUNDARIES.verify_direct_owner_dependencies(self.guard["Workspace"](root), rules)
                with app.open("a") as manifest:
                    manifest.write('[target."cfg(windows)".build-dependencies]\n' + declaration)
                with self.assertRaisesRegex(RuntimeError, f"desktop directly depends on {owner}"):
                    BOUNDARIES.verify_direct_owner_dependencies(self.guard["Workspace"](root), rules)

    def test_store_registry_composes_adapters_without_acquiring_driver_or_notification_ownership(self):
        workspace = self.fixture()
        registry = "culprit-store-registry"
        adapters = {"culprit-store-example", "culprit-blob-example", "culprit-auth-example"}
        workspace.packages.update({name: {} for name in adapters})
        workspace.packages[registry] = {"dependencies": {name: {} for name in adapters}}
        workspace.packages["culprit-workspace"] = {"dependencies": {name: {} for name in adapters | {registry}}}
        workspace.packages["culprit-archive-web"] = {"dependencies": {registry: {}}}
        BOUNDARIES.verify_direct_owner_dependencies(workspace, [])
        for forbidden in ("culprit-postgres-provider", "culprit-notify-example"):
            with self.subTest(forbidden=forbidden):
                workspace.packages[forbidden] = {}
                dependencies = workspace.packages[registry]["dependencies"]
                dependencies["foreign"] = {"package": forbidden}
                with self.assertRaisesRegex(RuntimeError, f"{registry} directly depends on {forbidden}"):
                    BOUNDARIES.verify_direct_owner_dependencies(workspace, [])

    def test_all_features_includes_implicit_optional_edges(self):
        workspace = self.fixture()
        workspace.packages["culprit-read"] = {
            "target": {'cfg(unix)': {"dependencies": {"facade": {"package": "culprit-core", "optional": True}}}},
        }
        self.assertEqual(workspace.all_features("culprit-read"), ("facade",))
        with self.assertRaisesRegex(RuntimeError, "culprit-read.*culprit-core"):
            BOUNDARIES.verify_final_manifest_graphs(workspace, {"culprit-read"}, [])

    def test_synthesis_cannot_acquire_a_second_check_pipeline(self):
        reader = "culprit-synthesis"
        for package in ("culprit-checks", "culprit-check-kit"):
            with self.subTest(package=package):
                self.assertIn(package, BOUNDARIES.default_rules()[reader])
                workspace = self.fixture()
                workspace.packages[reader] = {
                    "dependencies": {"bridge": {"package": "culprit-relay"}},
                }
                workspace.packages["culprit-relay"] = {
                    "target": {'cfg(windows)': {"build-dependencies": {"pipeline": {"package": package}}}},
                }
                with self.assertRaisesRegex(RuntimeError, rf"{reader} .*forbidden manifest dependencies {package}"):
                    BOUNDARIES.verify_final_manifest_graphs(workspace, {reader}, [])

    def test_warehouse_rejects_concrete_adapters_in_normal_build_and_optional_features(self):
        self.assertTrue(BOUNDARIES.WAREHOUSE_FORBIDDEN_ADAPTERS <= BOUNDARIES.default_rules()["culprit-warehouse"])
        for adapter in sorted(BOUNDARIES.WAREHOUSE_FORBIDDEN_ADAPTERS):
            for kind in ("normal", "build", "optional-feature"):
                with self.subTest(adapter=adapter, kind=kind):
                    workspace = self.fixture()
                    manifest = {"dev-dependencies": {adapter: {"path": adapter}}}
                    workspace.packages["culprit-warehouse"] = manifest
                    BOUNDARIES.verify_final_manifest_graphs(workspace, {"culprit-warehouse"}, [])
                    if kind == "normal":
                        manifest["dependencies"] = {adapter: {"path": adapter}}
                    elif kind == "build":
                        manifest["build-dependencies"] = {adapter: {"path": adapter}}
                    else:
                        manifest["dependencies"] = {adapter: {"path": adapter, "optional": True}}
                        manifest["features"] = {"adapter-extra": [f"dep:{adapter}"]}
                    with self.assertRaisesRegex(RuntimeError, rf"culprit-warehouse .*forbidden manifest dependencies {adapter}"):
                        BOUNDARIES.verify_final_manifest_graphs(workspace, {"culprit-warehouse"}, [])

    def test_culprit_process_inventory_and_layer_rules(self):
        self.assertIn("culprit-process", BOUNDARIES.FINAL_LOWER)
        self.assertEqual(BOUNDARIES.FOUNDATION_LAYERS["culprit-process"], {"culprit-model", "culprit-protocol", "culprit-auth"})
        self.assertTrue({"culprit-process", "process-wrap"} <= BOUNDARIES.PORTABLE_FORBIDDEN)
        self.assertTrue({"culprit-process", "process-wrap"} <= BOUNDARIES.KNOWLEDGE_IO)
        rules = BOUNDARIES.default_rules()
        self.assertIn("culprit-process", rules)
        self.assertTrue({"culprit-core", "culprit-workspace", "culprit-http"} <= rules["culprit-process"])
        for isolated in (
            "culprit-warehouse", "culprit-auth", "culprit-http", "culprit-evidence",
            "culprit-synthesis", "culprit-collector", "culprit-collector-host", "culprit-read", "culprit-checks",
        ):
            self.assertTrue({"culprit-process", "process-wrap"} <= rules[isolated], isolated)
            for dep in ("culprit-process", "process-wrap"):
                with self.subTest(package=isolated, dep=dep):
                    workspace = self.fixture()
                    workspace.packages[isolated] = {"dependencies": {dep: {"path": dep}}}
                    with self.assertRaisesRegex(RuntimeError, rf"{isolated} .*forbidden manifest dependencies {dep}"):
                        BOUNDARIES.verify_final_manifest_graphs(workspace, {isolated}, [])

    def test_reader_refuses_target_specific_feature_activation(self):
        workspace = self.guard["Workspace"](BOUNDARIES.ROOT)
        cloud = "culprit-store-adx"
        target = workspace.packages["culprit-workspace"].setdefault("target", {}).setdefault('cfg(windows)', {})
        target.setdefault("build-dependencies", {})[cloud] = {
            "optional": True, "default-features": False, "features": ["write"],
        }
        with self.assertRaisesRegex(AssertionError, r"writer features .*culprit-store-adx"):
            workspace.assert_reader(("warehouse-adx", "evidence-azure"))

    def test_resolved_reader_and_writer_matrices_are_distinct(self):
        def graphs(package, features, fmt, target):
            self.assertEqual((package, fmt), ("culprit-workspace", "{p}|{f}"))
            self.assertIn(target, BOUNDARIES.WAREHOUSE_TARGETS)
            selection = tuple(features.split(","))
            for expected, store, recovery in self.guard["WRITER_FEATURES"]:
                if expected == selection:
                    return ["culprit-collector v1|", f"{store} v1|write", f"{recovery} v1|write"]
            self.assertIn(selection, self.guard["READ_FEATURES"])
            readers = BOUNDARIES.WAREHOUSE_READER_BASE | self.guard["selected_adapters"](selection)
            return [f"{name} v1|read" for name in readers]

        with patch.object(BOUNDARIES, "tree_output", side_effect=graphs) as tree, redirect_stdout(StringIO()):
            BOUNDARIES.verify_warehouse_compositions(self.guard)
            for target in BOUNDARIES.WAREHOUSE_TARGETS:
                self.assertEqual(sum(call.args[-1] == target for call in tree.call_args_list), 8)
        with patch.object(BOUNDARIES, "tree_output", return_value=["culprit-store-adx v1|write"]):
            with self.assertRaisesRegex(RuntimeError, "forbidden read dependencies"):
                BOUNDARIES.verify_warehouse_compositions(self.guard)

    def test_reader_requires_base_packages_and_every_selected_adapter_in_both_graphs(self):
        selection = ("warehouse-adx", "evidence-azure")
        # Keep the other adapter present so this also detects a check for only one adapter.
        required = {"culprit-evidence", "culprit-synthesis", "culprit-read", "culprit-store-adx", "culprit-blob-azure"}
        self.guard.update(READ_FEATURES=(selection,), WRITER_FEATURES=())
        workspace = self.guard["Workspace"](BOUNDARIES.ROOT)
        states = workspace.closure(selection)
        for missing in sorted(required):
            with self.subTest(missing=missing):
                packages = required - {missing}
                resolved = [f"{name} v1|" for name in packages]
                target = BOUNDARIES.WAREHOUSE_TARGETS[0]
                with patch.object(BOUNDARIES, "tree_output", return_value=resolved):
                    with self.assertRaisesRegex(RuntimeError, rf"\[{target}\]: missing read dependencies: {missing}$"):
                        BOUNDARIES.verify_warehouse_target(self.guard, target)
                manifest = {name: features for name, features in states.items() if name != missing}
                with patch.object(workspace, "closure", return_value=manifest):
                    with self.assertRaisesRegex(RuntimeError, rf"\[manifest\]: missing read dependencies: {missing}$"):
                        BOUNDARIES.verify_warehouse_reader_manifests(self.guard, workspace)

    def test_resolved_reader_refuses_write_on_a_selected_backend(self):
        def graphs(package, features, fmt, target):
            selected = BOUNDARIES.WAREHOUSE_READER_BASE | self.guard["selected_adapters"](features.split(","))
            return [f"{name} v1|{'write' if name == 'culprit-store-adx' else 'read'}" for name in selected]

        with patch.object(BOUNDARIES, "tree_output", side_effect=graphs), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError, r"culprit-workspace enables ingestion features on culprit-store-adx: write"):
                BOUNDARIES.verify_warehouse_compositions(self.guard)


class PlanManifestBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "Cargo.toml").write_text(
            '[workspace.dependencies]\nbridge = { package = "culprit-core", path = "crates/culprit-core" }\n'
            'serde = "1"\nserde_json = "1"\n'
        )
        for package in BOUNDARIES.PLAN_DIRECT:
            path = self.root / "crates" / package / "Cargo.toml"
            path.parent.mkdir(parents=True)
            original = (BOUNDARIES.ROOT / "crates/culprit-wasm/Cargo.toml").read_text() if package == "culprit-wasm" else (
                '[package]\nname = "culprit-plans"\n[dependencies]\n'
                'culprit-model = { path = "../culprit-model", default-features = false }\n'
            )
            path.write_text(original)

    def test_portable_graph_rejects_any_workspace_edge_except_model_even_in_target_dev_or_build(self):
        path = self.root / "crates/culprit-plans/Cargo.toml"
        original = path.read_text()
        BOUNDARIES.verify_plan_manifests(self.root)
        for section in ("dev-dependencies", "target.'cfg(unix)'.build-dependencies", "target.'cfg(windows)'.dependencies"):
            with self.subTest(section=section):
                path.write_text(f"{original}\n[{section}]\nbridge = {{ workspace = true, optional = true }}\n")
                with self.assertRaisesRegex(RuntimeError, r"culprit-plans: .*forbidden workspace dependency culprit-core"):
                    BOUNDARIES.verify_plan_manifests(self.root)
        path.write_text(original + '\n[dev-dependencies]\nculprit-postgres-portable = "0.1"\n')
        with self.assertRaisesRegex(RuntimeError, r"culprit-plans: .*forbidden workspace dependency culprit-postgres-portable"):
            BOUNDARIES.verify_plan_manifests(self.root)

    def test_wasm_refuses_core_and_guard_checks_codecs_and_target_only_catalog(self):
        path = self.root / "crates/culprit-wasm/Cargo.toml"
        original = path.read_text()
        for amended, error in (
            (original + '\n[dev-dependencies]\nbridge.workspace = true\n', "forbidden workspace dependency culprit-core"),
            (original.replace('features = ["plan-codecs"]', 'features = ["native-profile"]'), "standalone dependency/feature"),
            (original.replace('features = ["browser-catalog"]', 'features = ["locales"]'), "standalone dependency/feature"),
        ):
            with self.subTest(error=error):
                path.write_text(amended)
                with self.assertRaisesRegex(RuntimeError, error):
                    BOUNDARIES.verify_plan_manifests(self.root)

    def test_browser_publishers_only_track_declared_catalogs_outside_portable_crates(self):
        root = BOUNDARIES.ROOT
        inputs = BOUNDARIES.BrowserInputs(root)
        index = json.loads(inputs.path("catalog", "index").read_text())
        portable_crates = tuple(path.removesuffix("**") for path in BOUNDARIES.browser_crate_paths(root))
        fragments = {
            f"{directory}/{language}.json"
            for directory in index["fragments"].values() if not directory.startswith(portable_crates)
            for language in index["languages"]
        }
        expected = fragments.intersection(inputs.groups["catalog"].values())
        query = """
          const paths = Bun.YAML.parse(await Bun.file(Bun.argv[1]).text()).on.push.paths;
          const globs = paths.map(pattern => new Bun.Glob(pattern));
          const matches = JSON.parse(await Bun.stdin.text()).filter(path => globs.some(glob => glob.match(path)));
          console.log(JSON.stringify(matches));
        """
        for workflow in ("wasm-sync.yml", "plan-viewer-sync.yml"):
            with self.subTest(workflow=workflow):
                path = root / ".github/workflows" / workflow
                matched = subprocess.check_output(["bun", "-e", query, str(path)], text=True,
                                                  input=json.dumps(sorted(fragments)))
                self.assertEqual(set(json.loads(matched)), expected)

    def test_both_browser_filters_name_the_model_stack_and_portable_inputs(self):
        root = BOUNDARIES.ROOT
        stack = BOUNDARIES.BrowserInputs(root).groups["wasm"]["stack_policy"]
        self.assertEqual(stack, "crates/culprit-model/src/plan/decode_stack_mib.txt")
        BOUNDARIES.verify_browser_filters(root)
        for workflow in ("wasm-sync.yml", "plan-viewer-sync.yml"):
            source = (root / ".github/workflows" / workflow).read_text()
            push_paths = source.split("    paths:\n", 1)[1].split("\n  workflow_dispatch:", 1)[0]
            self.assertIn(f'"{stack}"', push_paths, workflow)
            self.assertIn('"crates/engines/*/portable/**"', push_paths, workflow)
            self.assertNotIn('"crates/culprit-core/**"', push_paths)
            self.assertNotIn('"crates/culprit-collector/schema/storage-code.rs"', push_paths)

    def copy_browser_entry_points(self):
        paths = (BOUNDARIES.ROSTER_PATH / "src/plan_entries.rs", BOUNDARIES.ROSTER_PATH / "src/plan_edit.rs",
                 BOUNDARIES.ROSTER_PATH / "src/plan_lift.rs", Path("crates/culprit-wasm/src/lib.rs"))
        for path in paths:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text((BOUNDARIES.ROOT / path).read_text())

    def test_narrow_plan_surface_never_opens_wide_engine_profiles(self):
        self.copy_browser_entry_points()
        BOUNDARIES.verify_narrow_browser_plan_surface(self.root)
        generated = self.root / BOUNDARIES.ROSTER_PATH / "src/plan_entries.rs"
        generated.write_text(generated.read_text().replace("&owner_mssql::PLAN_POLICY", "&owner_mssql::PROFILE"))
        with self.assertRaisesRegex(RuntimeError, r"plan_entries.rs: narrow browser plan surface references PROFILE"):
            BOUNDARIES.verify_narrow_browser_plan_surface(self.root)

    def test_plan_and_dialect_helpers_cannot_reintroduce_connection_profiles(self):
        self.copy_browser_entry_points()
        for path in ("crates/engines/mssql/portable/src/plan/parser/inputs.rs",
                     "crates/engines/mysql/portable/src/dialect.rs",
                     "crates/culprit-plans/src/redact.rs"):
            with self.subTest(path=path):
                helper = self.root / path
                helper.parent.mkdir(parents=True, exist_ok=True)
                helper.write_text('use culprit_model::{Engine as FullEngine, PlanPolicy};')
                with self.assertRaisesRegex(RuntimeError, r"narrow browser plan surface references Engine"):
                    BOUNDARIES.verify_narrow_browser_plan_surface(self.root)
                helper.write_text('use crate::PROFILE as all_policy;')
                with self.assertRaisesRegex(RuntimeError, r"narrow browser plan surface references PROFILE"):
                    BOUNDARIES.verify_narrow_browser_plan_surface(self.root)
                helper.write_text('#[cfg(feature = "native-profile")]\nfn host() { let _ = &crate::PROFILE; }\n'
                                  'fn quote() { use AdviceIdentifierQuote::Engine; }\n'
                                  '#[cfg(test)]\nmod tests { use crate::PROFILE; }\n')
                BOUNDARIES.verify_narrow_browser_plan_surface(self.root)

    def test_resolved_graph_forbids_core_via_transitive_edges(self):
        for package, allowed in BOUNDARIES.PORTABLE_OWNERS.items():
            with self.subTest(package=package), patch.object(BOUNDARIES, "dependencies", return_value={"culprit-core"}):
                with self.assertRaisesRegex(RuntimeError, "forbidden build dependencies: culprit-core"):
                    BOUNDARIES.verify(package, BOUNDARIES.ALL_FEATURES, BOUNDARIES.PORTABLE_FORBIDDEN,
                                      target="all", allowed_workspace=allowed)


class EngineOwnerBoundaryTests(unittest.TestCase):
    def assert_handwritten_implementation_refused(self, source):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            crate = root / "crates/culprit-example"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "culprit-example"\n')
            (crate / "src/lib.rs").write_text(source)
            with self.assertRaisesRegex(RuntimeError, r"handwritten EngineOwners implementation for Example"):
                BOUNDARIES.verify_engine_owner_implementations(root, BOUNDARIES.RustSources(root))
            (crate / "src/lib.rs").write_text("#[derive(culprit_core::EngineOwners)]\nstruct Example;")
            BOUNDARIES.verify_engine_owner_implementations(root, BOUNDARIES.RustSources(root))

    def test_only_plan_values_can_start_an_independent_owner_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            crate = root / "crates/culprit-model"
            (crate / "src/plan").mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "culprit-model"\n')
            (crate / "src/lib.rs").write_text("mod plan;")
            (crate / "src/plan.rs").write_text("mod wire;")
            source = crate / "src/plan/wire.rs"
            owner = """#[derive(EngineOwners)]
                #[engine_owners(api = crate,
                    attachment = Self::claimed_owner)]
                #[ts(rename = "Plan")]
            """
            source.write_text(owner + "pub struct PlanWire<F>(F);")
            BOUNDARIES.verify_engine_owner_implementations(root, BOUNDARIES.RustSources(root))
            for invalid in (
                owner + "pub struct DatabaseMeasurements;",
                "fn evade(v: Visitor) { v.in_attachment(id, |_| Ok(())) }",
                "fn evade(v: Visitor) { OwnerVisitor::in_attachment(v, id, |_| Ok(())) }",
            ):
                source.write_text(invalid)
                with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, "independent plan owner"):
                    BOUNDARIES.verify_engine_owner_implementations(root, BOUNDARIES.RustSources(root))
            (crate / "src/lib.rs").write_text(owner + "pub struct PlanWire<F>(F);")
            with self.assertRaisesRegex(RuntimeError, "independent plan owner"):
                BOUNDARIES.verify_engine_owner_implementations(root, BOUNDARIES.RustSources(root))

    def test_owner_walk_refuses_split_impl_headers(self):
        self.assert_handwritten_implementation_refused("""
            struct Example;
            impl
                culprit_core::EngineOwners<culprit_core::EngineId>
                for Example
            {}
        """)

    def test_owner_walk_refuses_impls_of_a_renamed_import(self):
        self.assert_handwritten_implementation_refused("""
            use culprit_model::EngineOwners as Owners;
            struct Example;
            impl<Id> Owners<Id> for Example {}
        """)

    def test_owner_derive_has_one_direct_consumer_and_a_host_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = root / "crates/culprit-model/engine-owners-derive/Cargo.toml"
            manifest.parent.mkdir(parents=True)
            derive = "culprit-engine-owners-derive v0.1.0"
            model = "culprit-model v0.1.0"
            manifest.write_text("[lib]\nproc-macro = true\n")
            with patch.object(BOUNDARIES, "tree_output", return_value=[derive, model]) as tree:
                BOUNDARIES.verify_owner_derive_target(root)
                tree.assert_called_once_with("culprit-engine-owners-derive", BOUNDARIES.ALL_FEATURES,
                                             "{p}", "all", incoming=True)
            with patch.object(BOUNDARIES, "tree_output", return_value=[derive, model, "culprit-core v0.1.0"]):
                with self.assertRaisesRegex(RuntimeError, "only culprit-model as its direct .*culprit-core"):
                    BOUNDARIES.verify_owner_derive_target(root)
            manifest.write_text("[lib]\nproc-macro = false\n")
            with self.assertRaisesRegex(RuntimeError, "must be a host proc-macro target"):
                BOUNDARIES.verify_owner_derive_target(root)


class WasmDistributionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.package = self.root / "packages/culprit-wasm"
        self.output = self.package / "pkg"
        (self.output / "native").mkdir(parents=True)
        (self.output / "models").mkdir()
        (self.root / "app/src/gen").mkdir(parents=True)
        (self.root / "Cargo.lock").write_text('[[package]]\nname = "wasm-bindgen"\nversion = "0.2.129"\n')
        manifest = {"private": True, "type": "module", "files": ["pkg"],
                    "exports": {".": {"types": "./pkg/index.d.ts", "import": "./pkg/index.js"}}}
        (self.package / "package.json").write_text(json.dumps(manifest))
        files = {"index.js": b"export function parsePlan() {}\n", "index.d.ts": b"export {}\n",
                 "THIRD-PARTY-LICENSES.txt": b"Controlled shared third-party notices\n",
                 "native/culprit_wasm.js": b"export default function initialize() {}\n",
                 "native/culprit_wasm.d.ts": b"export {}\n", "native/culprit_wasm_bg.wasm": b"\x00asm\x01\x00\x00\x00"}
        for name, body in files.items():
            (self.output / name).write_bytes(body)
        notices = self.root / "target/licenses/THIRD-PARTY-LICENSES.txt"
        notices.parent.mkdir(parents=True)
        notices.write_bytes(files["THIRD-PARTY-LICENSES.txt"])
        self.report = {"target": BOUNDARIES.WASM_TARGET, "profile": "release", "native_or_database_work": False,
                       "stack_policy": {"linear_stack_bytes": BOUNDARIES.WASM_STACK_BYTES},
                       "cargo_lock_sha256": self.digest(self.root / "Cargo.lock"),
                       "tools": {"locked_bindgen_versions": ["0.2.129"], "bindgen_cli_version": "0.2.129"},
                       "artifacts": {name: {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
                                     for name, body in files.items() if name.endswith((".js", ".wasm"))}, "models": []}
        for name in sorted(BOUNDARIES.WASM_MODEL_ROOTS):
            self.declare_model(name)
        self.save_report()

    def declare_model(self, name, dependency=None):
        def declaration(extension):
            imports = f'import type {{ {dependency} }} from "./{dependency}{extension}";\n' if dependency else ""
            return imports + f"export type {name} = {{ field: {dependency or 'unknown'} }};\n"

        source = self.root / "app/src/gen" / f"{name}.ts"
        source.write_text(declaration(""))
        target = self.output / "models" / f"{name}.d.ts"
        target.write_text(declaration(".js"))
        models = [model for model in self.report["models"] if model["name"] != name]
        models.append({"name": name, "source_sha256": self.digest(source), "package_sha256": self.digest(target)})
        self.report["models"] = models

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def save_report(self):
        (self.output / "build-report.json").write_text(json.dumps(self.report))

    def test_closed_distribution_hashes_and_generated_models_are_accepted(self):
        # The catalog has its own artifact fixtures above. This fixture builds
        # a minimal distribution to exercise the other checks independently.
        with patch.object(BOUNDARIES, "verify_wasm_catalog") as catalog, redirect_stdout(StringIO()):
            BOUNDARIES.verify_wasm_artifacts(self.root)
        catalog.assert_called_once_with(self.root, b"\x00asm\x01\x00\x00\x00")

    def test_manifest_and_digests_cannot_authorize_unreachable_models(self):
        self.declare_model("Orphan", "Extra")
        self.declare_model("Extra", "Orphan")
        self.save_report()
        with self.assertRaisesRegex(RuntimeError, "unreachable Wasm models"):
            BOUNDARIES.verify_wasm_report(self.root, BOUNDARIES.wasm_package_files(self.package))

        self.declare_model("Plan", "Extra")
        self.save_report()
        BOUNDARIES.verify_wasm_report(self.root, BOUNDARIES.wasm_package_files(self.package))

    def test_reachable_import_requires_its_declaration_in_the_package(self):
        self.declare_model("Plan", "Missing")
        self.save_report()
        with self.assertRaisesRegex(RuntimeError, "missing Wasm model: Missing"):
            BOUNDARIES.verify_wasm_report(self.root, BOUNDARIES.wasm_package_files(self.package))

    def test_model_imports_stay_within_the_generated_package(self):
        plan = self.output / "models/Plan.d.ts"
        plan.write_text('import type { Shared } from "../Shared.js";\nexport type Plan = { field: Shared };\n')
        model = next(row for row in self.report["models"] if row["name"] == "Plan")
        model["package_sha256"] = self.digest(plan)
        self.save_report()
        with self.assertRaisesRegex(RuntimeError, "unexpected Wasm model import"):
            BOUNDARIES.verify_wasm_report(self.root, BOUNDARIES.wasm_package_files(self.package))

    def test_verified_wasm_cannot_link_native_connection_profile_data(self):
        name = "native/culprit_wasm_bg.wasm"
        binary = self.output / name
        binary.write_bytes(binary.read_bytes() + b"trustServerCertificateCA")
        self.report["artifacts"][name] = {"bytes": binary.stat().st_size, "sha256": self.digest(binary)}
        self.save_report()
        with self.assertRaisesRegex(RuntimeError, "native connection profile data"):
            BOUNDARIES.verify_wasm_artifacts(self.root)

    def test_verified_wasm_bytes_cannot_exceed_budget(self):
        binary = self.output / "native/culprit_wasm_bg.wasm"
        with patch.object(BOUNDARIES, "WASM_MAX_BYTES", binary.stat().st_size - 1):
            with self.assertRaisesRegex(RuntimeError, "above the .*byte budget"):
                BOUNDARIES.verify_wasm_artifacts(self.root)

    def test_missing_or_changed_shared_notices_cannot_be_distributed(self):
        notices = self.output / "THIRD-PARTY-LICENSES.txt"
        notices.unlink()
        with self.assertRaisesRegex(RuntimeError, "missing required"):
            BOUNDARIES.verify_wasm_artifacts(self.root)
        notices.write_text("different notices")
        with self.assertRaisesRegex(RuntimeError, "exact shared third-party notices"):
            BOUNDARIES.verify_wasm_artifacts(self.root)

    def test_unexpected_runtime_payload_and_external_package_exports_are_refused(self):
        (self.output / "credentials.json").write_text('{}')
        with self.assertRaisesRegex(RuntimeError, "unexpected Wasm distribution artifact"):
            BOUNDARIES.verify_wasm_artifacts(self.root)
        (self.output / "credentials.json").unlink()
        manifest = self.package / "package.json"
        body = json.loads(manifest.read_text())
        body["exports"]["./native"] = "./pkg/native/culprit_wasm.js"
        manifest.write_text(json.dumps(body))
        with self.assertRaisesRegex(RuntimeError, "standalone typed ESM entry"):
            BOUNDARIES.verify_wasm_artifacts(self.root)

    def test_changed_executable_model_and_runtime_policy_are_independently_refused(self):
        module = self.output / "native/culprit_wasm_bg.wasm"
        original = module.read_bytes()
        module.write_bytes(original + b"changed")
        with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
            BOUNDARIES.verify_wasm_artifacts(self.root)
        module.write_bytes(original)
        source = self.root / "app/src/gen/Plan.ts"
        source.write_text("changed model declaration")
        with self.assertRaisesRegex(RuntimeError, "declaration/source digest mismatch"):
            BOUNDARIES.verify_wasm_artifacts(self.root)
        self.report["stack_policy"]["linear_stack_bytes"] = 1
        self.save_report()
        with self.assertRaisesRegex(RuntimeError, "bounded stack policy"):
            BOUNDARIES.verify_wasm_artifacts(self.root)


class ArchitectureCeilingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, relative, body):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path

    def measured(self, scope, rule):
        return next(sites for name, owner, _, sites in BOUNDARIES.architecture_ceilings(self.root)
                    if owner == scope and name == rule)

    def native_declarations(self, **identities):
        """One typed declaration per owner, addressable by testdb_knowledge::NAME."""
        root = "crates/engines/testdb/knowledge"
        self.write(f"{root}/Cargo.toml", '[package]\nname = "testdb-knowledge"\n')
        return self.write(f"{root}/src/lib.rs", "".join(
            f'pub static {name}: LazyLock<CheckDecl> = LazyLock::new(|| '
            f'CheckDecl::new(CheckId::parse("{identity}").unwrap(), category, &[Requirement::Settings], text));\n'
            for name, identity in identities.items()
        ))

    def check_owners(self):
        return BOUNDARIES.check_owners(self.root / "crates", BOUNDARIES.RustSources(self.root))

    def test_only_workspace_ingress_mints_keyed_labels_and_receipts(self):
        self.write("crates/culprit-workspace/src/redaction_ingress.rs", r'''
            use sha2::Sha256;
            const DOMAIN: &[u8] = b"culprit:redaction:token\0";
            let token = format!("redacted-{}", mac);
            let mut labels = RedactionStamps::from_entries(entries);
            labels.extend_derived(derived);
        ''')
        self.write("crates/culprit-model/src/redaction_token.rs", r'''
            const TOKEN_PREFIX: &str = "redacted-";
            fn parse() { RedactionToken::try_from(wire); }
        ''')
        self.write("crates/culprit-core/src/retained.rs", r'''
            use culprit_model::{SensitiveKind, redaction_token::{RedactionStamps as Receipts}};
            let mut labels = Receipts::from_entries(entries);
            labels.extend_derived(derived);
            let domain = br"culprit:redaction:token";
            let prefix = concat!("re", "dac", "ted-{}");
            let account = "workspace-red\x61ction:{}";
            let _key: RedactionIngress = key;
            let value = ingress.stamp_kind(SensitiveKind::FilePath, name);
        ''')
        sites = self.measured("workspace", "redaction outside ingress")
        self.assertEqual(len(sites), 7, sites)
        self.assertTrue(all("retained.rs" in site for site in sites))

    def test_production_redaction_consumes_stamps_without_hashing(self):
        self.write("crates/culprit-core/src/redact/native.rs", r'''
            use sha2::{Sha256 as Hasher, Digest};
            use culprit_model::plan::digest as key;
            #[cfg(test)]
            mod tests {
                let labels = RedactionStamps::from_entries(entries);
                let fake = format!("redacted-{}", digest(name));
            }
        ''')
        self.write("crates/culprit-plans/src/redact.rs", r'''
            // let old = digest(label);
            let legacy = "Sha256::digest(ignored)";
            let seen = stamps.mask(SensitiveKind::FilePath, label);
            let key = culprit_model::plan::digest(label.as_bytes());
        ''')
        self.write("crates/culprit-model/src/fingerprint.rs", "let sql_key = digest(sql);")
        self.write("crates/culprit-protocol/src/receipt.rs", '''
            let original = culprit_model::plan::digest(&payload);
            let key = Sha256::digest(path.as_bytes());
        ''')
        self.write("crates/engines/acme/knowledge/Cargo.toml", '[package]\nname = "owner"\n')
        self.write("crates/engines/acme/knowledge/src/lib.rs", "use sha2 as fingerprint;")
        self.write("crates/culprit-workspace/src/presentation/mask.rs", '''
            let offered = ingress.stamp_kind(kind, raw);
            let parsed = RedactionToken::try_from(raw);
        ''')
        sites = self.measured("workspace", "redaction outside ingress")
        self.assertEqual(len(sites), 6, sites)
        self.assertTrue(all("without hashing labels" in site for site in sites))

    def test_core_namespace_counts_nested_groups_and_test_sources(self):
        self.write("crates/culprit-core/src/retained.rs", r'''
            // pub use unrelated::*;
            const TEXT: &str = r#"use super::*;"#;
            pub use declared::{Item, nested::{*}, detail::*};
            use crate::schema::{known::*, chosen::Field};
            #[cfg(test)]
            mod tests {
                pub(super) use super::{self, *};
                use super::super::*;
            }
        ''')
        observed = {rule: sites for rule, _, _, sites in BOUNDARIES.core_namespace_ceilings(self.root)}
        self.assertEqual(len(observed["glob re-export"]), 3)
        self.assertEqual(len(observed["parent glob import"]), 2)
        self.assertTrue(any("declared::nested::*" in site for site in observed["glob re-export"]))

    def test_explicit_exports_leave_the_parent_glob_count_unchanged(self):
        source = self.write("crates/culprit-core/src/retained.rs", '''
            mod owner {
                pub struct Record;
                pub(crate) struct Key;
            }
            pub use owner::*;
            #[cfg(test)]
            mod tests {
                use super::*;
            }
        ''')
        before = {rule: sites for rule, _, _, sites in BOUNDARIES.core_namespace_ceilings(self.root)}
        self.assertEqual(len(before["glob re-export"]), 1)
        self.assertEqual(len(before["parent glob import"]), 1)
        with self.assertRaisesRegex(RuntimeError, r"1 glob re-export \(ratchet ceiling 0\)"):
            BOUNDARIES.verify_ceilings(self.root)
        source.write_text(source.read_text().replace(
            "pub use owner::*;", "pub use owner::Record;\n            pub(crate) use owner::Key;",
        ))
        after = {rule: (ceiling, sites) for rule, _, ceiling, sites in
                 BOUNDARIES.core_namespace_ceilings(self.root)}
        self.assertEqual(after["glob re-export"], (0, []))
        self.assertEqual(len(after["parent glob import"][1]), 1)
        with self.assertRaisesRegex(RuntimeError, r"1 parent glob import \(ratchet ceiling 0\)"):
            BOUNDARIES.verify_ceilings(self.root)
        source.write_text(source.read_text().replace("use super::*;", "use super::Record;"))
        BOUNDARIES.verify_ceilings(self.root)

    def test_adapter_glob_imports_fail_closed_for_production_and_tests(self):
        for area in ("authentication", "telemetry", "recovery", "notify"):
            with self.subTest(area=area):
                prod = self.write(
                    f"crates/{area}/culprit-fixture/src/lib.rs",
                    r'''
                    // use super::*;
                    const SAMPLE: &str = "use external::*;";
                    pub struct Entry;
                    ''',
                )
                BOUNDARIES.verify_ceilings(self.root)

                prod.write_text("use external::transport::{self, *};\n")
                with self.assertRaisesRegex(RuntimeError, rf"crates/{area}: 1 glob import \(ratchet ceiling 0\)"):
                    BOUNDARIES.verify_ceilings(self.root)

                prod.write_text("#[cfg(test)]\nmod tests {\n    use super::*;\n}\n")
                with self.assertRaisesRegex(RuntimeError, rf"crates/{area}: 1 glob import \(ratchet ceiling 0\)"):
                    BOUNDARIES.verify_ceilings(self.root)

                prod.write_text("pub struct Entry;\n")
                integration = self.write(
                    f"crates/{area}/culprit-fixture/tests/smoke.rs",
                    "use culprit_fixture::*;\n",
                )
                with self.assertRaisesRegex(RuntimeError, rf"crates/{area}: 1 glob import \(ratchet ceiling 0\)"):
                    BOUNDARIES.verify_ceilings(self.root)

                integration.write_text("use culprit_fixture::Entry;\n")
                BOUNDARIES.verify_ceilings(self.root)
                prod.unlink()
                integration.unlink()

    def test_collector_host_module_cycles_fail_closed(self):
        modules = (*BOUNDARIES.COLLECTOR_BINDING_CYCLE_MODULES, "object_store")
        base = "crates/culprit-workspace/collector-host"
        self.write(f"{base}/Cargo.toml", '[package]\nname = "culprit-collector-host"\n')
        lib = self.write(
            f"{base}/src/lib.rs",
            "".join(f"pub mod {name};\n" for name in modules),
        )
        files = {}
        for name in modules:
            files[name] = self.write(f"{base}/src/{name}.rs", f"pub struct Mod_{name};\n")

        # Unit-test-only #[cfg(test)] edges remain excluded, while production DAG edges pass.
        files["capture"].write_text(
            "pub struct Token;\n#[cfg(test)]\nmod tests { use crate::outbox::Store; }\n"
        )
        files["delivery"].write_text("pub struct Worker;\n")
        files["diagnostics"].write_text("use crate::{delivery::Worker, outbox::Store};\npub struct Diag;\n")
        files["fleet"].write_text("use crate::diagnostics::Diag;\npub struct Runner;\n")
        files["outbox"].write_text("use crate::capture::Token;\npub struct Store;\n")
        files["synthesis"].write_text("use crate::outbox::Store;\npub struct Synth;\n")
        files["analytical"].write_text("use crate::service::Svc;\npub struct Ana;\n")
        files["service"].write_text("pub struct Svc;\n")

        BOUNDARIES.verify_ceilings(self.root)

        # 1. Direct cycle among previously untracked top-level modules (outside the original 6).
        files["service"].write_text("use crate::analytical::Ana;\npub struct Svc;\n")
        with self.assertRaisesRegex(
            RuntimeError,
            r"(?s)culprit-collector-host: 1 module cycle \(ratchet ceiling 0\).*analytical <-> service",
        ):
            BOUNDARIES.verify_ceilings(self.root)
        files["service"].write_text("pub struct Svc;\n")

        # 2. Direct cycle among original modules.
        files["capture"].write_text("use crate::outbox::Store;\npub struct Token;\n")
        with self.assertRaisesRegex(
            RuntimeError,
            r"(?s)culprit-collector-host: 1 module cycle \(ratchet ceiling 0\).*capture <-> outbox",
        ):
            BOUNDARIES.verify_ceilings(self.root)
        files["capture"].write_text("pub struct Token;\n")

        # 3. `#[cfg(feature = "test-support")]` is NOT stripped and must fail closed on a cycle.
        files["delivery"].write_text(
            "pub struct Worker;\n#[cfg(feature = \"test-support\")]\npub fn helper() { let _ = crate::fleet::Runner; }\n"
        )
        with self.assertRaisesRegex(
            RuntimeError,
            r"(?s)culprit-collector-host: 1 module cycle \(ratchet ceiling 0\).*delivery <-> diagnostics <-> fleet",
        ):
            BOUNDARIES.verify_ceilings(self.root)
        files["delivery"].write_text("pub struct Worker;\n")

        # 4. `self::super::` path cycle (and plain `super::` path).
        for bad in (
            "pub fn back_edge() { let _ = super::fleet::Runner; }\npub struct Worker;\n",
            "pub fn back_edge() { let _ = self::super::fleet::Runner; }\npub struct Worker;\n",
            "use self::super::fleet::Runner;\npub struct Worker;\n",
        ):
            files["delivery"].write_text(bad)
            with self.assertRaisesRegex(
                RuntimeError,
                r"(?s)culprit-collector-host: 1 module cycle \(ratchet ceiling 0\).*delivery <-> diagnostics <-> fleet",
            ):
                BOUNDARIES.verify_ceilings(self.root)
        files["delivery"].write_text("pub struct Worker;\n")

        # 5. Re-export cycles through crate root (named alias, module alias, glob re-export).
        base_lib = "".join(f"pub mod {name};\n" for name in modules)
        for root_reexport, capture_body in (
            ("pub use crate::outbox::Store as RootStore;\n", "use crate::RootStore;\npub struct Token;\n"),
            ("pub use outbox as ob;\n", "pub fn f() { let _ = crate::ob::Store; }\npub struct Token;\n"),
            ("pub use outbox::*;\n", "use crate::Store;\npub struct Token;\n"),
        ):
            lib.write_text(base_lib + root_reexport)
            files["capture"].write_text(capture_body)
            with self.assertRaisesRegex(
                RuntimeError,
                r"(?s)culprit-collector-host: 1 module cycle \(ratchet ceiling 0\).*capture <-> outbox",
            ):
                BOUNDARIES.verify_ceilings(self.root)
        lib.write_text(base_lib)
        files["capture"].write_text("pub struct Token;\n")

        # 6. `#[path = "..."]` pointing outside `src/` must still be checked for cycles.
        outside = self.write(
            f"{base}/outside_helper.rs",
            "pub fn back() { let _ = self::super::super::outbox::Store; }\n",
        )
        files["capture"].write_text('#[path = "../outside_helper.rs"]\nmod outside;\npub struct Token;\n')
        with self.assertRaisesRegex(
            RuntimeError,
            r"(?s)culprit-collector-host: 1 module cycle \(ratchet ceiling 0\).*capture <-> outbox",
        ):
            BOUNDARIES.verify_ceilings(self.root)
        files["capture"].write_text("pub struct Token;\n")
        outside.unlink()

        BOUNDARIES.verify_ceilings(self.root)

        # 7. Missing a tracked top-level module in strict mode fails closed.
        lib.write_text(
            "".join(
                f"pub mod {name};\n"
                for name in modules
                if name != "object_store"
            )
        )
        with self.assertRaisesRegex(RuntimeError, r"missing tracked production module\(s\) for cycle check: object_store"):
            BOUNDARIES.collector_host_module_edges(self.root, BOUNDARIES.RustSources(self.root, strict=True))

    def test_collector_bindings_do_not_recreate_cycles_or_the_host_repository(self):
        scope = "culprit-native-collector::collector"
        base = "crates/culprit-native-collector/src/collector"
        modules = BOUNDARIES.COLLECTOR_BINDING_CYCLE_MODULES
        lib = self.write(f"{base}/mod.rs", "".join(f"pub mod {name};\n" for name in modules))
        files = {name: self.write(f"{base}/{name}.rs", "") for name in modules}
        files["capture"].write_text("use crate::collector::{outbox::Journal};\npub struct Token;\n")
        files["outbox"].write_text("mod repository; pub use repository::Journal;\n")
        alias = self.write(f"{base}/outbox/repository.rs", 'pub use culprit_collector_host::outbox::Journal;\n'
                          '#[cfg(test)] mod tests { const FIXTURE: &str = "DELETE FROM captures"; }\n')
        self.assertEqual(self.measured(scope, "module cycle"), [])
        self.assertEqual(self.measured(scope, "capture table outside repository"), [])
        alias.write_text('use crate::collector::capture::Token;\nconst SQL: &str = "SELECT * FROM captures";\n')
        self.assertRegex(self.measured(scope, "module cycle")[0], "capture <-> outbox")
        self.assertRegex(self.measured(scope, "capture table outside repository")[0], "captures belongs to")
        lib.write_text("".join(f"pub mod {name};\n" for name in modules if name != "synthesis"))
        with self.assertRaisesRegex(RuntimeError, r"missing tracked production module\(s\) for cycle check: synthesis"):
            BOUNDARIES.collector_host_module_edges(
                self.root, BOUNDARIES.RustSources(self.root, strict=True), workspace_bindings=True
            )

    def test_collector_host_capture_tables_are_owned_by_the_repository(self):
        base = "crates/culprit-workspace/collector-host"
        self.write(f"{base}/Cargo.toml", '[package]\nname = "culprit-collector-host"\n')
        self.write(f"{base}/src/lib.rs", 'mod outbox; mod diagnostics; #[path = "../external.rs"] mod outside;')
        self.write(f"{base}/src/outbox.rs", "pub mod repository; pub mod records;")
        repository = self.write(f"{base}/src/outbox/repository.rs",
                                'mod retention; const OWNED: &str = "SELECT * FROM captures";')
        self.write(f"{base}/src/outbox/records.rs", "pub mod connection_control; pub mod file_feeds;")
        control = self.write(f"{base}/src/outbox/records/connection_control.rs",
                             'const OWNED: &str = "SELECT connection_pending_json FROM captures";')
        self.write(f"{base}/src/outbox/records/file_feeds.rs",
                   'const OWNED: &str = "CREATE TABLE file_feed_heads(id TEXT REFERENCES captures(observation_id))";')
        self.write(f"{base}/src/outbox/repository/retention.rs", 'const OWNED: &str = "DELETE FROM diagnostic_pins";')
        outside = self.write(f"{base}/external.rs", "")
        diagnostics = self.write(f"{base}/src/diagnostics.rs", r'''
            // "DELETE FROM captures"
            #[doc = "SELECT id FROM metadata"]
            const INPUT: &str = "SELECT * FROM diagnostic_inputs";
            const OTHER: &str = "SELECT * FROM captures_archive JOIN metadata_cache ON 1";
            const COMMENT: &str = "Information comes from metadata.";
            const VALUE: &str = "SELECT 'from captures' FROM diagnostic_inputs";
            #[cfg(test)]
            mod faults { const FAIL: &str = "UPDATE captures SET state='broken'"; }
        ''')
        BOUNDARIES.verify_ceilings(self.root)
        diagnostics.write_text(r'''
            mod nested {
                const JOB: &str = r#"SELECT j.* FROM synthesis_jobs j
                    LEFT JOIN /* original */ main."CAPTURES" c ON j.primary_id=c.observation_id"#;
                const GC: &str = "UPDATE OR ABORT [metadata] SET sequence=?1";
                const PIN: &str = "INSERT OR IGNORE INTO \"diagnostic_pins\" VALUES(?1,?2)";
                const HEAD: &str = concat!("DELETE FROM\n", "range_", "heads");
                const RECEIPT: &str = "CREATE TABLE accidental(x TEXT REFERENCES batches(batch_id))";
                const SCHEMA: &str = "DROP TABLE IF EXISTS capture_discard";
            }
        ''')
        outside.write_text(r'''
            #[cfg(feature = "test-support")]
            const BAD: &str = r#"SELECT * FROM file_feed_heads"#;
        ''')
        sites = self.measured("culprit-collector-host", "capture table outside repository")
        self.assertEqual(len(sites), len(BOUNDARIES.COLLECTOR_CAPTURE_TABLES))
        for table in BOUNDARIES.COLLECTOR_CAPTURE_TABLES:
            self.assertTrue(any(f" {table} belongs to another owner" in site for site in sites), table)
        self.assertTrue(any("external.rs:" in site for site in sites))
        with self.assertRaisesRegex(RuntimeError, r"7 capture table outside repository \(ratchet ceiling 0\)"):
            BOUNDARIES.verify_ceilings(self.root)
        repository.write_text(
            'mod retention; const FEED: &str = "DELETE FROM file_feed_heads";'
            'const CONTROL: &str = "UPDATE captures SET connection_result_json=NULL";'
        )
        control.write_text('const PIN: &str = "DELETE FROM diagnostic_pins";')
        strayed = set(self.measured("culprit-collector-host", "capture table outside repository")) - set(sites)
        self.assertEqual(sorted(site.split()[1] for site in strayed),
                         ["connection_result_json", "diagnostic_pins", "file_feed_heads"])

    def test_collector_host_boundary_covers_the_entire_capture_schema(self):
        outbox = BOUNDARIES.ROOT / "crates/culprit-workspace/collector-host/src/outbox"
        schema = "\n".join((outbox / file).read_text().split(f'const {name}: &str = "', 1)[1].split('";', 1)[0]
                           for file, name in (("repository.rs", "CORE_SCHEMA"), ("records/file_feeds.rs", "SCHEMA")))
        tables = {line.split()[2].split("(")[0] for line in schema.splitlines() if line.startswith("CREATE TABLE ")}
        self.assertEqual(tables, BOUNDARIES.COLLECTOR_CAPTURE_TABLES)

    def test_raw_process_spawns_are_bounded_outside_culprit_process(self):
        owner = self.write(
            "crates/culprit-process/src/lib.rs",
            "use tokio::process::Command;\npub fn spawn() { let _ = Command::new(\"ok\"); }\n",
        )
        caller = self.write(
            "crates/culprit-workspace/src/runner.rs",
            "// std::process::Command::new in a comment\n"
            '#[cfg(test)]\nmod tests { const EXAMPLE: &str = r#"std::process::Command::new"#; }\n'
            "pub fn pid() -> u32 { std::process::id() }\n",
        )
        self.assertEqual(BOUNDARIES.raw_process_spawn_sites(self.root, BOUNDARIES.RustSources(self.root)), [])
        for bad in (
            "pub fn a() { let _ = std::process::Command::new(\"sh\"); }\n",
            "#[cfg(test)]\nmod tests { fn t() { let _ = std::process::Command::new(\"test-only\"); } }\n",
            "use std::{process::{Command, Stdio}};\n",
            "use std::process::r#Command as Fixture;\n",
            "fn unowned() -> std::process::Command { todo!() }\n",
            "use std::process as proc;\npub fn b() { let _ = proc::id(); }\n",
            "use std::process::Command as Cmd;\npub fn c() { let _ = Cmd::new(\"sh\"); }\n",
            "use tokio::{io, process};\npub fn d() { let _ = process::Command::new(\"sh\"); }\n",
            "pub fn e() { let _ = tokio::process::Command::new(\"sh\"); }\n",
            "pub type Proc = std::process::Command;\n",
            "pub use std::process::Command;\n",
            "use std::process::*;\npub fn f() {}\n",
            "use tokio::process::*;\npub fn g() {}\n",
            "macro_rules! spawn_it { () => { std::process::Command::new(\"sh\") }; }\n",
            "pub unsafe fn h() { let _ = libc::fork(); }\n",
            "pub unsafe fn i() { let _ = libc::posix_spawn(core::ptr::null_mut(), core::ptr::null(), core::ptr::null(), core::ptr::null(), core::ptr::null(), core::ptr::null()); }\n",
            "use libc::execvp;\npub fn j() {}\n",
        ):
            with self.subTest(bad=bad):
                caller.write_text(bad)
                sites = BOUNDARIES.raw_process_spawn_sites(self.root, BOUNDARIES.RustSources(self.root))
                self.assertGreaterEqual(len(sites), 1)
        caller.write_text(
            "pub fn a() { let _ = std::process::Command::new(\"a\"); }\n"
            "pub fn b() { let _ = std::process::Command::new(\"b\"); }\n"
            "pub fn c() { let _ = std::process::Command::new(\"c\"); }\n"
        )
        with self.assertRaisesRegex(RuntimeError, r"workspace: 3 raw process spawn \(ratchet ceiling 0\)"):
            BOUNDARIES.verify_ceilings(self.root)
        caller.unlink()
        owner.unlink()

    def test_process_boundary_covers_standalone_build_and_fixture_sources(self):
        for relative in (
            "dev/test_workspace_runner.rs",
            "tests/support/fixture.rs",
            "crates/culprit-cli/build.rs",
            "crates/culprit-cli/src/conn_cmd/password.rs",
            "crates/culprit-cli/tests/all.rs",
            "crates/culprit-cli/examples/example.rs",
            "app/src-tauri/src/sign_in_page.rs",
        ):
            with self.subTest(path=relative):
                path = self.write(relative, 'fn run() { let _ = std::process::Command::new("x"); }')
                sites = BOUNDARIES.raw_process_spawn_sites(self.root, BOUNDARIES.RustSources(self.root))
                self.assertEqual(len(sites), 1)
                self.assertIn(relative, sites[0])
                path.unlink()

    def test_only_dev_dependencies_can_enable_the_process_fixture(self):
        inherited = {"runner": {"package": "culprit-process"}}
        for manifest in (
            {"workspace": {"dependencies": {"culprit-process": {"features": ["test-support"]}}}},
            {"dependencies": {"runner": {"workspace": True, "features": ["test-support"]}}},
            {"dependencies": {"runner": {"workspace": True}}, "features": {"launch": ["runner/test-support"]}},
            {"dependencies": {"runner": {"workspace": True}}, "features": {"launch": ["runner?/test-support"]}},
        ):
            with self.subTest(manifest=manifest):
                with self.assertRaisesRegex(RuntimeError, r"process test-support is reserved"):
                    BOUNDARIES.verify_process_fixture_features(manifest, "Cargo.toml", inherited)
        with self.assertRaisesRegex(RuntimeError, r"culprit-core cannot depend on"):
            BOUNDARIES.verify_process_fixture_features(
                {"dev-dependencies": {"runner": {"workspace": True}}}, "crates/culprit-core/Cargo.toml", inherited
            )

    def test_process_spawn_compiler_and_manifest_bypasses_fail_closed(self):
        self.assertIn("culprit-process", BOUNDARIES.default_rules()["culprit-core"])
        self.assertIn("process-wrap", BOUNDARIES.default_rules()["culprit-core"])
        for helper in ("duct", "xshell", "async-process", "cmd_lib"):
            self.assertIn(helper, BOUNDARIES.default_rules()["culprit-core"])

        clippy = self.write(
            "clippy.toml",
            'disallowed-types = [\n'
            '  { path = "std::process::Command" },\n'
            '  { path = "tokio::process::Command" },\n'
            '  { path = "process_wrap::std::CommandWrap" },\n'
            '  { path = "process_wrap::tokio::CommandWrap" },\n'
            ']\n'
            'disallowed-methods = [\n'
            + "".join(f'  {{ path = "{fn}" }},\n' for fn in sorted(BOUNDARIES.REQUIRED_CLIPPY_DISALLOWED_METHODS))
            + "]\n",
        )
        ws_manifest = self.write("crates/culprit-workspace/Cargo.toml", '[package]\nname = "culprit-workspace"\n')
        prod = self.write("crates/culprit-workspace/src/runner.rs", "pub fn ok() {}\n")
        BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))

        # 1. Helper crates (direct and renamed) are forbidden.
        for helper in ("duct", "xshell", "async-process", "cmd_lib"):
            with self.subTest(helper=helper):
                ws_manifest.write_text(f'[package]\nname = "culprit-workspace"\n[dependencies]\n{helper} = "1"\n')
                with self.assertRaisesRegex(RuntimeError, rf"forbidden process helper crate '{helper}'"):
                    BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
                ws_manifest.write_text(
                    f'[package]\nname = "culprit-workspace"\n[dependencies]\nrunner = {{ package = "{helper}", version = "1" }}\n'
                )
                with self.assertRaisesRegex(RuntimeError, rf"forbidden process helper crate '{helper}'"):
                    BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))

        # 2. Renamed tokio dependency is forbidden.
        ws_manifest.write_text(
            '[package]\nname = "culprit-workspace"\n[dependencies]\nrt = { package = "tokio", version = "1", features = ["process"] }\n'
        )
        with self.assertRaisesRegex(RuntimeError, r"renamed tokio dependency 'rt'"):
            BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))

        # 2b. process-wrap dependency is forbidden outside culprit-process (direct and renamed).
        ws_manifest.write_text('[package]\nname = "culprit-workspace"\n[dependencies]\nprocess-wrap = "10"\n')
        with self.assertRaisesRegex(RuntimeError, r"process-wrap dependency is reserved for culprit-process"):
            BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
        ws_manifest.write_text(
            '[package]\nname = "culprit-workspace"\n[dependencies]\npw = { package = "process-wrap", version = "10" }\n'
        )
        with self.assertRaisesRegex(RuntimeError, r"process-wrap dependency is reserved for culprit-process"):
            BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
        ws_manifest.write_text('[package]\nname = "culprit-workspace"\n')

        # 3. culprit-core cannot depend on culprit-process or process-wrap.
        core_manifest = self.write(
            "crates/culprit-core/Cargo.toml",
            '[package]\nname = "culprit-core"\n[dependencies]\nculprit-process = { path = "../culprit-process" }\n',
        )
        with self.assertRaisesRegex(RuntimeError, r"culprit-core cannot depend on 'culprit-process'"):
            BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
        core_manifest.unlink()

        # 4. The fixture API is unavailable through regular or build dependencies.
        for section in ("dependencies", "build-dependencies", "target.'cfg(unix)'.dependencies"):
            with self.subTest(section=section):
                ws_manifest.write_text(
                    f'[package]\nname = "culprit-workspace"\n[{section}]\n'
                    'runner = { package = "culprit-process", features = ["test-support"] }\n'
                )
                with self.assertRaisesRegex(RuntimeError, r"process test-support is reserved"):
                    BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
        ws_manifest.write_text(
            '[package]\nname = "culprit-workspace"\n[dev-dependencies]\n'
            'culprit-process = { workspace = true, features = ["test-support"] }\n'
        )
        BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))

        # Lint suppressions are forbidden in every configuration outside the owner.
        for bad_allow in (
            '#[cfg(test)]\nmod tests { #[allow(clippy::disallowed_types)] fn run() {} }\n',
            '#![cfg_attr(test, expect(clippy::disallowed_methods))]\n',
            '#[allow(clippy::disallowed_types)]\npub fn sneak() {}\n',
            '#[cfg(any(test, feature = "test-support"))]\npub mod t { #[allow(clippy::disallowed_types)] pub fn sneak() {} }\n',
            '#[cfg(feature = "native-test-support")]\npub mod t { #[allow(clippy::disallowed_types)] pub fn sneak() {} }\n',
        ):
            with self.subTest(bad_allow=bad_allow):
                prod.write_text(bad_allow)
                with self.assertRaisesRegex(RuntimeError, r"only culprit-process may suppress clippy::disallowed_types"):
                    BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))

        # The owner of file locks may take one. That is no licence to start a process there.
        prod.write_text("pub fn ok() {}\n")
        locks = self.write(BOUNDARIES.FILE_LOCK_OWNER, "#[allow(clippy::disallowed_methods)]\nimpl FileLock {}\n")
        BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
        locks.write_text("#[allow(clippy::disallowed_methods, clippy::disallowed_types)]\nimpl FileLock {}\n")
        with self.assertRaisesRegex(RuntimeError, r"only culprit-process may suppress"):
            BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
        locks.write_text("#[allow(clippy::disallowed_methods)]\nfn run() { unsafe { libc::fork() }; }\n")
        self.assertEqual(len(BOUNDARIES.raw_process_spawn_sites(self.root, BOUNDARIES.RustSources(self.root))), 1)
        locks.unlink()

        # 4b. process_wrap:: and CommandWrap:: calls/imports outside culprit-process are caught.
        for bad_wrap in (
            'pub fn sneak() { let _ = process_wrap::tokio::CommandWrap::with_new("sh", |_| {}); }\n',
            'use process_wrap::std::CommandWrap;\npub fn sneak() {}\n',
            '#[cfg(feature = "test-support")]\npub fn sneak() { let _ = std::process::Command::new("sh"); }\n',
        ):
            with self.subTest(bad_wrap=bad_wrap):
                prod.write_text(bad_wrap)
                sites = BOUNDARIES.raw_process_spawn_sites(self.root, BOUNDARIES.RustSources(self.root))
                self.assertGreaterEqual(len(sites), 1)

        prod.write_text('#[cfg(test)]\nmod tests { fn fixture() { let _ = culprit_process::fixture::command("x"); } }\n')
        BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))

        # 5. Missing clippy.toml entries fail closed.
        clippy.write_text(
            'disallowed-types = [{ path = "std::process::Command" }, { path = "tokio::process::Command" }]\n'
            'disallowed-methods = []\n'
        )
        with self.assertRaisesRegex(RuntimeError, r"clippy\.toml missing disallowed-types entries:.*process_wrap::tokio::CommandWrap"):
            BOUNDARIES.verify_process_spawn_boundary(self.root, BOUNDARIES.RustSources(self.root))
        clippy.unlink()
        ws_manifest.unlink()
        prod.unlink()

    def test_http_agent_boundary_blocks_external_construction_and_tls_disable(self):
        http_lib = self.write(
            "crates/culprit-http/src/lib.rs",
            "pub fn build() -> ureq::Agent { ureq::Agent::config_builder().build().into() }\n"
            "#[cfg(test)]\nmod tests { fn check(c: &ureq::tls::TlsConfig) { assert!(!c.disable_verification()); } }\n",
        )
        caller = self.write(
            "crates/culprit-workspace/src/http.rs",
            "use ureq::tls::Certificate;\n"
            "pub fn client() -> ureq::Agent { culprit_http::direct_agent(true, std::time::Duration::from_secs(5)) }\n"
            "#[cfg(test)]\nmod tests { fn ok() { let _ = ureq::Agent::new_with_defaults(); } }\n",
        )
        BOUNDARIES.verify_http_agent_boundary(self.root, BOUNDARIES.RustSources(self.root))

        for bad in (
            "pub fn a() { let _ = ureq::Agent::config_builder(); }\n",
            "pub fn b() { let _ = ureq::Agent::new_with_defaults(); }\n",
            "pub fn c() { let _ = ureq::get(\"https://example.invalid\"); }\n",
            "use ureq::Agent as CustomAgent;\npub fn d() {}\n",
            "use ureq::config::Config;\npub fn e() {}\n",
            "use ureq::tls::TlsConfig;\npub fn f() {}\n",
            "pub fn g() { let _ = ureq::agent(); }\n",
            "pub fn h() { let _ = ureq::run(req); }\n",
            "pub fn i() { let _ = ureq::Agent::new(cfg); }\n",
            "use ureq::*;\npub fn j() {}\n",
        ):
            with self.subTest(caller_bad=bad):
                caller.write_text(bad)
                with self.assertRaisesRegex(RuntimeError, r"ureq agent construction"):
                    BOUNDARIES.verify_http_agent_boundary(self.root, BOUNDARIES.RustSources(self.root))

        caller.write_text("pub fn client() -> ureq::Agent { culprit_http::direct_agent(true, std::time::Duration::from_secs(5)) }\n")
        renamed_manifest = self.write(
            "crates/culprit-workspace/Cargo.toml",
            '[package]\nname = "culprit-workspace"\n[dependencies]\nalt_http = { package = "ureq", version = "3" }\n',
        )
        with self.assertRaisesRegex(RuntimeError, r"renamed ureq dependency"):
            BOUNDARIES.verify_http_agent_boundary(self.root, BOUNDARIES.RustSources(self.root))
        renamed_manifest.unlink()

        for bad in (
            "pub fn a() { let _ = ureq::tls::TlsConfig::builder().disable_verification(true); }\n",
            "pub fn b() { let _ = builder.danger_accept_invalid_certs(true); }\n",
            "pub struct Custom(ServerCertVerifier);\n",
            "pub fn c() { let _ = cfg.dangerous().with_custom_certificate_verifier(v); }\n",
            "pub struct Bypass(DangerousClientConfigBuilder);\n",
        ):
            with self.subTest(http_bad=bad):
                http_lib.write_text(bad)
                with self.assertRaisesRegex(RuntimeError, r"TLS verification cannot be disabled"):
                    BOUNDARIES.verify_http_agent_boundary(self.root, BOUNDARIES.RustSources(self.root))

        caller.unlink()
        http_lib.unlink()

    def test_mcp_single_route_admission_blocks_direct_ws_and_duplicate_admissions(self):
        self.write("crates/culprit-mcp/Cargo.toml", '[package]\nname = "culprit-mcp"\n')
        self.write("crates/culprit-mcp/src/lib.rs", "mod tools;\n")
        tools = self.write(
            "crates/culprit-mcp/src/tools.rs",
            """
            impl CulpritMcp {
                fn start_agent_read(&self, connections: &AgentConnections, name: &str) -> Result<AgentRead> {
                    connections.read_if(name, |_| true)
                }
                fn list_connections(&self, connections: &AgentConnections) -> Result<()> {
                    let _ = connections.visible_reads(|_, _| true);
                    let _ = source.metadata().latest_scan(&self.ws);
                    Ok(())
                }
                fn dispatch(&self, connections: AgentConnections) {
                    match tool {
                        Some(ToolId::PlanInsights) => {
                            match sel {
                                PlanSelector::Saved => { let _ = self.start_agent_read(&connections, &a.connection)?; }
                                PlanSelector::Sql => { let _ = self.start_agent_read(&connections, &a.connection)?; }
                            }
                        }
                        Some(ToolId::Drift) => {
                            let _ = self.start_agent_read(&connections, &a.a)?;
                            let _ = self.start_agent_read(&connections, &a.b)?;
                        }
                        Some(ToolId::Live) => { let _ = self.agent_live(&connections, &a.connection); }
                        _ => {}
                    }
                    let _ = self.ws.roster();
                    let _ = self.ws.plan_view(&plan);
                }
            }
            """,
        )
        BOUNDARIES.verify_mcp_single_route_admission(self.root, BOUNDARIES.RustSources(self.root))

        for label, bad, pattern in (
            (
                "direct ws op",
                "impl CulpritMcp { fn f(&self) { let _ = self.ws.latest_report(&a.connection, None); } }\n",
                r"direct Workspace call \.ws\.latest_report\(\) bypasses MCP start_agent_read",
            ),
            (
                "borrow self.ws",
                "impl CulpritMcp { fn f(&self) { let _ = helper(&self.ws); } }\n",
                r"passing &self\.ws directly bypasses MCP route admission",
            ),
            (
                "direct connections read",
                "impl CulpritMcp { fn other(&self, connections: &AgentConnections) { let _ = connections.read_if(\"a\", |_| true); } }\n",
                r"direct connections read bypasses start_agent_read",
            ),
            (
                "duplicate same block",
                """
                impl CulpritMcp {
                    fn f(&self, connections: &AgentConnections) {
                        let _ = self.start_agent_read(connections, &a.connection);
                        let _ = self.start_agent_read(connections, &a.connection);
                    }
                }
                """,
                r"duplicate start_agent_read for &a\.connection",
            ),
            (
                "duplicate nested block",
                """
                impl CulpritMcp {
                    fn f(&self, connections: &AgentConnections) {
                        let _ = self.start_agent_read(connections, &a.connection);
                        if cond {
                            let _ = self.start_agent_read(connections, &a.connection);
                        }
                    }
                }
                """,
                r"duplicate start_agent_read for &a\.connection",
            ),
            (
                "missing admission in connection-bound arm",
                """
                impl CulpritMcp {
                    fn dispatch(&self) {
                        match tool {
                            Some(ToolId::Bypass) => { let _ = a.connection; }
                            _ => {}
                        }
                    }
                }
                """,
                r"connection-bound MCP tool ToolId::Bypass must admit its route through start_agent_read",
            ),
            (
                "cloned ws outside RequestAudit::start",
                "impl CulpritMcp { fn f(&self) { let ws = self.ws.clone(); let _ = ws; } }\n",
                r"direct Workspace call \.ws\.clone\(\) bypasses MCP start_agent_read",
            ),
            (
                "destructured connection without admission",
                """
                impl CulpritMcp {
                    fn dispatch(&self) {
                        match tool {
                            Some(ToolId::Destructured) => { let Args { connection } = a; let _ = connection; }
                            _ => {}
                        }
                    }
                }
                """,
                r"connection-bound MCP tool ToolId::Destructured must admit its route through start_agent_read",
            ),
        ):
            with self.subTest(case=label):
                tools.write_text(bad)
                with self.assertRaisesRegex(RuntimeError, pattern):
                    BOUNDARIES.verify_mcp_single_route_admission(self.root, BOUNDARIES.RustSources(self.root))

    def test_ui_component_layer_forbids_importing_views(self):
        self.write(
            "app/src/components/Card.tsx",
            '// import { Dashboard } from "../views/Dashboard";\n'
            'import { formatDuration } from "../lib/format";\n'
            "export function Card() { return formatDuration(1); }\n",
        )
        self.write(
            "app/src/components/Card.test.tsx",
            'import { Dashboard } from "../views/Dashboard";\nexport const ok = Dashboard;\n',
        )
        BOUNDARIES.verify_ui_component_layer(self.root)

        bad_component = self.write("app/src/components/nested/Row.tsx", "export const ok = 1;\n")
        for snippet in (
            'import { Dashboard } from "../../views/Dashboard";\n',
            'export { Header } from "../../views/Header";\n',
            'import "../../views/styles";\n',
            'const view = import("../../views/Lazy");\n',
            'import { Overview } from "@/views/Overview";\n',
            'import { Overview } from "../../views/Overview?raw";\n',
            'import { Overview } from "@/views/Overview#section";\n',
        ):
            with self.subTest(snippet=snippet):
                bad_component.write_text(snippet)
                with self.assertRaisesRegex(RuntimeError, r"UI component imports view module"):
                    BOUNDARIES.verify_ui_component_layer(self.root)
        bad_component.unlink()

    def test_even_one_core_cut_bridge_is_forbidden(self):
        BOUNDARIES.verify_no_core_cut_bridges(self.root)
        BOUNDARIES.verify_ceilings(self.root)
        bridge = self.write("crates/culprit-core/src/bridges.rs", "// bridge(core-cut): compatibility facade\n")
        for verify in (BOUNDARIES.verify_no_core_cut_bridges, BOUNDARIES.verify_ceilings):
            with self.subTest(verify=verify.__name__), self.assertRaisesRegex(
                RuntimeError, r"workspace: 1 core-cut bridge \(ratchet ceiling 0\)",
            ):
                verify(self.root)
        bridge.unlink()

    def write_window_owners(self):
        for relative in (
            "crates/culprit-model/src/window.rs",
            "crates/culprit-model/src/snapshot_options.rs",
            "crates/culprit-workspace/src/window.rs",
            "crates/culprit-workspace/src/execution.rs",
            "crates/culprit-workspace/src/agent.rs",
        ):
            self.write(relative, (BOUNDARIES.ROOT / relative).read_text())

    def test_window_ingress_checks_constructor_decode_and_agent_limits(self):
        self.write_window_owners()
        model = "crates/culprit-model/src/window.rs"
        options = "crates/culprit-model/src/snapshot_options.rs"
        workspace = "crates/culprit-workspace/src/window.rs"
        agent = "crates/culprit-workspace/src/agent.rs"
        execution = "crates/culprit-workspace/src/execution.rs"
        BOUNDARIES.verify_bounded_window_owners(self.root, BOUNDARIES.RustSources(self.root, strict=True))
        for path, before, after, reason in (
            (model, "struct WindowMinutes(u32)", "struct WindowMinutes(pub u32)", "private numeric field"),
            (model, "Self::from_minutes(raw)", "Ok(Self(raw))", "wire minutes"),
            (model, "i128::from(MAX_WINDOW_MINUTES)", "i128::MAX", "window bounds must check MAX_WINDOW_MINUTES"),
            (model, "Self::bounded(value, &label)", "Ok(Self(value as u32))", "checked must share"),
            (options, "pub window_minutes: WindowMinutes", "pub window_minutes: u32", "must store bounded"),
            (options, "WindowMinutes::checked(minutes)?", "WindowMinutes::WEEK", "snapshot builder"),
            (workspace, "use culprit_model::window::WindowMinutes;", "pub struct WindowMinutes(u32);",
             "WindowMinutes belongs to culprit-model"),
            (workspace, "pub fn parse_since_hours", "fn local_since_hours", "missing bounded window entry"),
            (workspace, "Self::bounded(seconds, MAX_AGENT_WAIT_SAMPLE_SECONDS)",
             "Self::bounded(seconds, MAX_WAIT_SAMPLE_SECONDS)", "must enforce MAX_AGENT_WAIT_SAMPLE_SECONDS"),
            (agent, "WaitSampleDuration::agent(seconds)", "WaitSampleDuration::local(seconds)", "use the agent limit"),
            (execution, "WaitSampleDuration::local(seconds)", "WaitSampleDuration::agent(seconds)", "use the local limit"),
        ):
            with self.subTest(path=path, mutation=before):
                file = self.root / path
                original = file.read_text()
                self.assertIn(before, original)
                try:
                    file.write_text(original.replace(before, after, 1))
                    with self.assertRaisesRegex(RuntimeError, reason):
                        BOUNDARIES.verify_bounded_window_owners(self.root, BOUNDARIES.RustSources(self.root, strict=True))
                finally:
                    file.write_text(original)
        (self.root / model).unlink()
        with self.assertRaisesRegex(RuntimeError, "missing crates/culprit-model/src/window.rs"):
            BOUNDARIES.verify_bounded_window_owners(self.root, BOUNDARIES.RustSources(self.root, strict=True))

    def test_front_door_window_boundary_requires_workspace_window_module(self):
        self.write_window_owners()
        self.write("crates/culprit-cli/Cargo.toml", '[package]\nname = "culprit-cli"\n')
        cli = self.write(
            "crates/culprit-cli/src/main.rs",
            "pub fn resolve(window_days: Option<u32>) -> Option<u32> {\n"
            "    culprit_workspace::window::resolve_parsed(None, window_days).map(|w| w.minutes())\n"
            "}\n"
            "#[cfg(test)]\nmod tests { const M: u32 = culprit_core::MINUTES_PER_DAY; }\n",
        )
        BOUNDARIES.verify_front_door_window_boundary(self.root, BOUNDARIES.RustSources(self.root))

        for label, bad, pattern in (
            (
                "direct parse_window",
                "pub fn f(s: &str) { let _ = culprit_core::parse_window(s); }\n",
                r"front door bypasses culprit_workspace::window via parse_window",
            ),
            (
                "MINUTES_PER_DAY constant",
                "pub fn f(d: u32) -> u32 { d * culprit_core::MINUTES_PER_DAY }\n",
                r"front door bypasses culprit_workspace::window via MINUTES_PER_DAY",
            ),
            (
                "raw window arithmetic",
                "pub fn f(window_days: u32) -> u32 { let _ = culprit_model::window::WindowMinutes::from_days(window_days.max(1)); 1 }\n",
                r"front door performs raw window arithmetic",
            ),
            (
                "direct redacted parser",
                "pub fn f(s: &str) { let _ = culprit_model::window::parse_window_redacted(s); }\n",
                r"front door bypasses culprit_workspace::window via parse_window_redacted",
            ),
            (
                "checked conversion still bypasses the common range",
                "pub fn f(window_days: u32) -> Option<u32> { window_days.checked_mul(1440) }\n",
                r"front door performs raw window arithmetic",
            ),
            (
                "raw day conversion",
                "pub fn f(window_days: u32) -> u32 { 1440 * window_days }\n",
                r"front door performs raw window arithmetic",
            ),
            (
                "raw seconds clamp",
                "pub fn f(seconds: u32) -> u32 { let _ = culprit_workspace::window::WaitSampleDuration::local; seconds.clamp(1, 60) }\n",
                r"front door performs raw window arithmetic",
            ),
            (
                "raw since_hours clamp",
                "pub fn f(since_hours: f64) -> f64 { let _ = culprit_workspace::window::validate_since_hours; since_hours.clamp(1.0, 24.0) }\n",
                r"front door performs raw window arithmetic",
            ),
            (
                "missing workspace window delegation",
                "pub fn f(window_days: Option<u32>) -> Option<u32> { window_days }\n",
                r"front door handles window/since arguments without culprit_workspace::window",
            ),
        ):
            with self.subTest(case=label):
                cli.write_text(bad)
                with self.assertRaisesRegex(RuntimeError, pattern):
                    BOUNDARIES.verify_front_door_window_boundary(self.root, BOUNDARIES.RustSources(self.root))

    def test_report_disclosure_exit_requires_exhaustive_projection_and_cli_gate(self):
        projection = (
            "pub fn report(r: &mut Report) {\n"
            "    let Report { sections, snapshot } = r;\n"
            "    project_sections(sections);\n"
            "}\n"
            "fn project_sections(sections: &mut SectionSet) {\n"
            "    sections.retain_mut(|section| match section {\n"
            "        ReportSection::Shared { header, detail } => match detail { SharedDetail::First(_) => false },\n"
            "        ReportSection::Native { header, detail } => match detail { NativeDetail::Second(_) => false },\n"
            "    });\n"
            "}\n"
        )
        projector = self.write("crates/culprit-workspace/src/presentation/disclosure.rs", projection)
        cli_disclosure = self.write(
            "crates/culprit-cli/src/output/disclosure.rs",
            "pub fn report(r: &ResolvedReport) { culprit_workspace::presentation::disclosure::report(r) }\n",
        )
        self.write("crates/culprit-cli/Cargo.toml", '[package]\nname = "culprit-cli"\n')
        self.write("crates/culprit-cli/src/lib.rs", "mod output;\n")
        cli_output = self.write(
            "crates/culprit-cli/src/output/mod.rs",
            "mod disclosure;\n"
            "fn report_json(r: &Report) { let _ = culprit_workspace::reports::display(r); }\n"
            "impl Out {\n"
            "    pub fn scan(&self, r: &ResolvedReport) { let r = disclosure::report(r); report_json(&r); }\n"
            "    pub fn findings(&self, r: &ResolvedReport) { let _ = disclosure::report(r); }\n"
            "}\n",
        )
        self.write("crates/culprit-mcp/Cargo.toml", '[package]\nname = "culprit-mcp"\n')
        mcp = self.write("crates/culprit-mcp/src/lib.rs", "pub fn ok() {}\n")
        BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))

        for before, after, error in (
            ("sections, snapshot", "sections, ..", "disclosure.rs:2 masking code must name every field"),
            ("sections, snapshot", "sections, snapshot: _", "disclosure.rs:2 masking code must name every field"),
            ("header, detail", "header: _header, detail", "disclosure.rs:7 masking code must name every field"),
            ("project_sections(sections);", "", "must project its section set"),
            ("NativeDetail::Second(_)", "Other::Second(_)", "missing exhaustive NativeDetail"),
            ("SharedDetail::First(_)", "Other::First(_)", "missing exhaustive SharedDetail"),
            ("NativeDetail::Second(_)", "NativeDetail::Second(_) => true, _", "catch-all"),
            ("SharedDetail::First(_)", "SharedDetail::First(_) => true, other", "catch-all"),
        ):
            with self.subTest(after=after):
                projector.write_text(projection.replace(before, after))
                with self.assertRaisesRegex(RuntimeError, error):
                    BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))
        projector.write_text(projection)
        core = self.write("crates/culprit-core/src/redact/snapshot/fields.rs", "fn f(Row { id, .. }: Row) {}\n")
        with self.assertRaisesRegex(RuntimeError, "fields.rs:1 masking code must name every field"):
            BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))
        core.write_text("fn f(Row { id, name }: Row) -> Row { Row { id: mask(id), ..name } }\n")
        cli_disclosure.write_text("pub fn report(r: &ResolvedReport) -> Report { r.wire().clone() }\n")
        with self.assertRaisesRegex(RuntimeError, r"must delegate to culprit_workspace::presentation::disclosure::report"):
            BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))
        cli_disclosure.write_text("pub fn report(r: &ResolvedReport) { culprit_workspace::presentation::disclosure::report(r) }\n")

        cli_output.write_text(
            "mod disclosure;\n"
            "pub fn report_json(r: &Report) { let _ = culprit_workspace::reports::display(r); }\n"
            "impl Out { pub fn scan(&self, r: &ResolvedReport) { let _ = disclosure::report(r); } }\n"
        )
        with self.assertRaisesRegex(RuntimeError, r"report_json must stay private"):
            BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))

        cli_output.write_text(
            "mod disclosure;\n"
            "fn report_json(r: &Report) { let _ = culprit_workspace::reports::display(r); }\n"
            "impl Out { pub fn scan(&self, r: &ResolvedReport) { report_json(r.wire()); } }\n"
        )
        with self.assertRaisesRegex(RuntimeError, r"Out::scan must project its report through disclosure::report"):
            BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))
        cli_output.write_text(
            "mod disclosure;\n"
            "fn report_json(r: &Report) { let _ = culprit_workspace::reports::display(r); }\n"
            "impl Out { pub fn scan(&self, r: &ResolvedReport) { let r = disclosure::report(r); report_json(&r); } }\n"
        )

        mcp.write_text("pub fn leak(r: &Report) { let _ = culprit_workspace::reports::display(r); }\n")
        with self.assertRaisesRegex(RuntimeError, r"reports::display\(\) is reserved for CLI output"):
            BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))

        mcp.write_text("pub fn leak(r: &ResolvedReport) { let _ = serde_json::to_value(r.wire()); }\n")
        with self.assertRaisesRegex(RuntimeError, r"serializing ResolvedReport::wire\(\) directly bypasses report disclosure"):
            BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))

        mcp.write_text("pub fn leak(r: &ResolvedReport) { let _ = serde_json::json!({ \"report\": r.wire() }); }\n")
        with self.assertRaisesRegex(RuntimeError, r"serializing ResolvedReport::wire\(\) directly bypasses report disclosure"):
            BOUNDARIES.verify_report_disclosure_exit(self.root, BOUNDARIES.RustSources(self.root))

    def test_browser_catalog_ownership_forbids_non_browser_keys_and_limits(self):
        owners_toml = self.write(
            "dev/catalog-owners.toml",
            """
            metadata = "crates/culprit-model/locales/metadata"

            [owners.model]
            fragment = "crates/culprit-model/locales/model"
            keys = ["model.ok"]

            [owners."front.cli"]
            fragment = "crates/culprit-cli/locales"
            keys = ["cli.only"]
            """,
        )
        self.write("crates/culprit-model/locales/metadata/en.json", '{"code": "en"}\n')
        self.write("crates/culprit-model/locales/model/en.json", '{"_meta": {}, "model.ok": "ok"}\n')
        self.write("crates/culprit-cli/locales/en.json", '{"_meta": {}, "cli.only": "cli"}\n')
        browser_keys = self.write("crates/culprit-model/browser-catalog.keys", "model.ok\n")
        inputs_json = self.write("crates/culprit-model/locales/inputs.json", '{"browser_owners": ["model"]}\n')
        BOUNDARIES.verify_browser_catalog_ownership(self.root, strict=True)

        browser_keys.write_text("cli.only\nmodel.ok\n")
        with self.assertRaisesRegex(RuntimeError, r"browser ownership budget exceeded|outside browser-shipped owners"):
            BOUNDARIES.verify_browser_catalog_ownership(self.root, strict=True)
        browser_keys.write_text("model.ok\n")

        owners_toml.write_text(owners_toml.read_text() + "browser_limit = 1\n")
        with self.assertRaisesRegex(RuntimeError, r"browser_limit must be 0"):
            BOUNDARIES.verify_browser_catalog_ownership(self.root, strict=True)
        owners_toml.write_text(owners_toml.read_text().replace("browser_limit = 1\n", ""))

        inputs_json.write_text('{"browser_owners": ["front.cli", "model"]}\n')
        with self.assertRaisesRegex(RuntimeError, r"browser_owners includes non-browser owner\(s\): front\.cli"):
            BOUNDARIES.verify_browser_catalog_ownership(self.root, strict=True)

    def test_no_global_language_state_blocks_process_wide_language_statics(self):
        self.write(
            "crates/culprit-model/src/i18n/mod.rs",
            "static ALL: OnceLock<HashMap<String, Arc<Lang>>> = OnceLock::new();\n"
            "thread_local! {\n"
            "    static CURRENT: RefCell<Option<Arc<Lang>>> = const { RefCell::new(None) };\n"
            "}\n",
        )
        self.write(
            "crates/engines/postgres/portable/src/profile.rs",
            "static CATALOG: CatalogProfile = CatalogProfile {};\n",
        )
        other = self.write(
            "crates/culprit-workspace/src/lang.rs",
            "pub fn code() -> &'static str { \"en\" }\n"
            "#[cfg(test)]\nmod tests { static TEST_LANG: OnceLock<Arc<Lang>> = OnceLock::new(); }\n",
        )
        BOUNDARIES.verify_no_global_language_state(self.root, BOUNDARIES.RustSources(self.root))

        for bad in (
            "static GLOBAL: OnceLock<Arc<Lang>> = OnceLock::new();\n",
            "static ACTIVE: RwLock<Option<LanguageContext>> = RwLock::new(None);\n",
            "static SELECTED_LOCALE: RwLock<String> = RwLock::new(String::new());\n",
            "static mut CURRENT_LANGUAGE: &str = \"en\";\n",
            "static CURRENT_CATALOG: OnceLock<String> = OnceLock::new();\n",
            "static ACTIVE_LOCALE: Lazy<String> = Lazy::new(String::new);\n",
            "lazy_static! { static ref SELECTED_LANGUAGE: String = String::new(); }\n",
        ):
            with self.subTest(bad=bad):
                other.write_text(bad)
                with self.assertRaisesRegex(RuntimeError, r"process-global language (?:state|selection) forbidden"):
                    BOUNDARIES.verify_no_global_language_state(self.root, BOUNDARIES.RustSources(self.root))
        other.unlink()

    def test_final_layout_checks_both_analysis_roots(self):
        core = "crates/culprit-core/src/analysis"
        checks = "crates/culprit-checks/src"
        self.native_declarations(HEALTH="health")
        self.write(f"{core}/checks/health.rs",
                   'check!(Health: testdb_knowledge::HEALTH, kit = run);')
        for source in (core, checks):
            with self.subTest(source=source):
                read = self.write(f"{source}/pipeline.rs", 'fn read(f: &Finding) { f.id.starts_with("health:"); }')
                self.assertEqual(len(self.measured("culprit-checks", "other check-ID or rule operation")), 1)
                read.unlink()

                switch = self.write(f"{source}/refine/health.rs", 'fn select(f: &Finding) -> bool { f.check == "health" }')
                with self.assertRaisesRegex(RuntimeError, r"(?s)check-ID string switch forbidden.*refine/health\.rs"):
                    BOUNDARIES.verify_semantic_boundaries(self.root)
                switch.unlink()

                dashboard = self.write(f"{source}/views/dashboard/health.rs", 'const SOURCE: &str = "memory-failures";')
                with self.assertRaisesRegex(RuntimeError, r"raw provider source literal.*views/dashboard/health\.rs"):
                    BOUNDARIES.verify_semantic_boundaries(self.root)
                dashboard.unlink()

    def test_secret_access_ceilings_count_production_sites_once_per_crate_and_method(self):
        from boundary_secrets import ACCESS_CEILINGS, GRAPH_LIMIT
        crate = "crates/culprit-new/"
        self.write(crate + "Cargo.toml", '[package]\nname="culprit-new"')
        self.write(crate + "src/lib.rs", 'mod shared;')
        self.write(crate + "examples/run.rs", '#[path="../src/shared.rs"] mod shared;')
        shared = self.write(crate + "src/shared.rs", '''
            // secret.copy_secret()
            const TEXT: &str = r#"secret.expose_secret()"#;
            #[cfg(test)] fn check() { secret.copy_secret(); }
            fn expose_secret(&self) {} fn copy_secret(&self) {}
            fn run() { secret.expose_secret(); option.map(Secret::copy_secret); }
        ''')
        self.write(crate + "src/unreachable.rs", 'fn unused() { secret.copy_secret(); }')
        self.write("app/src-tauri/Cargo.toml", '[package]\nname="culprit-desktop-test"')
        desktop = self.write("app/src-tauri/src/lib.rs", '')
        with patch.dict(ACCESS_CEILINGS, {"culprit-new": (1, 1)}):
            BOUNDARIES.verify_ceilings(self.root)
            for method in BOUNDARIES.ACCESS_METHODS:
                with self.subTest(method=method):
                    self.assertEqual(len(self.measured("culprit-new", method)), 1)
                    desktop.write_text(f"fn run() {{ secret.{method}(); }}")
                    with self.assertRaisesRegex(RuntimeError, f"culprit-desktop-test: 1 {method}") as refusal:
                        BOUNDARIES.verify_ceilings(self.root)
                    self.assertIn("app/src-tauri/src/lib.rs:1", str(refusal.exception))
                    self.assertIn(GRAPH_LIMIT, str(refusal.exception))
            desktop.write_text("")
            with shared.open("a") as source:
                source.write("fn again() { Secret::expose_secret(&secret); }")
            with self.assertRaisesRegex(RuntimeError, r"culprit-new: 2 expose_secret \(ratchet ceiling 1\)"):
                BOUNDARIES.verify_ceilings(self.root)

    def test_pgwire_driver_names_do_not_exempt_engine_selection_or_literals(self):
        path = self.write(
            "crates/culprit-pgwire/src/lib.rs",
            'use tokio_postgres::{Client, Error}; use tokio_postgres_rustls::MakeRustlsConnect;',
        )
        self.assertEqual(self.measured("culprit-pgwire", "engine name"), [])
        with path.open("a") as source:
            source.write(' const OWNER: &str = "postgres"; fn select() { resolve(Engine::Yugabyte); }')
        self.assertEqual(len(self.measured("culprit-pgwire", "engine name")), 2)

    def test_round6_retired_name_in_included_rust_file(self):
        source = "crates/culprit-workspace/src/"
        self.write(source + "lib.rs", 'include!("round_four_wire.rs");')
        self.write(source + "round_four_wire.rs",
                   'pub fn round_four_wire(name: &str) -> bool { name == "JobsSnapshot" }')
        with self.assertRaisesRegex(RuntimeError, r"JobsSnapshot is retired .*round_four_wire\.rs:1"):
            BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_round6_refine_switch_in_included_rust_file(self):
        source = "crates/culprit-checks/src/"
        self.write(source + "lib.rs", "mod refine;")
        self.write(source + "refine/mod.rs", 'include!("selection.rs");')
        self.write(source + "refine/selection.rs", 'fn select(f: &Finding) -> bool { f.check == "pressure" }')
        with self.assertRaisesRegex(RuntimeError, r"(?s)1 check-ID string switch forbidden.*refine/selection\.rs:1"):
            BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_round6_typescript_file_selection_by_rule(self):
        source = self.write("app/src/components/test/Fixture.spec.ts", 'use("memory-failures");')
        with self.assertRaisesRegex(RuntimeError, r"raw provider source literal.*Fixture\.spec\.ts:1"):
            BOUNDARIES.verify_semantic_boundaries(self.root)
        source.write_text('use("JobsSnapshot");')  # The retirement rule skips the literal test directory.
        with redirect_stdout(StringIO()):
            BOUNDARIES.verify_semantic_boundaries(self.root)
        self.write("app/src/components/__tests__/Fixture.spec.ts", source.read_text())
        with self.assertRaisesRegex(RuntimeError, r"__tests__/Fixture\.spec\.ts:1 references retired JobsSnapshot"):
            BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_round2_inferred_cargo_targets_with_discovery_disabled(self):
        crate = "crates/culprit-warehouse/"
        package = '[package]\nname = "culprit-warehouse"\nautobins = false\nautoexamples = false\n'
        self.write(crate + "src/lib.rs", "")
        for kind, base in (("bin", "src/bin"), ("example", "examples")):
            manifest = self.write(crate + "Cargo.toml", package + f'[[{kind}]]\nname = "review"')
            for name in ("review.rs", "review/main.rs"):
                with self.subTest(kind=kind, path=name):
                    target = self.write(crate + base + "/" + name, "fn main() { let _ = culprit_core::Engine::Mssql; }")
                    with self.assertRaisesRegex(RuntimeError, r"(?s)culprit-warehouse: 1 Engine:: reference.*review(?:/main)?\.rs:1"):
                        BOUNDARIES.verify_ceilings(self.root)
                    target.unlink()
            with self.subTest(kind=kind, missing=True), self.assertRaisesRegex(RuntimeError, "culprit-warehouse.*review"):
                BOUNDARIES.verify_ceilings(self.root)
        manifest.write_text(package + '[[bin]]\nname = "culprit-warehouse"')
        self.write(crate + "src/main.rs", "fn main() { culprit_core::Engine::Mssql; }")
        with self.assertRaisesRegex(RuntimeError, "culprit-warehouse: 1 Engine:: reference"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_round2_registration_delimiters_keep_the_foreign_check_id(self):
        owner = "crates/culprit-checks/src/checks/mssql/heap_table.rs"
        self.native_declarations(HEAP="heap-table")
        declaration = 'use testdb_knowledge::HEAP;\n'
        self.write("crates/culprit-workspace/src/lib.rs", 'fn review(f: &Finding) -> bool { f.id.starts_with("heap-table:") }')
        for opening, closing in (("{", "}"), ("[", "];"), ("(", ");")):
            with self.subTest(delimiter=opening):
                self.write(owner, declaration + f"check! {opening}HeapTableCheck: HEAP, kit = run{closing}")
                with self.assertRaisesRegex(RuntimeError, "culprit-workspace: 1 other check-ID"):
                    BOUNDARIES.verify_ceilings(self.root)
        for unsupported in ("check! {unrecognized}", "check! [@unknown]", "check! invalid"):
            with self.subTest(unsupported=unsupported):
                self.write(owner, declaration + unsupported)
                with self.assertRaisesRegex(RuntimeError, r"heap_table\.rs:2.*unrecognized production check registration"):
                    BOUNDARIES.verify_ceilings(self.root)

    def test_imported_check_metadata_preserves_foreign_check_id_detection(self):
        owner = "crates/culprit-checks/src/checks/mssql/heap_table.rs"
        self.native_declarations(HEAP="heap-table")
        self.write(owner, """
            use testdb_knowledge::HEAP;
            check!(HeapTableCheck: HEAP, kit = run);
        """)
        self.write("crates/culprit-workspace/src/lib.rs", 'fn review(f: &Finding) -> bool { f.id.starts_with("heap-table:") }')
        with self.assertRaisesRegex(RuntimeError, "culprit-workspace: 1 other check-ID"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_native_declaration_can_share_a_typed_family_only_through_its_declared_kit_owner(self):
        kit = "crates/culprit-check-kit"
        native = "crates/engines/testdb/knowledge"
        self.write(f"{kit}/Cargo.toml", '[package]\nname = "culprit-check-kit"\n')
        self.write(f"{native}/Cargo.toml", '[package]\nname = "testdb-knowledge"\n')
        family = self.write(f"{kit}/src/lib.rs", """
            pub mod capacity {
                pub static FAMILY: LazyLock<CheckId> = LazyLock::new(|| CheckId::parse("finite-table").unwrap());
            }
        """)
        native_owner = self.write(f"{native}/src/lib.rs", """
            pub static POLICY: LazyLock<CheckDecl> = LazyLock::new(|| {
                CheckDecl::new(culprit_check_kit::capacity::FAMILY.clone(), category, &[Requirement::Settings], text)
            });
        """)
        registration = self.write("crates/culprit-core/src/analysis/checks/capacity.rs", """
            check!(CapacityCheck: testdb_knowledge::POLICY, kit = run);
        """)

        self.assertEqual(self.check_owners(), {"finite-table": {registration}})
        for source, before, replacement in (
            (family, "pub mod capacity", "pub mod other"),
            (family, "LazyLock<CheckId>", "LazyLock<String>"),
            (family, "pub static FAMILY", "#[cfg(test)] pub static FAMILY"),
            (family, "CheckId::parse", "arbitrary"),
            (native_owner, "culprit_check_kit::", "another_crate::"),
            (native_owner, ".clone()", ".other()"),
            (native_owner, "CheckDecl::new", "select"),
        ):
            with self.subTest(replacement=replacement):
                original = source.read_text()
                self.assertIn(before, original)
                source.write_text(original.replace(before, replacement))
                with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
                    self.check_owners()
                source.write_text(original)

    def test_graded_signals_follow_only_the_imported_static_check_declaration(self):
        self.write("crates/culprit-checks/Cargo.toml", '[package]\nname = "culprit-checks"\n')
        owner = self.write("crates/culprit-checks/src/lib.rs", """
            pub mod rates {
                const ID: &str = "portable-churn";
                pub static POLICY: LazyLock<CheckDecl> = LazyLock::new(|| {
                    CheckDecl::new(CheckId::parse(ID).expect("catalog"), category, &[Requirement::Settings], text)
                });
            }
            pub mod queue {
                pub static POLICY: LazyLock<CheckDecl> = LazyLock::new(|| {
                    CheckDecl::new(CheckId::parse("queue").expect("catalog"), category, &[Requirement::Settings], text)
                });
            }
        """)
        registration = self.write("crates/culprit-core/src/analysis/checks/rates.rs", """
            use culprit_checks::rates::POLICY as GRADED;
            check!(PortableCheck: GRADED, kit = run);
            check!(QueueCheck: culprit_checks::queue::POLICY, kit = run);
        """)

        self.assertEqual(self.check_owners(), {"portable-churn": {registration}, "queue": {registration}})
        BOUNDARIES.verify_ceilings(self.root)
        for source, before, replacement in (
            (owner, "pub static POLICY", "#[cfg(test)] pub static POLICY"),
            (owner, "LazyLock<CheckDecl>", "LazyLock<Other>"),
            (owner, "pub mod rates", "pub mod different"),
            (registration, "queue::POLICY", "unrelated::POLICY"),
            (registration, "as GRADED;", "as GRADED; use culprit_checks::queue::POLICY as GRADED;"),
        ):
            with self.subTest(replacement=replacement):
                original = source.read_text()
                self.assertIn(before, original)
                source.write_text(original.replace(before, replacement))
                with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
                    self.check_owners()
                source.write_text(original)

    def test_registrations_share_kit_declarations_without_accepting_other_crates(self):
        self.write("crates/culprit-check-kit/Cargo.toml", '[package]\nname = "culprit-check-kit"\n')
        owner = self.write("crates/culprit-check-kit/src/settings.rs", """
            pub static CONFIGURATION: LazyLock<CheckDecl> = LazyLock::new(|| {
                CheckDecl::new(CheckId::parse("config").unwrap(), Category::Configuration, &[Requirement::Settings], text)
            });
        """)
        registration = self.write("crates/culprit-core/src/analysis/checks/config.rs", """
            check!(ConfigCheck: culprit_check_kit::settings::CONFIGURATION, kit = run);
        """)

        self.assertEqual(self.check_owners(), {"config": {registration}})
        BOUNDARIES.verify_ceilings(self.root)
        for source, before, replacement in (
            (owner, "pub static CONFIGURATION", "#[cfg(test)] pub static CONFIGURATION"),
            (registration, "culprit_check_kit", "external_kit"),
            (registration, "settings::", "workload_family::"),
        ):
            with self.subTest(replacement=replacement):
                original = source.read_text()
                self.assertIn(before, original)
                source.write_text(original.replace(before, replacement))
                with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
                    self.check_owners()
                source.write_text(original)

    def test_only_the_registered_constructor_argument_can_parse_a_declared_check_id(self):
        self.write("crates/culprit-checks/Cargo.toml", '[package]\nname = "culprit-checks"\n')
        owner = self.write("crates/culprit-checks/src/lib.rs", """
            pub mod rates {
                const ID: &str = "portable-churn";
                pub struct Churn;
                pub static POLICY: LazyLock<CheckDecl> = LazyLock::new(|| {
                    let mut policy = CheckDecl::new(CheckId::parse(ID).expect("declared check ID"), category, &[Requirement::Settings], text);
                    policy.requires = &[Requirement::Rates];
                    policy
                });
            }
        """)
        self.write("crates/culprit-core/src/analysis/checks/rates.rs", """
            use culprit_checks::rates::POLICY;
            check!(PortableCheck: POLICY, kit = run);
        """)
        original = owner.read_text()
        BOUNDARIES.verify_ceilings(self.root)
        for operand in ('ID', '"portable-churn"'):
            for operation in (
                f'fn choose() {{ CheckId::parse({operand}); }}',
                f'fn other() -> CheckDecl {{ CheckDecl::new(CheckId::parse({operand}).unwrap(), category, &[Requirement::Settings], text) }}',
                f'fn choose() {{ finding.id == {operand}; }}',
            ):
                with self.subTest(operation=operation):
                    owner.write_text(original.replace("pub struct Churn;", f"pub struct Churn; {operation}"))
                    with self.assertRaisesRegex(RuntimeError, r"1 other check-ID or rule operation"):
                        BOUNDARIES.verify_ceilings(self.root)
        for expression in ("other", "CheckDecl::new_with_extra_rule"):
            with self.subTest(expression=expression):
                owner.write_text(original.replace("CheckDecl::new", expression))
                with self.assertRaisesRegex(RuntimeError, r"1 other check-ID or rule operation"):
                    BOUNDARIES.verify_ceilings(self.root)

    def test_check_registration_follows_only_the_imported_portable_or_native_declaration(self):
        checks = "crates/culprit-checks"
        native = "crates/engines/testdb/knowledge"
        self.write(f"{checks}/Cargo.toml", '[package]\nname = "culprit-checks"\n')
        self.write(f"{native}/Cargo.toml", '[package]\nname = "testdb-knowledge"\n')
        portable = self.write(f"{checks}/src/lib.rs", """
            pub mod rates {
                const ID: &str = "portable-churn";
                pub static CHURN: LazyLock<CheckDecl> =
                    LazyLock::new(|| CheckDecl::new(CheckId::parse(ID).unwrap(), category, &[Requirement::Settings], text));
            }
        """)
        native_owner = self.write(f"{native}/src/lib.rs", """
            pub mod rates {
                pub static CHURN: LazyLock<CheckDecl> =
                    LazyLock::new(|| CheckDecl::new(CheckId::parse("native-churn").unwrap(), category, &[Requirement::Settings], text));
                pub static QUEUE: LazyLock<CheckDecl> =
                    LazyLock::new(|| CheckDecl::new(CheckId::parse("native-queue").unwrap(), category, &[Requirement::Settings], text));
            }
        """)
        registration = self.write("crates/culprit-core/src/analysis/checks/rates.rs", """
            use culprit_checks::rates::CHURN;
            use testdb_knowledge::rates::{self as database, CHURN as NativeChurn};
            check!(PortableCheck: CHURN, kit = run);
            check!(NativeCheck: NativeChurn, kit = run);
            check!(QueueCheck: database::QUEUE, kit = run);
        """)

        self.assertEqual(self.check_owners(), {
            "portable-churn": {registration}, "native-churn": {registration}, "native-queue": {registration},
        })
        for source, before, replacement in (
            (portable, "pub static CHURN", "pub static DIFFERENT"),
            (native_owner, "pub static CHURN", "pub static OTHER"),
            (registration, "use culprit_checks::rates::CHURN;",
             "use culprit_checks::rates::CHURN; use testdb_knowledge::rates::CHURN;"),
            (registration, "database::QUEUE", "unrelated::QUEUE"),
            (native_owner, "pub static QUEUE", "#[cfg(test)] pub static QUEUE"),
        ):
            with self.subTest(replacement=replacement):
                original = source.read_text()
                self.assertIn(before, original)
                source.write_text(original.replace(before, replacement))
                with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
                    self.check_owners()
                source.write_text(original)

    def test_native_registration_follows_the_imported_declaration_and_its_own_identity(self):
        owner = self.native_declarations(CHURN="connection-churn", OTHER="other-check")
        registered = self.write("crates/culprit-core/src/analysis/checks/native.rs", """
            use testdb_knowledge::{CHURN as Registered, OTHER};
            check!(NativeCheck: Registered, kit = run);
        """)
        self.assertEqual(self.check_owners(), {"connection-churn": {registered}})
        owner.write_text(owner.read_text().replace('static CHURN', 'static MISSING'))
        with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
            self.check_owners()

    def test_owner_requires_exactly_its_declared_observation_binding(self):
        declaration = self.native_declarations(OWNER="sample-availability")
        registration = self.write("crates/culprit-core/src/analysis/checks/sample.rs",
                                  "check!(Sample: testdb_knowledge::OWNER, kit = run);")
        unbound = registration.read_text()
        regular = declaration.read_text()
        self.assertEqual(self.check_owners(), {"sample-availability": {registration}})
        for replacement in ("", "lookalike::Source"):
            with self.subTest(replacement=replacement):
                declaration.write_text(regular.replace("Requirement::Settings", replacement))
                with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
                    self.check_owners()
        declaration.write_text(regular.replace("Requirement::Settings", "Requirement::Additional(SOURCES)"))
        with self.assertRaisesRegex(RuntimeError, "observation binding disagrees"):
            self.check_owners()
        registration.write_text(unbound.replace("kit = run", "kit = run, observes = present"))
        self.assertEqual(self.check_owners(), {"sample-availability": {registration}})
        declaration.write_text(regular)
        with self.assertRaisesRegex(RuntimeError, "observation binding disagrees"):
            self.check_owners()

    def test_same_alias_in_inline_modules_selects_only_its_registered_owner(self):
        self.native_declarations(READ="catalog-read", WRITE="catalog-write")
        bindings = self.write("crates/culprit-core/src/analysis/checks/catalog.rs", """
            mod first {
                use testdb_knowledge::READ as OWNER;
                check!(Read: OWNER, kit = run);
            }
            mod second {
                use testdb_knowledge::WRITE as OWNER;
                check!(Write: OWNER, kit = run);
            }
            #[cfg(test)]
            mod fixture { check!(Test: missing, kit = run); }
        """)
        self.assertEqual(self.check_owners(), {"catalog-read": {bindings}, "catalog-write": {bindings}})
        bindings.write_text(bindings.read_text().replace("use testdb_knowledge::WRITE as OWNER;", ""))
        with self.assertRaisesRegex(RuntimeError, r"catalog\.rs:8 cannot identify the registered CheckDecl OWNER"):
            self.check_owners()

    def test_each_registered_check_has_exactly_one_identity_even_across_aliases(self):
        owner = self.native_declarations(FIRST="connection-churn", SECOND="statement-churn")
        checks = "crates/culprit-core/src/analysis/checks"
        first = self.write(f"{checks}/first.rs", """
            use testdb_knowledge::FIRST as Owner;
            check!(First: Owner, kit = run);
        """)
        second = self.write(f"{checks}/second.rs",
                            "check!(Second: testdb_knowledge::SECOND, kit = run);")
        self.assertEqual(self.check_owners(), {"connection-churn": {first}, "statement-churn": {second}})
        for path, replacement in (
            (owner, owner.read_text().replace("statement-churn", "connection-churn")),
            (second, second.read_text().replace("SECOND", "FIRST")),
            (first, first.read_text() + "check!(Other: Owner, kit = other);"),
            (first, first.read_text() + "check!(Other: testdb_knowledge::FIRST, kit = other);"),
        ):
            with self.subTest(replacement=replacement):
                original = path.read_text()
                path.write_text(replacement)
                with self.assertRaisesRegex(RuntimeError, "duplicate registered check"):
                    self.check_owners()
                path.write_text(original)

    def test_native_registration_follows_only_the_imported_constant_in_its_declaring_module(self):
        knowledge = "crates/engines/testdb/knowledge"
        self.write(f"{knowledge}/Cargo.toml", '[package]\nname = "testdb-knowledge"\n')
        self.write(f"{knowledge}/src/lib.rs", 'pub mod queries; pub mod locks;')
        policy = (
            "pub static POLICY: LazyLock<CheckDecl> = LazyLock::new(|| "
            "CheckDecl::new(CheckId::parse(ID).unwrap(), category, &[Requirement::Settings], text));"
        )
        owner = self.write(f"{knowledge}/src/queries.rs", 'pub const ID: &str = "query-regression";' + policy)
        self.write(f"{knowledge}/src/locks.rs", 'pub const ID: &str = "lock-delay";' + policy)
        registered = self.write("crates/culprit-core/src/analysis/checks/native.rs", """
            use testdb_knowledge::{queries::{POLICY as REGRESSION, Other}, locks as waits};
            check!(QueryCheck: REGRESSION, kit = run);
            check!(LockCheck: waits::POLICY, kit = run);
        """)
        self.assertEqual(self.check_owners(), {"query-regression": {registered}, "lock-delay": {registered}})
        owner.write_text('pub const ID: &str = "slow-plan";' + policy)
        self.assertEqual(self.check_owners(), {"slow-plan": {registered}, "lock-delay": {registered}})
        owner.write_text('pub fn unrelated() { const ID: &str = "decoy"; }' + policy)
        with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
            self.check_owners()

    def test_native_registration_refuses_ambiguous_imports_of_one_policy(self):
        knowledge = "crates/engines/testdb/knowledge"
        self.write(f"{knowledge}/Cargo.toml", '[package]\nname = "testdb-knowledge"\n')
        self.write(f"{knowledge}/src/lib.rs", 'pub mod first; pub mod second;')
        for module in ("first", "second"):
            self.write(f"{knowledge}/src/{module}.rs",
                       f'pub static POLICY: LazyLock<CheckDecl> = LazyLock::new(|| '
                       f'CheckDecl::new(CheckId::parse("{module}").unwrap(), category, &[Requirement::Settings], text));')
        self.write("crates/culprit-core/src/analysis/checks/native.rs", """
            use testdb_knowledge::{first::POLICY, second::POLICY};
            check!(NativeCheck: POLICY, kit = run);
        """)
        with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
            self.check_owners()

    def test_round2_typescript_division_and_regex_keep_executable_code(self):
        branch = "engine === 'postgres'"
        for expression in (
            f"obj.return / ({branch} ? 1 : 2) / count",
            f"obj?.return / ({branch} ? 1 : 2) / count",
            f"obj.if(flag) / ({branch} ? 1 : 2) / count",
            r"await /https?:\/\//.test(url); return " + branch,
            r"const ok = key in /https?:\/\//; return " + branch,
            f"const ratio = value! / ({branch} ? 1 : 2) / count",
            r"if (ok) {} /https?:\/\//.test(url); return " + branch,
            f"const ratio = fn<T> / ({branch} ? 1 : 2) / count",
        ):
            with self.subTest(expression=expression):
                self.write("app/src/views/Overview.tsx", expression)
                with self.assertRaisesRegex(RuntimeError, r"Overview.tsx:1.*engine === switch"):
                    BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_round2_archive_rejects_literal_demo_imports_and_properties(self):
        archive = "app/src/lib/api/archive-web.ts"
        for code in (
            'if (!navigator.onLine) return (await import("../demo-api"))["demoApi"]();',
            'return service["demoApi"]();',
            'return (await import(`../demo-api`))[`demoApi`]();',
            'import * as fallback from "../demo-api";',
            'const adapter = await import("../demo-api");',
            'import "../demo-api";',
        ):
            with self.subTest(code=code):
                self.write(archive, "// documentation about demoApi\n" + code)
                with self.assertRaisesRegex(RuntimeError, r"archive-web.ts:2.*cannot delegate to demoApi"):
                    BOUNDARIES.verify_semantic_boundaries(self.root)
        # A literal can carry the export or call. HEAD requires prose examples to go in comments.
        self.write(archive, 'const docs = "example: demoApi()";')
        with self.assertRaisesRegex(RuntimeError, r"archive-web.ts:1.*cannot delegate to demoApi"):
            BOUNDARIES.verify_semantic_boundaries(self.root)
        self.write(archive, '/** Never falls back to demoApi. */')
        with redirect_stdout(StringIO()):
            BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_legacy_name_guards_read_module_property_and_wire_operands(self):
        for path, code, message in (
            ("app/src/components/Example.ts", 'export * from "../gen/JobsSnapshot";', "retired JobsSnapshot"),
            ("app/src/components/Example.ts", 'const name = api["MssqlFoo"];', "engine-prefixed type"),
            ("crates/culprit-core/src/shared.rs", '#[serde(rename = "JobsSnapshot")] struct Other {}', "JobsSnapshot is retired"),
        ):
            with self.subTest(source=code):
                source = self.write(path, code)
                with self.assertRaisesRegex(RuntimeError, message):
                    BOUNDARIES.verify_semantic_boundaries(self.root)
                source.unlink()

    def test_round3_existing_rules_read_names_in_every_literal_context(self):
        component = "app/src/components/ThirdReview.ts"
        rust = "crates/culprit-workspace/src/shared.rs"
        for path, code, message in (
            (rust, '#[cfg_attr(not(test), serde(rename = "JobsSnapshot"))] struct Record;', "JobsSnapshot is retired"),
            (rust, 'fn using(v: &serde_json::Value) { v.get("JobsSnapshot"); }', "JobsSnapshot is retired"),
            (component, 'event.kind === "JobsSnapshot"', "retired JobsSnapshot"),
            (component, 'Object.hasOwn(record, "JobsSnapshot")', "retired JobsSnapshot"),
            (component, 'readPath(record, "snapshot.operations")', "retired snapshot.operations"),
            (component, 'Reflect.get(record, "MssqlFact")', "engine-specific facts"),
            (component, 'invoke("MssqlFetchPlan")', "engine-prefixed type"),
            (component, """class R { #return = 1; f(engine, count) {
                return this.#return / (engine === 'postgres' ? 1 : 2) / count; } }""", "engine === switch"),
        ):
            with self.subTest(source=code):
                source = self.write(path, code)
                try:
                    with self.assertRaisesRegex(RuntimeError, message):
                        BOUNDARIES.verify_semantic_boundaries(self.root)
                finally:
                    source.unlink()

    def test_round3_ambiguous_slash_preserves_the_whole_line(self):
        for line in ('value! / sample / count; // keep this suffix',
                     "class X extends /[//]/.constructor {} const bad = engine === 'postgres';"):
            body = line + '\nconst a = 1; // ordinary comment'
            view = BOUNDARIES.TypeScriptSource(body).without_comments
            self.assertEqual(view.splitlines()[0], line)
            self.assertNotIn("ordinary comment", view)
        for member in ("obj.return", "obj?.return", "this.#return"):
            source = f"{member} / 2 / count; // ordinary comment"
            self.assertEqual(BOUNDARIES.TypeScriptSource(source).without_comments.rstrip(), source.split(" //")[0])

    def test_round3_new_rules_read_attribute_names_and_paths(self):
        core = "crates/culprit-core/src/"
        self.write(core + "lib.rs", "mod engines;")
        self.write(core + "engines/mod.rs", '''
            mod native {
                enum Choice {
                    #[cfg_attr(feature="wire", serde(rename(serialize="PostgresWire", deserialize="MysqlWire")))] Shared,
                    #[serde(alias = "SqliteChoice")] Other,
                    #[cfg(feature="mssql")] Neutral,
                }
                pub trait NativeEngineSpec { fn policy(&self) -> Choice; }
            }
            struct Record {
                #[serde(alias = "mssql_sample")] pub sample: u64,
                #[serde(rename = "mysqlWire")] pub shared: u64,
                #[cfg_attr(feature="wire", serde(rename = "Postgres-key"))] pub key: u64,
            }
        ''')
        self.write("crates/culprit-warehouse/src/lib.rs", '''
            #[cfg_attr(feature="wire", serde(default="Engine::default"))] struct Record;
            #[doc = "Engine::Mysql"] const HELP: &str = "Engine::Mssql";
        ''')
        self.assertEqual(len(self.measured("Profile", "engine-named spec result variant")), 2)
        self.assertEqual(len(self.measured("culprit-core", "engine-prefixed portable field")), 3)
        self.assertEqual(len(self.measured("culprit-warehouse", "Engine:: reference")), 1)

    def test_round2_one_missing_store_manifest_fails_before_counting(self):
        self.write("crates/telemetry/culprit-store-clickhouse/Cargo.toml", '[package]\nname = "culprit-store-clickhouse"')
        for label, workspace, cli in (
            ("inherited", '[workspace.dependencies]\nculprit-store-adx = {path="crates/telemetry/culprit-store-adx"}',
             '[dependencies]\nculprit-store-adx.workspace = true'),
            ("workspace only", '[workspace.dependencies]\nculprit-store-adx = {path="crates/telemetry/culprit-store-adx"}', ""),
            ("workspace patch", '[patch.crates-io]\nculprit-store-adx = {path="crates/telemetry/culprit-store-adx"}', ""),
            ("workspace replacement", '[replace]\n"culprit-store-adx:1.0.0" = {path="crates/telemetry/culprit-store-adx"}', ""),
            ("direct target", "", '[target.\'cfg(unix)\'.build-dependencies]\narchive = {package="culprit-store-adx", path="../telemetry/culprit-store-adx"}'),
            ("dev input", "", '[dev-dependencies]\nculprit-store-adx = {path="../telemetry/culprit-store-adx"}'),
        ):
            with self.subTest(reference=label):
                self.write("Cargo.toml", workspace)
                self.write("crates/culprit-cli/Cargo.toml", cli)
                with self.assertRaisesRegex(RuntimeError, r"crates/telemetry/culprit-store-adx/Cargo.toml"):
                    BOUNDARIES.cli_store_sites(self.root)

    def test_review_helper_callbacks_globs_and_sibling_bindings(self):
        base = "crates/culprit-core/src/"
        self.write(base + "lib.rs", "mod mssql; mod caller;")
        self.write(base + "mssql.rs", "pub fn supports(_: bool) -> bool { true }")
        cases = {
            "callback": ("fn caller() { input.is_some_and(crate::mssql::supports); }", 1),
            "glob": ("use crate::mssql::*; fn caller() { supports(true); }", 1),
            "siblings": ("mod a { use crate::mssql::supports as review_allow; fn a() { review_allow(true); } }"
                         "mod b { fn review_allow() {} fn b() { review_allow(); } }", 1),
        }
        cases.update({
            "local use": ("fn caller() { {use crate::mssql::supports as local; local(true);} }"
                          "fn local(_: bool) {} fn sibling() { local(false); }", 1),
            "local shadow": ("use crate::mssql::supports; fn caller(supports: fn(bool)) { supports(true); }"
                             "fn other() { let supports = |_| true; supports(false); }", 0),
        })
        for label, (body, expected) in cases.items():
            with self.subTest(case=label):
                self.write(base + "caller.rs", body)
                self.assertEqual(len(self.measured("culprit-core", "engine helper call")), expected)

    def test_review_production_and_test_module_selection(self):
        base = "crates/culprit-warehouse/src/"
        cases = {
            "mixed cfg": ("#[cfg(any(test, unix))] fn ships() { Engine::Mssql; }", "", 1),
            "test attribute": ("#[test] fn fixture() { Engine::Mssql; }", "", 0),
            "external fixture": ("mod writer;", "#[cfg(test)] mod limits;", 0),
            "inner cfg": ("mod writer;", "#![cfg(test)] mod limits;", 0),
        }
        for label, (declarations, writer, expected) in cases.items():
            with self.subTest(case=label):
                self.write(base + "lib.rs", declarations)
                self.write(base + "writer.rs", writer)
                self.write(base + "writer/limits.rs", "fn sample() { Engine::Mysql; }" if writer else "")
                self.assertEqual(len(self.measured("culprit-warehouse", "Engine:: reference")), expected)
        checks = "crates/culprit-checks/src/checks/"
        self.write("crates/culprit-checks/src/lib.rs", "mod checks;")
        self.write(checks + "mod.rs", "mod words; mod deadlocks;")
        self.native_declarations(DEADLOCKS="deadlocks")
        self.write(checks + "deadlocks.rs", 'check!(D: testdb_knowledge::DEADLOCKS, kit = run);')
        self.write(checks + "words.rs", 'fn shared() { f.id.starts_with("deadlocks:"); }')
        self.assertEqual(len(self.measured("culprit-checks", "other check-ID or rule operation")), 1)

    def test_review_identity_joins_constants_and_patterns(self):
        self.native_declarations(DEADLOCKS="deadlocks")
        self.write("crates/culprit-checks/src/checks/deadlocks.rs",
                   'check!(D: testdb_knowledge::DEADLOCKS, kit = run);')
        constants = 'const PREFIX: &str = "deadlocks:"; const ID: &str = "deadlocks:shop"; const RULE: &str = "spill";'
        cases = [
            ("f.check == assessment.check", 0), ("map.insert(f.check.as_str(), 0)", 0),
            ('match (&row.value, f.check.as_str()) { ("deadlocks", _) => true, _ => false }', 0),
            ("f.id.starts_with(PREFIX)", 1), ("f.id.strip_prefix(PREFIX)", 1),
            ("f.id == ID", 1), ("item.rule == RULE", 1), ('format!("{PREFIX}{}", name)', 1),
            ('matches!(&*f.check, "deadlocks")', 1), ('match f.check.as_str() { "deadlocks" => true, _ => false }', 1),
        ]
        for expression, expected in cases:
            with self.subTest(expression=expression):
                self.write("crates/culprit-workspace/src/consumer.rs", constants + " fn run() {" + expression + ";}")
                sites = [site for _, scope, _, sites in BOUNDARIES.architecture_ceilings(self.root)
                         if scope == "culprit-workspace" for site in sites]
                self.assertEqual(len(sites), expected, sites)

    def test_profile_walk_rejects_qualified_legacy_accessors(self):
        core = "crates/culprit-model/src/"
        self.write(core + "lib.rs", "pub mod profile; pub struct Snapshot;")
        for qualifier in ("const", "unsafe", "async", 'extern "C"'):
            with self.subTest(qualifier=qualifier):
                source = self.write(core + "profile.rs", f"""
                    pub struct Profile {{ field: bool }}
                    impl Profile {{
                        pub {qualifier} fn legacy(&self) -> bool {{ true }}
                    }}
                """)
                self.assertEqual(self.measured("Profile", "engine-named spec result variant"), [])
                source.write_text(source.read_text().replace("-> bool { true }", "-> crate::Snapshot { crate::Snapshot }"))
                with self.assertRaisesRegex(RuntimeError, r"Profile::legacy:.*Snapshot.*outside the profile type allow-list"):
                    self.measured("Profile", "engine-named spec result variant")

    def test_cloud_discovery_profiles_exclude_capture_evidence_at_every_level(self):
        model = "crates/culprit-model/src/"
        self.write(model + "lib.rs", "pub mod profile; pub struct Snapshot;")
        source = self.write(model + "profile.rs", """
            pub struct Profile { connection: ConnectionProfile }
            pub struct ConnectionProfile { cloud: Option<CloudDiscovery> }
            pub struct CloudDiscovery { rds: RdsTag, azure: AzureDiscovery }
            pub struct AzureDiscovery { flexible: FlexibleServerDiscovery }
            pub struct FlexibleServerDiscovery { source: FlexibleEntraSource }
            pub enum RdsTag { Exact(&'static str) }
            pub enum FlexibleEntraSource { ServerProperty }
        """)
        original = source.read_text()
        self.assertEqual(self.measured("Profile", "engine-named spec result variant"), [])
        for field in ("rds: RdsTag", "flexible: FlexibleServerDiscovery", "source: FlexibleEntraSource"):
            with self.subTest(field=field):
                source.write_text(original.replace(field, "captured: crate::Snapshot"))
                with self.assertRaisesRegex(RuntimeError, r"Snapshot.*outside the profile type allow-list"):
                    self.measured("Profile", "engine-named spec result variant")

    def test_signal_rules_are_portable_values_and_cannot_reach_a_snapshot(self):
        core = "crates/culprit-model/src/"
        self.write(core + "lib.rs", "pub mod profile; pub mod resources; pub struct Snapshot;")
        self.write(core + "profile.rs", """
            pub struct Profile { pub readings: NativeReadingPresentation }
            pub struct NativeReadingPresentation { pub signal_rules: &'static [crate::resources::SignalRule] }
        """)
        rules = self.write(core + "resources.rs", """
            pub struct SignalRule { pub key: &'static str, pub watch_nonzero_now: bool }
        """)
        self.assertEqual(self.measured("Profile", "engine-named spec result variant"), [])
        rules.write_text("pub struct SignalRule { pub input: crate::Snapshot }")
        with self.assertRaisesRegex(RuntimeError, r"profile type graph reaches crate::Snapshot"):
            self.measured("Profile", "engine-named spec result variant")

    def test_profile_walks_fields_callback_types_aliases_and_accessor_results(self):
        core = "crates/culprit-model/src/"
        self.write(core + "lib.rs", """
            pub mod profile;
            pub struct ServerInfo;
            pub struct Snapshot;
        """)
        source = self.write(core + "profile.rs", """
            use crate::ServerInfo;
            pub struct Profile {
                pub plan: PlanProfile,
                pub reporting: ReportingProfile,
            }
            pub type AllowsRedirectTarget = fn(&str, &str, u16, &[(&str, &str)]) -> bool;
            pub struct PlanProfile { callback: fn(TypeParameters) -> Option<CleanupEvidence>, redirect: AllowsRedirectTarget }
            pub type QueryLogDecoder = fn(&str) -> QueryLogStatus;
            pub enum QueryLogStatus { Success, Failure(&'static str), Unknown }
            pub struct ReportingProfile { activity: fn(&str, bool) -> SessionActivity, log: Option<QueryLogDecoder> }
            pub enum SessionActivity { Idle, Running }
            pub struct ServerPolicyInput<'a> { name: &'a str }
            pub type TypeParameters = Option<(u32, Option<u32>)>;
            pub struct CleanupEvidence { detail: Choice }
            pub enum Choice { Portable, MssqlReview }
            impl Profile {
                pub fn server_policy<'a>(&self, server: &'a ServerInfo) -> ServerPolicyInput<'a> {
                    unimplemented!()
                }
                pub fn check(&self, witness: &str) -> Option<CleanupEvidence> { None }
            }
        """)
        self.assertEqual(len(self.measured("Profile", "engine-named spec result variant")), 1)
        original = source.read_text()
        for old, new, diagnostic in (
            ("witness: &str", "witness: &crate::Snapshot", "Snapshot is outside the profile type allow-list"),
            ("fn(TypeParameters)", "fn(crate::Snapshot)", "PlanProfile:.*Snapshot"),
            ("fn(&str) -> QueryLogStatus", "fn(&str) -> crate::Snapshot", "profile type graph reaches crate::Snapshot"),
            ("fn(&str, &str, u16,", "fn(crate::Snapshot, &str, u16,", "profile type graph reaches crate::Snapshot"),
            ("Option<CleanupEvidence> { None }",
             "([u8; { 2 }], Option<crate::Snapshot>) { ([0; 2], None) }", "Profile::check:.*Snapshot"),
            ("-> SessionActivity", "-> crate::Snapshot", "ReportingProfile:.*Snapshot"),
            ("detail: Choice", "detail: crate::Snapshot", "profile type graph reaches crate::Snapshot"),
            ("detail: Choice", "detail: Missing", "unresolved spec result type Missing"),
            ("pub reporting: ReportingProfile", "pub reporting: ServerInfo", "Profile:.*ServerInfo"),
        ):
            with self.subTest(diagnostic=diagnostic):
                source.write_text(original.replace(old, new))
                with self.assertRaisesRegex(RuntimeError, diagnostic):
                    self.measured("Profile", "engine-named spec result variant")


    def test_review_spec_type_identity_imports_and_payload_edges(self):
        core = "crates/culprit-core/src/"
        self.write(core + "lib.rs", "pub mod engines;")
        for label, (result, extra, expected) in {
            "alias": ("ReviewMode", "mod mode { pub enum NativePolicy { MssqlReview } }"
                      "use mode::NativePolicy as ReviewMode;", 1),
            "generic payload": ("Wrapper<Choice>", "struct Wrapper<T> { value: T } enum Choice { MssqlReview }", 1),
            "record variant": ("Policy", "enum Policy { Detailed { choice: Choice } } enum Choice { MssqlReview }", 1),
            "payload": ("Policy", "enum Policy { Detailed(Choice) } enum Choice { MssqlReview }", 1),
            "namesake": ("Mode", "enum Mode { Common } mod unrelated { pub enum Mode { MssqlReview } }", 0),
        }.items():
            with self.subTest(case=label):
                self.write(core + "engines/mod.rs", "mod native { " + extra + "pub trait NativeEngineSpec { fn policy(&self) -> " + result + "; } }")
                self.assertEqual(len(self.measured("Profile", "engine-named spec result variant")), expected)

    def test_review_grouped_engine_variants_each_spend_one_reference(self):
        self.write("crates/culprit-warehouse/src/lib.rs", '''
            use culprit_core::{Engine::{Mssql as Server, Postgres, ALL}};
            fn use_it(e: Engine) { matches!(e, Server | Postgres | Engine::Mysql); }
        ''')
        self.assertEqual(len(self.measured("culprit-warehouse", "Engine:: reference")), 3)

    def test_review_url_regex_template_examples_and_interpolation_comments(self):
        for body, violation in (
            (r"const r = /https?:\/\//; const bad = engine === 'postgres';", True),
            # HEAD reads literals and inline block comments here. Put examples in a line comment.
            ("const example = `engine === 'postgres'`;", True),
            ("const message = `value ${ /* engine === 'postgres' */ value }`;", True),
            ("// Example: engine === 'postgres'", False),
            ("const message = `value ${engine === 'postgres'}`;", True),
        ):
            with self.subTest(body=body):
                self.write("app/src/views/Overview.tsx", body)
                with redirect_stdout(StringIO()):
                    if violation:
                        with self.assertRaisesRegex(RuntimeError, "engine === switch"):
                            BOUNDARIES.verify_semantic_boundaries(self.root)
                    else:
                        BOUNDARIES.verify_semantic_boundaries(self.root)
        self.write("app/src/views/Overview.tsx", "")
        self.write("crates/culprit-core/src/example.rs", '#[doc = "https://example.test/ Engine::Mssql"] fn legal() {}')
        with redirect_stdout(StringIO()):
            BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_ui_engine_switch_allows_typeof_result_literals(self):
        types = ("string", "undefined", "object", "number", "boolean", "function", "symbol", "bigint")
        self.write("app/src/lib/demo-api.ts", "\n".join(f'typeof value.engine === "{kind}";' for kind in types))
        with redirect_stdout(StringIO()):
            BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_ui_engine_switch_allows_only_the_pinned_native_payload_projection(self):
        viewer = "packages/culprit-plan-viewer/src"
        cases = {
            "engines/yugabyte/DocdbWork.tsx": 'const source = plan?.native?.engine === "yugabyte" ? plan.native.facts : undefined;',
            "engines/mssql/PlanTypeSchema.tsx": 'const schema = plan.native?.engine === "mssql" ? plan.native.facts.current_type_schema : undefined;',
        }
        for owner, projection in cases.items():
            with self.subTest(owner=owner):
                path = f"{viewer}/{owner}"
                self.write(path, projection)
                with redirect_stdout(StringIO()):
                    BOUNDARIES.verify_semantic_boundaries(self.root)
                for extra in (projection, 'const engine = plan.engine === "yugabyte";'):
                    self.write(path, f"{projection}\n{extra}")
                    with self.assertRaisesRegex(RuntimeError, r"tsx:2.*engine === switch"):
                        BOUNDARIES.verify_semantic_boundaries(self.root)
                self.write(path, "")
                for other in ("PlanSurface.tsx", Path(owner).name):
                    self.write(f"{viewer}/{other}", projection)
                    with self.assertRaisesRegex(RuntimeError, r"tsx:1.*engine === switch"):
                        BOUNDARIES.verify_semantic_boundaries(self.root)
                    self.write(f"{viewer}/{other}", "")

    def test_ui_engine_switch_still_refuses_other_literals(self):
        for expression in ("engine === 'postgres'", 'engine !== "mssql"', "engine === 'stringent'"):
            with self.subTest(expression=expression):
                self.write("app/src/lib/demo-api.ts", expression)
                with self.assertRaisesRegex(RuntimeError, "engine === switch"):
                    BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_review_raw_field_identifiers(self):
        for spelling in ("mssql_sample", "r#mssql_sample"):
            with self.subTest(spelling=spelling):
                self.write("crates/culprit-core/src/sample.rs", f"struct ReviewRecord {{ {spelling}: u64 }}")
                self.assertEqual(len(self.measured("culprit-core", "engine-prefixed portable field")), 1)

    def test_review_store_membership_and_diagnostic_site(self):
        self.write("crates/telemetry/adapter/Cargo.toml", '[package]\nname = "culprit-review-store"')
        self.write("crates/culprit-cli/Cargo.toml", '[dependencies]\narchive = { package = "culprit-review-store", path = "../telemetry/adapter" }')
        sites = self.measured("culprit-cli", "direct concrete store")
        self.assertEqual(len(sites), 1)
        self.assertRegex(sites[0], r"crates/culprit-cli/Cargo.toml.*archive.*culprit-review-store")

        with patch.object(BOUNDARIES, "CLI_DIRECT_STORE_CEILING", 0):
            with self.assertRaisesRegex(RuntimeError, r"(?s)1 direct concrete store.*crates/culprit-cli/Cargo.toml.*archive"):
                BOUNDARIES.verify_ceilings(self.root)

    def test_spec_follows_literal_catalog_rows_and_record_arguments(self):
        self.write("crates/culprit-core/src/lib.rs", "mod engines;")
        self.write("crates/culprit-core/src/engines/mod.rs", """
            macro_rules! catalog {
                ($name:ident, $($variant:ident($body:ty) => $key:ident),+) => {
                    pub enum $name { $( $variant(Box<$body>), )+ }
                };
            }
            macro_rules! record {
                ($name:ident, $row:ident) => { pub struct $name { pub row: $row } };
            }
            mod native {
                catalog!(Choices, Wrapper(Record) => first, MssqlReview(Record) => second);
                record!(Record, Choice);
                pub enum Choice { PostgresChoice }
                pub trait NativeEngineSpec { fn choices(&self) -> Choices; }
            }
        """)
        sites = self.measured("Profile", "engine-named spec result variant")
        self.assertEqual({site.split()[-1] for site in sites}, {"Choices::MssqlReview", "Choice::PostgresChoice"})

    def test_dispatch_only_questions_cannot_hide_or_create_answer_variants(self):
        self.write("crates/culprit-core/src/lib.rs", "mod engines;")
        source = """
            macro_rules! answers {
                ($name:ident, $kind:ident, capture_only = [$($capture:ident),*],
                  $( $variant:ident($body:ty) => $key:ident ),+) => {
                    pub enum $name { $( $variant(Box<$body>), )+ }
                };
            }
            mod native {
                answers!(Choices, Question, capture_only = [QUESTIONS], MssqlReview(String) => first);
                pub trait NativeEngineSpec { fn choices(&self) -> Choices; }
            }
        """
        for questions in ("", "PostgresProbe, MysqlSample"):
            self.write("crates/culprit-core/src/engines/mod.rs", source.replace("QUESTIONS", questions))
            sites = self.measured("Profile", "engine-named spec result variant")
            self.assertEqual({site.split()[-1] for site in sites}, {"Choices::MssqlReview"})
        self.write("crates/culprit-core/src/engines/mod.rs", source.replace("QUESTIONS", "Unexpected(String)"))
        with self.assertRaisesRegex(RuntimeError, "unsupported answers metadata"):
            self.measured("Profile", "engine-named spec result variant")

    def test_required_measurement_inputs_fail_loudly(self):
        def strict():
            return BOUNDARIES.RustSources(self.root, strict=True)

        with self.assertRaisesRegex(RuntimeError, "no production Cargo target"):
            list(BOUNDARIES.architecture_ceilings(self.root, strict()))
        self.write("crates/culprit-checks/src/lib.rs", "mod checks;")
        self.write("crates/culprit-checks/src/checks/mod.rs", "check!(Deadlocks: missing, kit = run);")
        with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
            BOUNDARIES.check_owners(self.root / "crates", strict())
        self.write("crates/culprit-core/src/lib.rs", "mod engines;")
        self.write("crates/culprit-core/src/engines/mod.rs", "trait Unrelated {}")
        engines = self.write("crates/culprit-model/src/lib.rs", "mod engines {}")
        with self.assertRaisesRegex(RuntimeError, "expected one production culprit_model::profile::Profile"):
            list(BOUNDARIES.core_model_ceilings(self.root, strict()))
        engines.write_text("mod profile { struct Profile { result: Missing } }")
        with self.assertRaisesRegex(RuntimeError, "Missing is outside the profile type allow-list"):
            list(BOUNDARIES.core_model_ceilings(self.root, strict()))
        self.write("crates/culprit-cli/Cargo.toml", "[dependencies]")
        with self.assertRaisesRegex(RuntimeError, "no concrete store manifests"):
            BOUNDARIES.cli_store_sites(self.root)

    def test_dataset_emission_recognizes_declared_recipe_ids(self):
        for macro in ("streamed", "state"):
            with self.subTest(macro=macro):
                declaration = f"{macro}!(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE.id, SnapshotDataset::CheckConstraints)"
                self.assertEqual(BOUNDARIES.DATASET_EMISSION.findall(declaration), ["CheckConstraints"])
        for input_text in (
            "streamed!(unknown_id, SnapshotDataset::CheckConstraints)",
            "other!(read_sources::catalog::CHECK_CONSTRAINTS_RECIPE.id, SnapshotDataset::CheckConstraints)",
        ):
            self.assertEqual(BOUNDARIES.DATASET_EMISSION.findall(input_text), [])

    def test_check_owner_recognizes_typed_declaration_ids(self):
        owner = self.native_declarations(POLICY="owned-check")
        declaration = owner.read_text()
        registered = self.write("crates/culprit-core/src/analysis/checks/owner.rs",
                                "check!(Detector: testdb_knowledge::POLICY, kit = run);")
        for form in (
            declaration,
            'const ID: &str = "owned-check";' + declaration.replace('parse("owned-check")', 'parse(ID)'),
            declaration.replace("CheckId::parse", "culprit_model::CheckId::parse"),
        ):
            with self.subTest(declaration=form):
                owner.write_text(form)
                self.assertEqual(self.check_owners(), {"owned-check": {registered}})
        for legacy_callback in (
            'fn POLICY() -> CheckInfo { CheckInfo { id: CheckId::parse("owned-check").unwrap() } }',
            'fn POLICY() -> CheckDecl { CheckDecl::new(CheckId::parse("owned-check").unwrap(), category, &[Requirement::Settings], text) }',
            'fn POLICY() -> CheckInfo { DIFFERENT.info(roster) }',
        ):
            with self.subTest(callback=legacy_callback):
                owner.write_text(legacy_callback)
                with self.assertRaisesRegex(RuntimeError, "cannot identify the registered CheckDecl"):
                    self.check_owners()

    def test_only_the_declaring_check_owns_its_id(self):
        owner = "crates/culprit-checks/src/checks/example/mod.rs"
        self.native_declarations(PRESSURE="catalog-pressure", OTHER="other")
        declaration = "check!(Detector: testdb_knowledge::PRESSURE, kit = run);"
        own_uses = '''
            fn parse(f: &Finding) {
                f.id.strip_prefix("catalog-pressure:");
                f.check == "catalog-pressure";
                f.id.starts_with("catalog-pressure:");
                f.id == "catalog-pressure:shop";
                format!("catalog-pressure:{}", f.subject);
            }
        '''
        self.write(owner, declaration + own_uses)
        self.write("crates/culprit-checks/src/views/catalog_pressure.rs", "crate::checks::example::parse(f);")
        with patch.object(BOUNDARIES, "CHECK_ID_CEILINGS", {"culprit-checks": (0, 0)}):
            BOUNDARIES.verify_ceilings(self.root)
            self.write("crates/culprit-checks/src/checks/other.rs", declaration.replace("PRESSURE", "OTHER"))
            self.write(owner, declaration + own_uses + '\nfn bad() { format!("other:{}", subject); }')
            with self.assertRaisesRegex(RuntimeError, r'(?s)1 other check-ID or rule operation.*example/mod.rs:.*format!\("other:'):
                BOUNDARIES.verify_ceilings(self.root)

    def test_check_registered_with_shared_id_still_counts_external_string_links(self):
        source = "crates/culprit-core/src/analysis"
        self.write("crates/culprit-check-kit/Cargo.toml", '[package]\nname = "culprit-check-kit"\n')
        self.write("crates/culprit-check-kit/src/lib.rs", """
            pub static ID: LazyLock<CheckId> = LazyLock::new(|| CheckId::parse("owned-check").unwrap());
        """)
        native = self.native_declarations(POLICY="owned-check")
        native.write_text(native.read_text().replace(
            'CheckId::parse("owned-check").unwrap()', 'culprit_check_kit::ID.clone()'
        ))
        self.write(f"{source}/checks/example.rs",
                   "check!(Detector: testdb_knowledge::POLICY, kit = run);")
        view = self.write(f"{source}/views/example.rs",
                          'fn link() { FindingId::parse("owned-check:table"); }')
        with self.assertRaisesRegex(RuntimeError, r"(?s)1 other check-ID or rule operation.*views/example.rs"):
            BOUNDARIES.verify_ceilings(self.root)
        for constructor in ('parse("owned-check")', 'try_from("owned-check".to_owned())'):
            with self.subTest(constructor=constructor):
                view.write_text(f'''fn link() {{
                    let check = culprit_model::CheckId::{constructor}.unwrap();
                    let id = FindingId::new(&check, table);
                }}''')
                with self.assertRaisesRegex(RuntimeError, r"(?s)1 other check-ID or rule operation.*views/example.rs"):
                    BOUNDARIES.verify_ceilings(self.root)
        view.write_text("fn link() { typed_finding_id(table); }")
        BOUNDARIES.verify_ceilings(self.root)

    def test_each_check_id_operation_in_each_crate_crosses_its_bound(self):
        self.native_declarations(HEALTH="health")
        self.write("crates/culprit-checks/src/checks/health.rs",
                   'check!(Health: testdb_knowledge::HEALTH, kit = run);')
        operations = ('finding.check == "health"', 'finding.check != "health"', 'match finding.check.as_str() { "health" => true, _ => false }', 'finding.id == "health:shop"',
                      'finding.id != "health:shop"', 'finding.id.as_str() == "health:shop"',
                      'finding.id.starts_with("health:")', 'id.strip_prefix(\n"health:")', 'format!(r#"health:{}"#, name)',
                      'format_args!("health:{}", name)', 'FindingId::parse("health:shop")',
                      'item.rule == "scan-filter"', 'item.rule == "example.Mode"')
        for crate in ("culprit-checks", "culprit-synthesis", "culprit-workspace"):
            self.assertIn(crate, BOUNDARIES.CHECK_ID_CEILINGS)
            with patch.object(BOUNDARIES, "CHECK_ID_CEILINGS", {crate: (0, 0)}):
                for operation in operations:
                    with self.subTest(crate=crate, operation=operation):
                        self.write(f"crates/{crate}/src/pipeline/health.rs", f"fn consumer() {{ {operation}; }}")
                        with self.assertRaisesRegex(RuntimeError, f"{crate}: 1 (check-ID comparison|other check-ID or rule operation)"):
                            BOUNDARIES.verify_ceilings(self.root)
                self.write(f"crates/{crate}/src/pipeline/health.rs", '''
                    fn unrelated() { query.id == lookup; url.strip_prefix("https:"); format!("trace:{}", key); }
                    fn typed_link() { finding.id == check::finding_id(subject); }
                    #[cfg(test)] mod tests { fn uses_id() { format!("health:{}", key); } }
                ''')
                BOUNDARIES.verify_ceilings(self.root)

    def test_engine_reference_ceiling_for_each_crate_and_only_the_engine_registry_is_exempt(self):
        scopes = ("culprit-plans/src/insights", "culprit-workspace", "culprit-synthesis", "culprit-warehouse",
                  "culprit-collector", "culprit-evidence", "authentication/culprit-auth",
                  "authentication/culprit-auth-aws", "authentication/culprit-auth-azure", "culprit-cloud",
                  "culprit-cli", "culprit-mcp", "authentication/culprit-auth-new")
        self.write("crates/authentication/culprit-auth-new/Cargo.toml", '[package]\nname = "culprit-auth-new"')
        self.write("crates/culprit-workspace/src/registry.rs", "Engine::Mssql\n" * 200)
        for scope in scopes:
            with self.subTest(scope=scope):
                ceiling = BOUNDARIES.ENGINE_REFERENCE_CEILINGS.get(scope, 0)
                shared = f"crates/{scope}/registry.rs" if scope.endswith("insights") else f"crates/{scope}/src/nested/registry.rs"
                self.write(shared, "fn test_shape() { Engine::ALL; Engine::engines_where(support); }\n"
                           'const TEXT: &str = "Engine::Mssql"; /* Engine::Mssql */\n'
                           "#[cfg(test)] mod tests { fn sample() { Engine::Mssql; } }\n"
                           + "fn allowed() { let _ = [" + "Engine::Mssql," * ceiling + "]; }")
                BOUNDARIES.verify_ceilings(self.root)
                path = self.root / shared
                path.write_text(path.read_text() + "\nfn overflow() { let _ = Engine\n::Postgres; }")
                with self.assertRaisesRegex(RuntimeError, rf"{scope}: {ceiling + 1} Engine:: reference \(ratchet ceiling {ceiling}\)"):
                    BOUNDARIES.verify_ceilings(self.root)
                path.unlink()

    def test_plan_catalog_projector_cannot_name_an_engine(self):
        name = "crates/culprit-plans/src/insights/catalog/snapshot.rs"
        projector = self.write(name, 'fn catalog_owner() { owner.id(); }\n'
                               '#[cfg(test)] mod tests { fn fixture() { Engine::Mssql; } }\n')
        BOUNDARIES.verify_ceilings(self.root)
        projector.write_text(projector.read_text() + 'fn branch() { let _ = Engine::Yugabyte; }')
        with self.assertRaisesRegex(RuntimeError, r"snapshot.rs: 1 engine name .*ratchet ceiling 0"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_foundation_model_does_not_exempt_former_owner_paths(self):
        prefix = "crates/culprit-model/src/"
        self.write(prefix + "lib.rs", "mod engine; mod engines;")
        self.write(prefix + "engine.rs", "pub struct EngineId(String);")
        self.write(prefix + "engines/mod.rs", "mod mssql;")
        self.write(prefix + "engines/mssql.rs", "type Spec = MssqlSpec;")
        with self.assertRaisesRegex(RuntimeError, r"(?s)culprit-model: 2 engine name .*src/engines/mssql.rs:1 Mssql"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_model_refuses_to_restore_an_engine_named_capability(self):
        prefix = "crates/culprit-model/src/"
        self.write(prefix + "lib.rs", "mod capability;")
        source = self.write(prefix + "capability.rs", """
            pub enum Capability {
                TerminalQueryLog,
                QueryLog,
            }
            impl Capability {
                fn workload(self) -> bool { matches!(self, Self::TerminalQueryLog | Self::QueryLog) }
            }
        """)
        BOUNDARIES.verify_ceilings(self.root)
        source.write_text(source.read_text().replace("TerminalQueryLog", "ClickHouseQueryLog"))
        with self.assertRaisesRegex(RuntimeError, r"(?s)culprit-model: 2 engine name .*capability.rs:\d+ ClickHouse"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_fact_facade_requires_the_enum_from_its_own_knowledge_package(self):
        facade = self.write(
            "crates/culprit-core/src/facts/clickhouse.rs",
            "use culprit_clickhouse_knowledge::evidence::ClickhouseFact;",
        )
        knowledge = "crates/engines/clickhouse/knowledge/"
        self.write(knowledge + "Cargo.toml", '[package]\nname = "culprit-clickhouse-knowledge"')
        self.write(knowledge + "src/lib.rs", "pub mod evidence;")
        self.write(knowledge + "src/evidence.rs", "mod fact; pub use fact::ClickhouseFact;")
        typed_fact = self.write(knowledge + "src/evidence/fact.rs", "pub enum ClickhouseFact { Sample }")

        def verify():
            BOUNDARIES.verify_engine_fact_catalogs(self.root, BOUNDARIES.RustSources(self.root))

        verify()
        for invalid in (
            "use other_knowledge::evidence::ClickhouseFact;",
            "pub use culprit_clickhouse_knowledge::evidence::ClickhouseFact;",
            "pub enum ClickhouseFact { Local }",
            facade.read_text() + "\npub enum ClickhouseFact {}",
        ):
            with self.subTest(invalid=invalid):
                facade.write_text(invalid)
                with self.assertRaisesRegex(RuntimeError, "must bind ClickhouseFact to its Knowledge declaration"):
                    verify()
        facade.write_text("use culprit_clickhouse_knowledge::evidence::ClickhouseFact;")
        typed_fact.write_text("pub type ClickhouseFact = String;")
        with self.assertRaisesRegex(RuntimeError, "must bind ClickhouseFact to its Knowledge declaration"):
            verify()
        typed_fact.write_text("#[serde(untagged)]\npub enum ClickhouseFact { Sample }")
        with self.assertRaisesRegex(RuntimeError, r"serde\(untagged\) forbidden"):
            verify()

    def test_parameterized_fact_binding_requires_the_native_owner_enum(self):
        facade = self.write(
            "crates/culprit-core/src/facts/postgres.rs",
            "pub type PostgresFact = culprit_postgres_knowledge::facts::PostgresFact<Actor>;",
        )
        knowledge = "crates/engines/postgres/knowledge/"
        self.write(knowledge + "Cargo.toml", '[package]\nname = "culprit-postgres-knowledge"')
        self.write(knowledge + "src/lib.rs", "pub mod facts;")
        native = self.write(knowledge + "src/facts.rs", "pub enum PostgresFact<Actor> { Sample(Actor) }")
        BOUNDARIES.verify_engine_fact_catalogs(self.root, BOUNDARIES.RustSources(self.root))
        native.write_text("pub type PostgresFact<Actor> = Actor;")
        with self.assertRaisesRegex(RuntimeError, "must bind PostgresFact to its Knowledge declaration"):
            BOUNDARIES.verify_engine_fact_catalogs(self.root, BOUNDARIES.RustSources(self.root))
        native.write_text("pub enum PostgresFact<Actor> { Sample(Actor) }")
        facade.write_text("pub type PostgresFact = culprit_other_knowledge::facts::PostgresFact<Actor>;")
        with self.assertRaisesRegex(RuntimeError, "must bind PostgresFact to its Knowledge declaration"):
            BOUNDARIES.verify_engine_fact_catalogs(self.root, BOUNDARIES.RustSources(self.root))

    def test_foundation_protocol_refuses_an_engine_variant(self):
        self.write("crates/culprit-protocol/src/lib.rs", "enum Read { Clickhouse }")
        with self.assertRaisesRegex(RuntimeError, r"(?s)culprit-protocol: 1 engine name .*lib.rs:1 Clickhouse"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_model_error_classification_does_not_exempt_sqlite(self):
        prefix = "crates/culprit-model/src/"
        self.write(prefix + "lib.rs", "mod error;")
        self.write(prefix + "error.rs", "mod classification;")
        self.write(prefix + "error/classification.rs", 'const EMBEDDED_STORAGE: &str = "sqlite";')
        with self.assertRaisesRegex(RuntimeError, r"(?s)culprit-model: 1 engine name .*classification.rs:1 sqlite"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_core_model_ceilings_follow_moved_fields_and_spec_result_types(self):
        self.write("crates/culprit-core/Cargo.toml", '[dependencies]\nculprit-model = { path = "../culprit-model" }')
        self.write("crates/culprit-core/src/lib.rs", "mod engines; pub use culprit_model::*;")
        self.write("crates/culprit-core/src/engines/mod.rs",
                   "mod native { pub trait NativeEngineSpec { fn policy(&self) -> crate::Policy; } }")
        self.write("crates/culprit-model/src/lib.rs", """
            pub struct Policy { pub mssql_state: Choice }
            pub enum Choice { Portable, PostgresOnly }
        """)
        fields = self.measured("culprit-core", "engine-prefixed portable field")
        self.assertEqual(len(fields), 1)
        self.assertIn("culprit-model/src/lib.rs:2 Policy.mssql_state", fields[0])
        variants = self.measured("Profile", "engine-named spec result variant")
        self.assertEqual(len(variants), 1)
        self.assertIn("culprit-model/src/lib.rs:3 Choice::PostgresOnly", variants[0])

    def test_foundation_kit_refuses_an_engine_literal_in_a_production_feature(self):
        prefix = "crates/culprit-check-kit/src/"
        self.write(prefix + "lib.rs", '''
            //! Describes PostgreSQL and Mssql behavior.
            #[doc = "Works with Engine::Mysql"]
            const GENERIC: &str = "portable";
            #[cfg(test)] mod tests { const ENGINE: &str = "sqlite"; }
            #[cfg(feature = "contributions")] mod rules;
        ''')
        self.write(prefix + "rules.rs", "struct Contribution;")
        BOUNDARIES.verify_ceilings(self.root)
        self.write(prefix + "rules.rs", 'const ENGINE: &str = "postgres";')
        with self.assertRaisesRegex(RuntimeError, r"(?s)culprit-check-kit: 1 engine name .*rules.rs:1 postgres"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_foundation_knowledge_walks_nested_cargo_targets_and_refuses_other_engines(self):
        prefix = "crates/engines/mssql/knowledge/"
        self.write(prefix + "Cargo.toml", '[package]\nname = "culprit-mssql"\n')
        self.write(prefix + "src/lib.rs", "mod reads;")
        self.write(prefix + "src/reads.rs", 'struct MssqlRead; const OWNER: &str = "mssql";')
        BOUNDARIES.verify_ceilings(self.root)
        self.write(prefix + "src/reads.rs", "use Engine::{Mssql, Yugabyte};")
        with self.assertRaisesRegex(RuntimeError, r"(?s)engines/mssql/knowledge: 1 engine name .*reads.rs:1 Yugabyte"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_core_helper_calls_are_counted_at_the_generic_caller(self):
        join = "crates/culprit-core/src/telemetry/"
        self.write("crates/culprit-core/src/lib.rs", "mod telemetry;")
        self.write(join + "mod.rs", "mod mssql; mod postgres; mod observation;")
        self.write(join + "mssql.rs", "pub fn supports(_: Target) {} pub mod membership { pub fn qualifies<T>(_: Target) {} }")
        self.write(join + "postgres.rs", "pub fn records(_: Target) {}")
        shared = self.write(join + "observation.rs", '''
            use super::{mssql::{supports as admitted, membership}, postgres as pg};
            fn portable() {
                super::mssql::supports(target);
                admitted(target);
                membership::qualifies::<Scope>(target);
                pg::records(target);
                other::admitted(target);
            }
        ''')
        with patch.object(BOUNDARIES, "CORE_HELPER_CALL_CEILING", 3):
            with self.assertRaisesRegex(RuntimeError, r"(?s)4 engine helper call.*observation.rs:4 super::mssql::supports"):
                BOUNDARIES.verify_ceilings(self.root)
            shared.write_text(shared.read_text().replace("                admitted(target);", ""))
            BOUNDARIES.verify_ceilings(self.root)

    def test_zero_core_helper_ceiling_allows_qualified_results_but_refuses_a_native_callback(self):
        prefix = "crates/culprit-core/src/"
        self.write(prefix + "lib.rs", "mod mssql; mod report; struct Qualified { measured: u64 }")
        self.write(prefix + "mssql.rs", """
            pub fn interpret(value: u64) -> crate::Qualified { crate::Qualified { measured: value } }
            fn local(value: u64) -> crate::Qualified { interpret(value) }
        """)
        report = self.write(prefix + "report.rs", """
            pub fn present(value: crate::Qualified) -> u64 { value.measured }
        """)
        BOUNDARIES.verify_ceilings(self.root)
        report.write_text(report.read_text() + """
            use crate::mssql::interpret as normalize;
            fn compose(value: Option<u64>) -> Option<crate::Qualified> { value.map(normalize) }
        """)
        with self.assertRaisesRegex(RuntimeError, r"(?s)1 engine helper call.*report.rs.*normalize \(callback\)"):
            BOUNDARIES.verify_ceilings(self.root)

    def test_spec_variants_follow_returned_records_and_aliases_only(self):
        self.write("crates/culprit-core/src/lib.rs", "mod engines; mod model; pub use model::policy::{Mode, Wrapper};")
        self.write("crates/culprit-core/src/model/mod.rs", "pub mod policy;")
        self.write("crates/culprit-core/src/engines/mod.rs", '''
            mod native {
                pub trait NativeEngineSpec {
                    fn policy(&self, witness: fn() -> Unrelated) -> Option<crate::Wrapper>;
                    fn direct(&self) -> crate::Mode;
                }
            }
        ''')
        model = self.write("crates/culprit-core/src/model/policy.rs", '''
            pub struct Wrapper(pub Box<Policy>);
            pub struct Policy { pub detail: Alias }
            pub type Alias = Advice;
            pub enum Mode { Portable, Mssql }
            pub enum Advice { #[serde(rename = "neutral")] PostgresQueue { count: u64 }, Generic }
            pub enum Unrelated { Clickhouse }
        ''')
        with patch.object(BOUNDARIES, "SPEC_VARIANT_CEILING", 1):
            with self.assertRaisesRegex(RuntimeError, r"(?s)2 engine-named spec result variant.*Mode::Mssql.*Advice::PostgresQueue"):
                BOUNDARIES.verify_ceilings(self.root)
            model.write_text(model.read_text().replace("PostgresQueue", "Queue"))
            BOUNDARIES.verify_ceilings(self.root)

    def test_only_named_fields_of_portable_structs_count(self):
        core = "crates/culprit-core/src/"
        self.write(core + "mysql/record.rs", "pub struct Native { mysql_owners: u64 }")
        self.write(core + "record.rs", '''
            pub struct MysqlSample { mysql_owners: u64 }
            pub enum SampleKind { Native { mysql_owners: u64 } }
            pub struct Sample { #[serde(default)] pub(crate) mysql_owners: u64 }
            fn construct() { let s = Sample { mysql_owners: 2 }; }
        ''')
        with patch.object(BOUNDARIES, "PORTABLE_FIELD_CEILING", 0):
            with self.assertRaisesRegex(RuntimeError, r"(?s)1 engine-prefixed portable field.*record.rs:4 Sample.mysql_owners"):
                BOUNDARIES.verify_ceilings(self.root)

    def test_cli_dependency_ceiling_counts_distinct_direct_normal_and_build_stores(self):
        for adapter in ("first", "second", "transitive", "fixture"):
            self.write(f"crates/telemetry/{adapter}/Cargo.toml", f'[package]\nname = "culprit-store-{adapter}"')
        self.write("Cargo.toml", '[workspace.dependencies]\nwriter = { package = "culprit-store-first", path = "stores/first" }')
        cli = self.write("crates/culprit-cli/Cargo.toml", '''
            [dependencies]
            writer.workspace = true
            culprit-warehouse = "1"
            [target.'cfg(unix)'.dependencies]
            writer.workspace = true
            [dev-dependencies]
            culprit-store-fixture = "1"
        ''')
        self.write("crates/culprit-warehouse/Cargo.toml", '[dependencies]\nculprit-store-transitive = "1"')
        with patch.object(BOUNDARIES, "CLI_DIRECT_STORE_CEILING", 1):
            BOUNDARIES.verify_ceilings(self.root)
            cli.write_text(cli.read_text() + '\n[build-dependencies]\nsecond = { package = "culprit-store-second", version = "1" }')
            with self.assertRaisesRegex(RuntimeError, r"(?s)2 direct concrete store.*culprit-store-first.*culprit-store-second"):
                BOUNDARIES.verify_ceilings(self.root)

    def checker_with_seventh_engine(self):
        # Load the checker exactly as CI would after an owner registers, without
        # modifying the checkout or overriding any derived lists or patterns.
        manifest = BOUNDARIES.ROOT / BOUNDARIES.ROSTER_PATH / "engines.toml"
        expanded = self.write("engines.toml", manifest.read_text())
        append_fixture_owner(expanded)
        read = Path.read_text

        def read_with_fixture(path, *args, **kwargs):
            return read(expanded if path == manifest else path, *args, **kwargs)

        checker = importlib.util.module_from_spec(SPEC)
        with patch.object(Path, "read_text", read_with_fixture):
            SPEC.loader.exec_module(checker)
        return checker

    def test_seventh_engine_cannot_escape_boundaries_by_spelling_its_tag_differently(self):
        checker = self.checker_with_seventh_engine()
        foundation = self.root / "crates/culprit-protocol"
        self.write("crates/culprit-protocol/src/lib.rs", (
            'const ID: &str = "fixture-seventh";\n'
            'use fixture_seventh::Source;\n'
            'type Native = FixtureSeventhPlanFacts;\n'
        ))
        rust = checker.RustSources(self.root)

        def sites(owner=None):
            return list(checker.foundation_engine_sites(self.root, foundation, rust, owner=owner))

        self.assertEqual(len(sites()), 3)
        self.assertEqual(len(sites("postgres")), 3)
        self.assertEqual(sites("fixture-seventh"), [])
        self.assertTrue(checker.ENGINE_FIELD.match("fixture_seventh_rows"))
        self.assertTrue(checker.ENGINE_FIELD.match("fixtureSeventhRows"))
        for path in ("fixture_seventh.rs", "fixture-seventh/items.rs", "registry/fixture_seventh/items.rs"):
            self.assertEqual(checker.engine_path_owner(Path(path)), "fixture-seventh")
        for fact in ("FixtureSeventhFact", "EngineFact::FixtureSeventh", "facts::fixture_seventh"):
            self.assertIsNotNone(checker.engine_fact_pattern("postgres").fullmatch(fact))
            self.assertIsNone(checker.engine_fact_pattern("fixture-seventh").fullmatch(fact))
        for spelling in ("fixture-seventh", "fixture_seventh", "FixtureSeventh",
                         "fixture-db", "fixture_db", "FixtureDb"):
            with self.subTest(spelling=spelling):
                self.assertIsNotNone(checker.NATIVE_ENGINE_OR_PRODUCT.fullmatch(spelling))

    def test_cli_must_forward_the_selected_roster_to_report_and_notification_outputs(self):
        for path, source in (
            ("output/disclosure.rs", "let roster = culprit_portable_roster::builtin_roster();"),
            ("notify_cmd.rs", "use culprit_portable_roster::{builtin_roster as default_owners};"),
            ("main.rs", "fn run() { let roster = builtin_roster(); }"),
            ("conn_cmd.rs", "fn report() { roster::builtin_subset(&[owner]); }"),
            ("output/views.rs", "use culprit_portable_roster::*;"),
            ("output/diff.rs", "fn main() { admit(culprit_portable_roster::builtin_roster()); }"),
        ):
            with self.subTest(path=path):
                file = self.write(f"crates/culprit-cli/src/{path}", source)
                with self.assertRaisesRegex(RuntimeError, "selected roster"):
                    BOUNDARIES.verify_cli_roster(self.root, BOUNDARIES.RustSources(self.root))
                file.unlink()

    def test_cli_scopes_builtin_choices_and_preserves_caller_selected_owners(self):
        self.write("crates/culprit-cli/src/main.rs", '''
            fn main() { entrypoint(culprit_portable_roster::builtin_roster()); }
            fn run(ws: &Workspace) { notify(ws.roster()); }
        ''')
        self.write("crates/culprit-cli/src/conn_cmd.rs", '''
            fn engine_choices() -> Choices { choices(culprit_portable_roster::builtin_roster()) }
        ''')
        self.write("crates/culprit-cli/src/output/views.rs", '''
            // builtin_subset() and builtin_roster() belong in tests.
            use culprit_portable_roster::BuiltinPlan;
            fn present() { let text = "builtin_roster()"; present_in(owner.roster()); }
            #[cfg(test)]
            fn fixture() { builtin_subset(&[owner]); }
        ''')
        BOUNDARIES.verify_cli_roster(self.root, BOUNDARIES.RustSources(self.root))

    def test_core_report_bindings_cannot_choose_an_engine_or_reconstruct_view_decisions(self):
        for module, call, reason in (
            ("finding.rs", "culprit_mssql::plan_replacement::recovery_problem(b, w, s)", "engine policy"),
            ("verification/state.rs", "use culprit_mysql_knowledge as native;", "engine policy"),
            ("analysis/summary.rs", "crate::facts::sqlite::label()", "engine policy"),
            ("verification.rs", "use culprit_model::reports::verification::VerifyStatus as Result;", "report decision"),
            ("helper.rs", "VerifiedFinding { id, status }", "report decision"),
            ("analysis/derived.rs", "PlanIndexUse { schema, table, index, query_id, ops }", "report decision"),
            ("finding.rs", 't!("model.absence.capability_missing")', "report wording"),
            ("verification.rs", 't!(concat!("model.", "verify.newly_reported"))', "report wording"),
        ):
            with self.subTest(module=module, call=call):
                source = self.write(f"crates/culprit-core/src/{module}", call)
                with self.assertRaisesRegex(RuntimeError, reason):
                    BOUNDARIES.verify_core_report_bindings(self.root, BOUNDARIES.RustSources(self.root))
                source.unlink()

    def test_core_can_bind_portable_verification_and_ask_the_selected_owner_for_evidence(self):
        self.write("crates/culprit-core/src/verification.rs", '''
            /// SQL Server measurement identity is supplied by the selected owner.
            fn bind() {
                let explanation = "VerifyStatus::Fixed";
                pair.verify(ids, evidence);
                native_spec_for_id(id).plan_recovery(baseline, snapshot);
            }
            #[cfg(test)]
            fn evidence_cases() { assert_eq!(verify(), VerifyStatus::Fixed); }
        ''')
        self.write("crates/culprit-core/src/engines/mssql.rs", '''
            fn owner() { culprit_mssql::plan_replacement::recovery_problem(b, w, s); }
        ''')
        BOUNDARIES.verify_core_report_bindings(self.root, BOUNDARIES.RustSources(self.root))

    def test_shared_analysis_gets_native_settings_and_labels_from_the_owner(self):
        for package in ("culprit-core/src/analysis", "culprit-checks/src", "culprit-check-kit/src"):
            shared = self.write(f"crates/{package}/bindings.rs", "")
            for expression, message in (
                ('snapshot.setting("long_query_time")', "native setting"),
                ('source /* batched */ .setting(\n    KEY\n)', "native setting"),
                ('Snapshot::setting(&source, r#"threshold"#)', "native setting"),
                ('message!("provider.mssql.source.query_store")', "provider message"),
                ('const NAME: &str = concat!("provider.", "mysql.source.log");', "provider message"),
                (r'render("provider.\x70ostgres.source.log")', "provider message"),
            ):
                with self.subTest(package=package, expression=expression), redirect_stdout(StringIO()):
                    shared.write_text(expression)
                    with self.assertRaisesRegex(RuntimeError, message):
                        BOUNDARIES.verify_semantic_boundaries(self.root)
            shared.unlink()

    def test_shared_replica_marker_and_owner_specific_terms_are_distinct(self):
        self.write("crates/culprit-core/src/analysis/history.rs", '''
            fn marker(snapshot: &Snapshot) {
                snapshot.setting(culprit_model::catalog::REPLICA_SETTING);
                // snapshot.setting("test");
                message!("provider.shared");
            }
            #[cfg(test)]
            fn test_input() { snapshot.setting("scope"); message!("provider.mysql.sample"); }
        ''')
        self.write("crates/culprit-core/src/analysis/mysql/history.rs", 'message!("provider.mysql.source.log");')
        with redirect_stdout(StringIO()):
            BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_manifest_owner_drives_directory_type_and_fact_rules(self):
        self.write("crates/culprit-checks/src/example/rule.rs", "type Native = ExampleFact;")
        with patch.object(BOUNDARIES, "ENGINE_DIRS", BOUNDARIES.ENGINE_DIRS | {"example"}), \
                patch.object(BOUNDARIES, "ENGINE_NAMES", BOUNDARIES.ENGINE_NAMES | {"Example"}), redirect_stdout(StringIO()):
            BOUNDARIES.verify_semantic_boundaries(self.root)
            self.write("crates/culprit-checks/src/shared.rs", "type Leaked = ExampleFact;")
            with self.assertRaisesRegex(RuntimeError, "engine-specific facts outside <engine>/"):
                BOUNDARIES.verify_semantic_boundaries(self.root)

    def test_report_lists_all_measurements_including_zero_and_later_rules_after_an_overrun(self):
        self.write("crates/culprit-workspace/src/shared.rs", 'x.check == "example"')
        output = StringIO()
        with patch.dict(BOUNDARIES.CHECK_ID_CEILINGS, {"culprit-workspace": (0, 0)}), \
                redirect_stdout(output), self.assertRaisesRegex(RuntimeError, "check-ID comparison"):
            BOUNDARIES.verify_ceilings(self.root, report=True)
        self.assertIn("culprit-workspace: 1 check-ID comparison", output.getvalue())
        self.assertIn("src/shared.rs:1", output.getvalue())
        self.assertIn("culprit-cli: 0 direct concrete store", output.getvalue())


class ProfileLiteralTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.src = self.root / "crates/culprit-model/src"
        self.write("lib.rs", "pub mod profile; pub mod products; pub mod engines; pub mod dialect; pub struct Snapshot;")
        self.write("dialect.rs", "pub mod grammar;")
        self.write("dialect/grammar.rs", "pub struct GrammarProfile; pub struct ReadSafetyProfile;")
        self.write("engines/mod.rs", "pub mod native; pub mod mssql;")
        self.write("profile.rs", """
            pub struct Profile { plan: &'static PlanProfile }
            pub struct PlanProfile { threshold: u16 }
            pub struct ConnectionProfile { read_safety: &'static crate::dialect::grammar::ReadSafetyProfile }
            pub struct CatalogProfile {}
            pub struct CapabilityProfile {}
            pub struct ReportingProfile {}
        """)
        self.write("products.rs", "pub struct ProductDescriptor { id: &'static str }")
        self.write("engines/native.rs", """
            pub trait NativeEngineSpec { fn read(&self) {} }
            pub fn native_spec() {}
        """)
        self.write("engines/mssql.rs", "pub mod portable;")
        self.write("engines/mssql/portable.rs", "")
        self.owner = """
            use crate::dialect::grammar::{GrammarProfile, ReadSafetyProfile};
            use crate::{profile::*, products::ProductDescriptor};
            static PRODUCTS: &[ProductDescriptor] = &[PRODUCT];
            const PRODUCT: ProductDescriptor = ProductDescriptor { id: "fixture" };
            static CONNECTION: ConnectionProfile = ConnectionProfile { read_safety: &READ_SAFETY };
            static PLAN: PlanProfile = PlanProfile { threshold: 1 };
            static GRAMMAR: GrammarProfile = GrammarProfile {};
            static CATALOG: CatalogProfile = CatalogProfile {};
            static CAPABILITIES: CapabilityProfile = CapabilityProfile {};
            static REPORTING: ReportingProfile = ReportingProfile {};
            static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {};
            static PROFILE: Profile = Profile {
                id: &ID, products: PRODUCTS, connection: &CONNECTION, plan: &PLAN, grammar: &GRAMMAR,
                catalog: &CATALOG, capabilities: &CAPABILITIES, reporting: &REPORTING,
            };
        """

    def write(self, relative, body):
        path = self.src / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path

    def check(self, rule):
        rust = BOUNDARIES.RustSources(self.root)
        modules = [module for path, _ in rust.under(self.src) for module in rust.modules[path]]
        names = BOUNDARIES.RustNames(modules, self.src.parent / "Cargo.toml")
        if rule is BOUNDARIES.verify_owner_statics:
            owner = next(module for module in modules if module.name == ("engines", "mssql", "portable"))
            BOUNDARIES.verify_owner_statics([owner], lambda module, spelling: names.resolve(module.name, BOUNDARIES.path_parts(spelling)))
        else:
            rule(self.root, rust, modules, names)

    def test_owner_products_resolve_beside_static_lifetime_callback(self):
        self.write("engines/mssql/portable.rs", self.owner + """
            fn product() -> &'static ProductDescriptor { &PRODUCT }
        """)
        self.check(BOUNDARIES.verify_owner_statics)

    def test_refuses_absolute_default_impl(self):
        self.write("engines/mssql/portable.rs", """
            use crate::profile::PlanProfile;
            impl ::core::default::Default for PlanProfile {
                fn default() -> Self { Self { threshold: 1 } }
            }
        """)
        with self.assertRaisesRegex(RuntimeError, "PlanProfile may not implement Default"):
            self.check(BOUNDARIES.verify_profile_literals)

    def test_refuses_function_local_type_alias_update(self):
        self.write("engines/mssql/portable.rs", """
            fn update(base: crate::profile::PlanProfile) {
                use crate::profile::PlanProfile as Imported;
                type Policy = Row;
                type Row = Imported;
                let _ = Policy { ..base };
            }
        """)
        with self.assertRaisesRegex(RuntimeError, "struct update on PlanProfile"):
            self.check(BOUNDARIES.verify_profile_literals)

    def test_requires_profile_outside_item_macro_arguments(self):
        declarations, profile = self.owner.split("static PROFILE:", 1)
        self.write("engines/mssql/portable.rs", declarations + """
            macro_rules! item { ($it:item) => { $it }; }
            item!(static PROFILE:
        """ + profile + ");")
        with self.assertRaisesRegex(RuntimeError, "expected one explicit typed PROFILE"):
            self.check(BOUNDARIES.verify_owner_statics)

    def test_refuses_direct_guarded_update(self):
        self.write("engines/mssql/portable.rs", "use crate::profile::PlanProfile; fn f() { PlanProfile { ..base } }")
        with self.assertRaisesRegex(RuntimeError, "struct update on PlanProfile"):
            self.check(BOUNDARIES.verify_profile_literals)

    def test_refuses_qualified_and_aliased_guarded_updates(self):
        for expression in ("crate::profile::PlanProfile", "Imported", "Alias"):
            with self.subTest(expression=expression):
                self.write("engines/mssql/portable.rs", f"""
                    use crate::profile::PlanProfile as Imported;
                    type Alias = Imported;
                    fn f() {{ {expression} {{ threshold: 1, ..base }} }}
                """)
                with self.assertRaisesRegex(RuntimeError, "struct update on PlanProfile"):
                    self.check(BOUNDARIES.verify_profile_literals)

    def test_refuses_a_guarded_literal_in_a_production_consumer(self):
        crate = self.root / "crates/culprit-consumer"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text('''[package]
name = "culprit-consumer"
[dependencies]
core_bridge = { package = "culprit-model", path = "../culprit-model" }
''')
        (crate / "src/lib.rs").write_text("""
            use core_bridge::profile::PlanProfile as Foreign;
            fn f() { Foreign { ..base } }
        """)
        rust = BOUNDARIES.RustSources(self.root)
        list(rust.under(self.root / "crates"))
        modules = [module for path, _ in rust.under(self.src) for module in rust.modules[path]]
        names = BOUNDARIES.RustNames(modules, self.src.parent / "Cargo.toml")
        with self.assertRaisesRegex(RuntimeError, r"culprit-consumer/src/lib.rs:.*struct update on PlanProfile"):
            BOUNDARIES.verify_profile_consumers(self.root, rust, modules, names)

    def test_refuses_a_guarded_literal_in_a_core_glob_consumer(self):
        for relative, body in {
            "culprit-core/Cargo.toml": '[package]\nname = "culprit-core"\n[dependencies]\nculprit-model = { path = "../culprit-model" }',
            "culprit-core/src/lib.rs": "pub use culprit_model::profile::*;",
            "culprit-consumer/Cargo.toml": '[package]\nname = "culprit-consumer"\n[dependencies]\ncore_bridge = { package = "culprit-core", path = "../culprit-core" }',
            "culprit-consumer/src/lib.rs": "use core_bridge::*; fn f() { PlanProfile { ..base } }",
        }.items():
            file = self.root / "crates" / relative
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(body)
        rust = BOUNDARIES.RustSources(self.root)
        list(rust.under(self.root / "crates"))
        modules, names = BOUNDARIES.profile_model_names(self.root, rust)
        with self.assertRaisesRegex(RuntimeError, r"culprit-consumer/src/lib.rs:.*struct update on PlanProfile"):
            BOUNDARIES.verify_profile_consumers(self.root, rust, modules, names)

    def test_refuses_nested_feature_gated_guarded_update(self):
        self.write("engines/mssql/portable.rs", """
            use crate::profile::{Profile, PlanProfile};
            #[cfg(feature = "native-profile")]
            fn f() { Profile { plan: &PlanProfile { threshold: 1, ..base } } }
        """)
        with self.assertRaisesRegex(RuntimeError, "struct update on PlanProfile"):
            self.check(BOUNDARIES.verify_profile_literals)

    def test_refuses_default_derive(self):
        self.write("profile.rs", '#[cfg_attr(feature = "native-profile", derive(Clone, Default))] pub struct Profile {}')
        with self.assertRaisesRegex(RuntimeError, "Profile may not derive Default"):
            self.check(BOUNDARIES.verify_profile_literals)

    def test_refuses_default_impl_through_alias(self):
        self.write("engines/mssql/portable.rs", """
            use core::default::Default as Fill;
            use crate::profile::PlanProfile as Policy;
            impl Fill for Policy { fn default() -> Self { unimplemented!() } }
        """)
        with self.assertRaisesRegex(RuntimeError, "PlanProfile may not implement Default"):
            self.check(BOUNDARIES.verify_profile_literals)

    def test_accepts_field_ranges_unguarded_updates_and_test_only_literals(self):
        self.write("engines/mssql/portable.rs", """
            use crate::profile::PlanProfile;
            struct Other { threshold: u16 }
            fn f() { PlanProfile { threshold: bounds[..end][0] }; Other { ..base }; }
            #[cfg(test)]
            fn test_fixture() { PlanProfile { ..base }; }
        """)
        self.check(BOUNDARIES.verify_profile_literals)

    def test_requires_explicit_typed_profile_and_product_rows(self):
        source = self.write("engines/mssql/portable.rs", self.owner)
        self.check(BOUNDARIES.verify_owner_statics)
        for replacement, diagnostic in (
            (self.owner.replace("= Profile {", "= make_profile! {"), "PROFILE must start with an explicit Profile literal"),
            (self.owner.replace("static PROFILE: Profile", "const PROFILE: Profile"), "explicit typed PROFILE"),
            (self.owner.replace("&[PRODUCT];", "&[make_product!()];"), "PRODUCT may not|PRODUCTS may not"),
            (self.owner.replace("read_safety: &READ_SAFETY", "read_safety: &another"), "CONNECTION.read_safety must reference"),
        ):
            with self.subTest(diagnostic=diagnostic):
                source.write_text(replacement)
                with self.assertRaisesRegex(RuntimeError, diagnostic):
                    self.check(BOUNDARIES.verify_owner_statics)




class PortableOwnerBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write("Cargo.toml", '[workspace.dependencies]\nserde = "1"\nserde_json = "1"')
        self.manifest = BOUNDARIES.BUILTIN_MANIFEST
        self.paths = BOUNDARIES.portable_package_manifests(self.manifest)
        for relative, expected in BOUNDARIES.ROSTER_GENERATOR["generated_files"](self.manifest).items():
            self.write(relative, expected.decode())
        relative = BOUNDARIES.ROSTER_PATH / "engines.toml"
        self.write(relative, (BOUNDARIES.ROOT / relative).read_text())
        model = self.paths["culprit-model"]
        self.write(model / "Cargo.toml", """[package]
name = "culprit-model"
[dependencies]
culprit-engine-owners-derive = { path = "engine-owners-derive" }
""")
        self.write(model / "src/lib.rs", "pub mod profile; pub mod products; pub mod plan_policy; pub mod dialect;")
        self.write(model / "src/dialect.rs", "pub mod grammar { pub struct GrammarProfile; pub struct ReadSafetyProfile; }")
        self.write(model / "src/profile.rs", """
            pub struct Profile; pub struct ConnectionProfile; pub struct PlanProfile; pub struct CatalogProfile;
            pub struct CapabilityProfile; pub struct ReportingProfile;
        """)
        self.write(model / "src/plan_policy.rs", "pub struct PlanPolicy;")
        self.write(model / "src/products.rs", "pub struct ProductDescriptor;")
        for package, direct in BOUNDARIES.portables_with_workspace_edges(self.manifest).items():
            if package in {"culprit-model", BOUNDARIES.ROSTER_PACKAGE}:
                continue
            path = self.paths[package]
            features = ", ".join(f'"{dependency}/native-profile"' for dependency in sorted(direct))
            deps = "".join(f'{name} = {{ path = "{self.root / self.paths[name]}", default-features = false }}\n'
                           for name in sorted(direct))
            self.write(path / "Cargo.toml", f'[package]\nname = "{package}"\n'
                       f'[features]\nnative-profile = [{features}]\n[dependencies]\n{deps}')
        self.owner = next(owner for owner in self.manifest.owners if owner.tag == "mysql")
        self.owner_src = Path(self.owner.path) / "src"
        self.write(self.owner_src / "lib.rs",
                   'mod profile; pub const ID: EngineId = EngineId::from_static("mysql");')
        self.profile = self.write(self.owner_src / "profile.rs", """
            use super::ID;
            use culprit_model::dialect::grammar::{GrammarProfile, ReadSafetyProfile};
            use culprit_model::{profile::*, products::ProductDescriptor, plan_policy::PlanPolicy};
            const MYSQL: ProductDescriptor = ProductDescriptor { id: "mysql" };
            static PRODUCTS: &[ProductDescriptor] = &[MYSQL, ProductDescriptor { id: "mariadb" }];
            static CONNECTION: ConnectionProfile = ConnectionProfile { read_safety: &READ_SAFETY };
            static PLAN: PlanProfile = PlanProfile {};
            static GRAMMAR: GrammarProfile = GrammarProfile {};
            static CATALOG: CatalogProfile = CatalogProfile {};
            static CAPABILITIES: CapabilityProfile = CapabilityProfile {};
            static REPORTING: ReportingProfile = ReportingProfile {};
            static READ_SAFETY: ReadSafetyProfile = ReadSafetyProfile {};
            pub static PROFILE: Profile = Profile {
                id: &ID, products: PRODUCTS, connection: &CONNECTION, plan: &PLAN,
                grammar: &GRAMMAR, catalog: &CATALOG, capabilities: &CAPABILITIES, reporting: &REPORTING,
            };
            pub static PLAN_POLICY: PlanPolicy = PlanPolicy {
                id: &ID, plan: &PLAN, grammar: &GRAMMAR, products: PRODUCTS,
            };
        """)

    def write(self, relative, body):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path

    def profile_boundary(self):
        rust = BOUNDARIES.RustSources(self.root)
        modules, names = BOUNDARIES.profile_model_names(self.root, rust)
        BOUNDARIES.verify_owner_profile(self.root, rust, self.owner, modules, names)

    def test_owner_identity_grammar_and_product_order_are_checked(self):
        self.profile_boundary()
        original = self.profile.read_text()
        for old, new, detail in (
            ('grammar: &GRAMMAR, catalog:', 'grammar: &OTHER, catalog:', r"PROFILE.grammar"),
            ('grammar: &GRAMMAR, products:', 'grammar: &OTHER, products:', r"PLAN_POLICY.grammar"),
            ('MYSQL, ProductDescriptor { id: "mariadb" }', 'ProductDescriptor { id: "mariadb" }, MYSQL', "ordered PRODUCTS"),
            ('products: PRODUCTS,\n            };', 'products: PROFILE.products,\n            };', "PLAN_POLICY.products"),
            ("static PLAN: PlanProfile = PlanProfile {};", "static PLAN: PlanProfile = PlanProfile { ..other };",
             "struct update on PlanProfile"),
        ):
            with self.subTest(detail=detail):
                self.assertIn(old, original)
                self.profile.write_text(original.replace(old, new))
                with self.assertRaisesRegex(RuntimeError, detail):
                    self.profile_boundary()
        self.profile.write_text(original)
        self.write(self.owner_src / "lib.rs",
                   'mod profile; pub const ID: EngineId = EngineId::from_static("sqlite");')
        with self.assertRaisesRegex(RuntimeError, "ID must declare engines.toml tag"):
            self.profile_boundary()

    def test_owner_identity_is_public_and_const(self):
        lib = self.owner_src / "lib.rs"
        original = (self.root / lib).read_text()
        for declaration in ("pub static ID", "const ID"):
            with self.subTest(declaration=declaration):
                self.write(lib, original.replace("pub const ID", declaration))
                with self.assertRaisesRegex(RuntimeError, "ID must declare engines.toml tag"):
                    self.profile_boundary()

    def test_registrations_reference_the_declared_owner_id(self):
        self.profile.write_text(self.profile.read_text().replace("use super::ID;", "use super::OTHER as ID;"))
        with self.assertRaisesRegex(RuntimeError, "PROFILE.id must reference the registered ID"):
            self.profile_boundary()

    def test_manifest_checks_generated_entries_and_unlisted_owner(self):
        BOUNDARIES.verify_portable_manifests(self.root, self.manifest)
        entries = self.root / BOUNDARIES.ROSTER_PATH / "src/entries.rs"
        original = entries.read_text()
        entries.write_text(original.replace("&owner_mysql::PROFILE", "&owner_sqlite::PROFILE"))
        with self.assertRaisesRegex(RuntimeError, "entries.rs does not match engines.toml"):
            BOUNDARIES.verify_portable_manifests(self.root, self.manifest)
        entries.write_text(original)
        self.write("crates/engines/seventh/portable/Cargo.toml", '[package]\nname = "culprit-seventh-portable"')
        with self.assertRaisesRegex(RuntimeError, "unlisted.*seventh"):
            BOUNDARIES.verify_portable_manifests(self.root, self.manifest)

    def test_manifest_rejects_target_build_edge_inherited_alias_and_default_features(self):
        manifest = self.root / self.owner.path / "Cargo.toml"
        original = manifest.read_text()
        workspace = self.root / "Cargo.toml"
        workspace.write_text(workspace.read_text() + '\nbridge = { package = "culprit-core", version = "1" }')
        for change, detail in (
            (original + '\n[target.\'cfg(unix)\'.build-dependencies]\nbridge.workspace = true', "forbidden dependency culprit-core"),
            (original + '\n[dev-dependencies]\nculprit-sqlite-portable = "1"', "forbidden dependency culprit-sqlite-portable"),
            (original.replace("default-features = false", "default-features = true"), "must disable default features"),
            (original.replace("culprit-model/native-profile", "culprit-model/locales"), "native-profile must forward"),
        ):
            with self.subTest(detail=detail):
                manifest.write_text(change)
                with self.assertRaisesRegex(RuntimeError, detail):
                    BOUNDARIES.verify_portable_manifests(self.root, self.manifest)

    def test_owner_graph_checks_all_targets_and_standalone_browser(self):
        family = BOUNDARIES.FAMILY_PACKAGE
        with patch.object(BOUNDARIES, "tree_output",
                          return_value=[family, "culprit-postgres-portable", "culprit-yugabyte-portable"]) as graph, \
                patch.object(BOUNDARIES, "verify") as verify:
            BOUNDARIES.verify_portable_owner_dependencies(self.root, self.manifest)
        verify.assert_any_call(self.owner.package, BOUNDARIES.ALL_FEATURES, BOUNDARIES.KNOWLEDGE_IO, target="all",
                               allowed_workspace={"culprit-model"})
        verify.assert_any_call(self.owner.package, "", BOUNDARIES.KNOWLEDGE_IO, target=BOUNDARIES.WASM_TARGET,
                               allowed_workspace={"culprit-model"})
        graph.assert_called_once_with(family, BOUNDARIES.ALL_FEATURES, "{p}", "all", incoming=True)
        with patch.object(BOUNDARIES, "tree_output", return_value=[family, "culprit-core"]), patch.object(BOUNDARIES, "verify"):
            with self.assertRaisesRegex(RuntimeError, "may depend on the family.*culprit-core"):
                BOUNDARIES.verify_portable_owner_dependencies(self.root, self.manifest)


class NativeSpecBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.src = self.root / "crates/culprit-core/src"
        self.write(self.src / "lib.rs", "pub mod engines; pub mod model;")
        self.write(self.src / "model/mod.rs", """
            pub enum Engine { First, Second }
            pub struct Snapshot;
            pub enum WaitMechanism { Waiting }
        """)
        self.portable = self.src / "engines/mod.rs"
        self.write(self.portable, "mod native; pub use native::{NativeEngineSpec, native_spec};")
        self.native = self.src / "engines/native.rs"
        self.write(self.native, """
            use super::Engine;
            pub enum Dashboard { Neutral }
            pub trait NativeEngineSpec {
                fn read(&self) -> bool { true }
                fn dashboard(&self) -> Dashboard { Dashboard::Neutral }
                fn wait_mechanism(&self) -> Option<crate::model::WaitMechanism> { None }
            }
            pub fn native_spec(engine: Engine) -> &'static dyn NativeEngineSpec {
                match engine {
                    Engine::First => &super::first::First,
                    Engine::Second => &super::second::Second,
                }
            }
        """)

    @staticmethod
    def write(path, body):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)

    def replace_in(self, path, old, new):
        source = path.read_text()
        self.assertIn(old, source)
        path.write_text(source.replace(old, new))

    def reject(self, message):
        with self.assertRaisesRegex(RuntimeError, message):
            BOUNDARIES.verify_native_spec_boundary(self.root)

    def test_only_core_exports_the_native_selector(self):
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.replace_in(self.native, "pub fn native_spec", "fn native_spec")
        self.reject("expected a single native_spec selector")

    def test_native_registration_accepts_selectors_and_separate_policies(self):
        self.replace_in(self.native, "pub trait NativeEngineSpec {", """
            pub trait Redaction { fn redact(&self, snapshot: &mut Snapshot); }
            pub trait NativeEngineSpec: Send + Sync {
                fn redaction(&self,) -> &dyn Redaction;
        """)
        self.portable.write_text(self.portable.read_text() + """
            mod first {
                use super::NativeEngineSpec;
                impl NativeEngineSpec for First {}
            }
        """)
        self.write(self.src / "lib.rs", """
            pub mod engines;
            pub use engines::NativeEngineSpec;
            mod sharing {
                struct Share<'a> { policy: &'a dyn crate::engines::native::Redaction }
                fn run(owner: Engine) { let policy = crate::engines::native_spec(owner).redaction(); }
                #[cfg(test)] fn fixture(spec: &dyn crate::NativeEngineSpec) {}
            }
        """)
        BOUNDARIES.verify_native_spec_boundary(self.root)

    def test_native_registration_cannot_take_feature_inputs_or_run_actions(self):
        original = self.native.read_text()
        for signature in (
            "fn redact(&self, snapshot: &mut Snapshot) -> bool;",
            "fn redact<T>(&self) -> T;",
            "fn redact(&mut self) -> bool { true }",
            "fn redact(&self);",
            "fn redact(&self) -> () {}",
        ):
            with self.subTest(signature=signature):
                self.native.write_text(original.replace("fn read(&self) -> bool { true }", signature))
                self.reject("NativeEngineSpec::redact must select a policy")

    def test_native_registration_cannot_inherit_or_hide_operations(self):
        self.replace_in(self.native, "trait NativeEngineSpec", "trait NativeEngineSpec: Send + Sync + Redaction")
        self.reject("without inherited capabilities")
        self.replace_in(self.native, ": Send + Sync + Redaction {", "{ declare_operations!();")
        self.reject("declare NativeEngineSpec selectors explicitly")

    def test_native_helpers_stay_on_the_individual_policy(self):
        self.native.write_text(self.native.read_text() + """
            pub trait Redaction {}
            impl dyn Redaction { fn redact(&self, snapshot: &mut Snapshot) {} }
            use self::NativeEngineSpec as Everything;
        """)
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.replace_in(self.native, "impl dyn Redaction", "impl dyn Everything")
        self.reject("put inherent operations on the selected policy")

    def test_native_consumers_cannot_keep_or_forward_the_whole_registration(self):
        self.write(self.src / "lib.rs", "pub mod engines; pub use engines::NativeEngineSpec as Everything; mod sharing;")
        for consumer in (
            "struct Share { spec: &'static dyn crate::engines::NativeEngineSpec }",
            "fn share(spec: &dyn crate::Everything) {}",
            "fn share<T: Send + crate::Everything>(spec: &T) {}",
            "use crate::Everything as Policy; fn share(spec: &dyn Policy) {}",
            "mod inner { fn share(spec: &impl crate::Everything) {} }",
        ):
            with self.subTest(consumer=consumer):
                self.write(self.src / "sharing.rs", consumer)
                self.reject("sharing.rs:1 depend on a selected policy")

    def test_native_engine_adapters_may_implement_but_cannot_store_the_registration(self):
        self.portable.write_text(self.portable.read_text() + """
            mod first {
                use super::NativeEngineSpec as Policy;
                impl Policy for First {}
                struct Cache<'a> { spec: &'a dyn Policy }
            }
        """)
        self.reject("depend on a selected policy")

    def test_workspace_selects_policies_without_importing_the_registration(self):
        other = self.root / "crates/culprit-workspace/src/lib.rs"
        self.write(other, """
            // NativeEngineSpec appears only in documentation.
            fn scan(owner: Engine) { let policy = culprit_core::native_spec(owner).scan(); }
            #[cfg(test)] fn fixture(spec: &dyn culprit_core::NativeEngineSpec) {}
        """)
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.write(other, "use culprit_core::NativeEngineSpec as Whole; fn share(spec: &dyn Whole) {}")
        self.reject("culprit-workspace/src/lib.rs:1 depend on a selected policy")

    def test_only_core_may_define_the_native_selector(self):
        other = self.root / "crates/culprit-other/src/lib.rs"
        self.write(other, "fn native_spec(engine: Engine) {}")
        with self.assertRaisesRegex(RuntimeError, "expected a single native_spec selector"):
            BOUNDARIES.verify_native_spec_boundary(self.root)

    def test_native_selector_allows_only_the_adjacent_id_dispatch(self):
        self.replace_in(
            self.native,
            "match engine {",
            "let id = engine.id(); native_spec_for_id(&id) } "
            "pub(crate) fn native_spec_for_id(id: &culprit_model::EngineId) -> &'static dyn NativeEngineSpec { "
            "match id {",
        )
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.replace_in(self.native, "let id = engine.id();", "let id = db();")
        self.reject("native_spec must forward the admitted ID")

    def test_native_selector_forwards_only_the_supplied_owner_regardless_of_local_names(self):
        self.replace_in(self.native, "native_spec(engine:", "native_spec(admitted:")
        self.replace_in(
            self.native, "match engine {",
            "let key = admitted.id(); native_spec_for_id(&key) } "
            "pub(crate) fn native_spec_for_id(tag: &culprit_model::EngineId) -> &'static dyn NativeEngineSpec { "
            "match tag {",
        )
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.replace_in(self.native, "let key = admitted.id(); native_spec_for_id(&key)", "native_spec_for_id(&admitted.id())")
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.replace_in(self.native, "admitted.id()", "Engine::First.id()")
        self.reject("native_spec must forward the admitted ID")

    def test_native_selector_rejects_second_selector_under_another_name(self):
        self.portable.write_text(self.portable.read_text() + """
            use native::NativeEngineSpec as Native;
            fn another_native_spec() -> &'static dyn Native { native_spec(Engine::First) }
        """)
        self.reject("only native_spec may return a native spec trait object.*another_native_spec")

    def test_native_selector_refuses_type_alias_to_native_trait_object(self):
        self.portable.write_text(self.portable.read_text() + """
            type Native = dyn NativeEngineSpec;
            fn another_native_spec() -> &'static Native { native_spec(Engine::First) }
        """)
        self.reject(r"only native_spec may return a native spec trait object \(type alias\)")

    def test_native_selector_refuses_trait_object_after_fixed_size_array(self):
        self.native.write_text(self.native.read_text() + """
            fn another_native_spec(_engine: Engine) -> ([u8; 16], bool) {
                ([0; 16], true)
            }
        """)
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.replace_in(self.native, "([u8; 16], bool)", "([u8; 16], &'static dyn NativeEngineSpec)")
        self.replace_in(self.native, "([0; 16], true)", "([0; 16], native_spec(_engine))")
        self.reject(r"only native_spec may return a native spec trait object \(another_native_spec\)")

    def test_native_selector_refuses_alias_of_compound_trait_object_result(self):
        self.native.write_text(self.native.read_text() + """
            type Selection = ([u8; 16], bool);
            fn another_native_spec(_engine: Engine) -> Selection {
                ([0; 16], true)
            }
        """)
        BOUNDARIES.verify_native_spec_boundary(self.root)
        self.replace_in(self.native, "([u8; 16], bool)", "([u8; 16], &'static dyn NativeEngineSpec)")
        self.replace_in(self.native, "([0; 16], true)", "([0; 16], native_spec(_engine))")
        self.reject(r"only native_spec may return a native spec trait object \(type alias\)")

    def test_native_selector_refuses_opaque_type_macro(self):
        self.native.write_text(self.native.read_text() + """
            macro_rules! result { () => { &'static dyn NativeEngineSpec } }
            fn second(engine: Engine) -> result!{} { native_spec(engine) }
        """)
        self.reject(r"cannot scan Rust type reliably")

    def test_native_result_ratchet_accepts_engine_neutral_variant(self):
        with patch.object(BOUNDARIES, "SPEC_VARIANT_CEILING", 0):
            BOUNDARIES.verify_ceilings(self.root)

    def test_native_result_ratchet_counts_native_only_variant(self):
        self.replace_in(self.native, "Dashboard { Neutral }", "Dashboard { Neutral, ClickHouseSystemTables }")
        with patch.object(BOUNDARIES, "SPEC_VARIANT_CEILING", 0):
            with self.assertRaisesRegex(RuntimeError, r"(?s)1 engine-named spec result variant.*Dashboard::ClickHouseSystemTables"):
                BOUNDARIES.verify_ceilings(self.root)


class SecretBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.crate = self.root / "crates/culprit-core"
        self.src = self.crate / "src"
        self.src.mkdir(parents=True)
        model = self.root / "crates/culprit-model"
        (model / "src").mkdir(parents=True)
        (model / "Cargo.toml").write_text('[package]\nname="culprit-model"\nversion="0.1.0"\n[dependencies]\nzeroize="1"\n')
        (model / "src/lib.rs").write_text('mod secret; pub use secret::Secret;')
        self.secret = model / "src/secret.rs"
        self.secret.write_text('use zeroize::{Zeroize, Zeroizing}; pub struct Secret<T: Zeroize = String>(Zeroizing<T>);')
        (self.crate / "Cargo.toml").write_text('[package]\nname="culprit-core"\nversion="0.1.0"\n[dependencies]\nserde="1"\nzeroize="1"\nculprit-model={path="../culprit-model"}\n')
        (self.src / "lib.rs").write_text('pub use culprit_model::Secret; #[path="wire.rs"] mod holder;')
        self.wire = self.src / "wire.rs"
        protocol = self.root / "crates/culprit-protocol"
        (protocol / "src").mkdir(parents=True)
        (protocol / "Cargo.toml").write_text(
            '[package]\nname="culprit-protocol"\nversion="0.1.0"\n'
            '[dependencies]\nculprit-model={path="../culprit-model"}\n')
        (protocol / "src/lib.rs").write_text(
            "pub trait CaptureSource<D> {} use culprit_model::Secret; pub struct ConnectionSpec { password: Option<Secret>, token: Option<Secret> }")
        engine = self.root / "crates/culprit-workspace"
        (engine / "src").mkdir(parents=True)
        (engine / "Cargo.toml").write_text('[package]\nname="culprit-workspace"\nversion="0.1.0"\n[dependencies]\nculprit-core={path="../culprit-core"}\n')
        (engine / "src/lib.rs").write_text("struct NewConnection { input: culprit_core::Secret, password: Option<culprit_core::Secret> }")

        for crate, owner, field in [
            ("culprit-pgwire-host", "Connector", "config: tokio_postgres::Config"),
            ("culprit-mssql-provider", "Pool", "config: tiberius::Config"),
            ("culprit-mysql-provider", "Connector", "base: mysql_async::OptsBuilder"),
        ]:
            directory = self.root / "crates" / crate
            (directory / "src").mkdir(parents=True)
            (directory / "Cargo.toml").write_text(f'[package]\nname="{crate}"\nversion="0.1.0"\n'
                                                     f'[dependencies]\n{field.split(": ")[1].split("::")[0]}="1"\n')
            (directory / "src/lib.rs").write_text(f"struct {owner} {{ {field} }}")

    def test_retained_native_driver_configuration_is_a_secret_holder(self):
        self.wire.write_text("")
        source = self.root / "crates/culprit-pgwire-host/src/lib.rs"
        source.write_text("#[derive(Debug)] " + source.read_text())
        with self.assertRaisesRegex(RuntimeError, "Connector derives Debug"):
            self.verify()
        source.write_text("struct Connector { config: Other }")
        with self.assertRaisesRegex(RuntimeError, "culprit-pgwire-host::Connector: missing production driver configuration"):
            self.verify()

    def verify(self):
        return BOUNDARIES.verify_secret_holders(self.root, BOUNDARIES.RustSources(self.root, strict=True))

    def test_derives_and_manual_impls_are_rejected_on_credential_fields(self):
        for body, reason in [
            ('#[derive(Debug)] struct Draft { password: Option<crate::Secret> }', "Draft derives Debug"),
            ('#[derive(serde::Serialize)] struct Draft(#[serde(skip)] crate::Secret);', "Draft derives Serialize"),
            ('use crate::Secret as Key; enum Draft { Header { value: Key } }'
             ' impl ::std :: fmt :: Display for Draft {}', "Draft implements Display"),
            ('use serde::Serialize as Wire; #[derive(Wire)] struct Draft(crate::Secret);', "Draft derives Serialize"),
            ('pub struct Draft(crate::Secret); mod output { impl serde::Serialize for super::Draft {} }',
             "Draft implements Serialize"),
        ]:
            with self.subTest(body=body):
                self.wire.write_text(body)
                with self.assertRaisesRegex(RuntimeError, reason):
                    self.verify()

    def test_trailing_comma_in_grouped_import_cannot_hide_a_secret_behind_a_module_alias(self):
        self.wire.write_text("""
            mod resources {
                pub struct Label;
                pub mod pool { pub struct Context; }
                pub mod history { pub mod pool { pub struct Context(pub crate::Secret); } }
            }
            mod consumer {
                use super::resources::history::{self as resources};
                use super::resources::{Label,};
                #[derive(Debug)]
                struct Draft(resources::pool::Context);
            }
        """)
        with self.assertRaisesRegex(RuntimeError, "Draft derives Debug"):
            self.verify()

    def test_nested_holders_cannot_format_or_serialize(self):
        for body, reason in [
            ('struct Inner(crate::Secret); struct Outer(Inner); impl std::fmt::Debug for Outer {'
             ' fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result { out.write_str("label") } }',
             "Outer implements Debug"),
            ('struct Inner(crate::Secret); #[derive(serde::Serialize)] struct Outer { #[serde(skip)] value: Inner }',
             "Outer derives Serialize"),
            ('struct Inner(crate::Secret); #[derive(Display)] #[display("constant")] enum Outer { Data(Inner) }',
             "Outer derives Display"),
            ('type Slot = ([u8; 16], crate::Secret); union Outer { value: std::mem::ManuallyDrop<Slot> }'
             ' impl std::fmt::Display for Outer {}', "Outer implements Display"),
            ('pub struct Inner(crate::Secret); mod nested { use super::Inner as Imported; type Slot = Option<Imported>;'
             ' struct Layer { value: Slot } #[derive(Debug)] struct Outer(Vec<Layer>); }', "Outer derives Debug"),
        ]:
            with self.subTest(body=body):
                self.wire.write_text(body)
                with self.assertRaisesRegex(RuntimeError, reason):
                    self.verify()

    def test_cross_crate_reexports_and_example_targets_have_distinct_owners(self):
        self.wire.write_text("pub struct Inner(crate::Secret);")
        with (self.src / "lib.rs").open("a") as source:
            source.write(" pub use holder::Inner as Exported;")
        examples = self.root / "crates/culprit-workspace/examples"
        examples.mkdir()
        (examples / "first.rs").write_text("use culprit_core::Exported as Imported; struct Local(Imported);")
        other = examples / "other.rs"
        other.write_text("#[derive(Debug)] struct Local(u8);")
        self.verify()
        other.write_text("use culprit_core::*; struct Layer(Exported); #[derive(Debug)] struct Local(Layer);")
        with self.assertRaisesRegex(RuntimeError, "other.rs: secret holder Local derives Debug"):
            self.verify()

    def test_credential_names_require_the_actual_secret_slot(self):
        from boundary_secrets import CREDENTIAL_FIELDS
        for field in sorted(CREDENTIAL_FIELDS):
            for value in ("String", "Vec<u8>", "(crate::Secret, String)", "Other"):
                with self.subTest(field=field, value=value):
                    self.wire.write_text(f"enum Other {{ Stored {{ {field}: {value} }} }}")
                    with self.assertRaisesRegex(RuntimeError, f"Other.{field} requires Secret"):
                        self.verify()

    def test_zeroizing_buffers_can_be_local_but_cannot_be_retained(self):
        self.wire.write_text("fn scratch() { let bytes = zeroize::Zeroizing::new(Vec::new()); }")
        self.verify()
        for field in ("zeroize::Zeroizing<String>", "Option<Bytes>"):
            self.wire.write_text(f"type Bytes = zeroize::Zeroizing<Vec<u8>>; struct Second({field});")
            with self.assertRaisesRegex(RuntimeError, "Second.*retains Zeroizing"):
                self.verify()

        self.wire.write_text("type Bytes = zeroize::Zeroizing<String>; "
                             "fn store() { static CACHE: std::sync::OnceLock<Bytes> = std::sync::OnceLock::new(); }")
        with self.assertRaisesRegex(RuntimeError, "static CACHE retains Zeroizing"):
            self.verify()

    def test_credential_slot_may_use_a_resolved_alias_and_the_wrapper_is_unique(self):
        self.wire.write_text("type Text = crate::Secret; type Password = Option<Text>; struct Input { password: Password }")
        self.verify()
        with (self.crate / "Cargo.toml").open("a") as manifest:
            manifest.write('wipe={package="zeroize",version="1"}\n')
        self.wire.write_text("use wipe::Zeroizing as Buffer; type Bytes = Buffer<String>; struct Copy(Bytes);")
        with self.assertRaisesRegex(RuntimeError, "Copy.*retains Zeroizing"):
            self.verify()

    def test_function_pointer_parameter_names_do_not_hide_their_types(self):
        self.wire.write_text(
            "type Explain = fn(query_count: usize, query: &str, _: crate::Secret, crate::Secret) -> String;"
            "#[derive(Debug)] struct Signature(Explain);"
        )
        self.verify()
        self.wire.write_text("type Explain = fn(row: Option<crate::Missing>) -> String;")
        with self.assertRaisesRegex(RuntimeError, r"unresolved Rust type .*Missing"):
            self.verify()

    def test_function_and_phantom_fields_only_mention_credential_types(self):
        self.wire.write_text("#[derive(Debug)] struct Signature { f: fn() -> crate::Secret, "
                             "marker: std::marker::PhantomData<fn() -> Vec<crate::Secret>> }")
        self.verify()
        self.wire.write_text("struct Inner(crate::Secret); #[derive(Debug)] "
                             "struct Owner(fn() -> Vec<u8>, Option<Inner>);")
        with self.assertRaisesRegex(RuntimeError, "Owner derives Debug"):
            self.verify()

    def test_standalone_wiping_drop_cannot_create_a_second_owner(self):
        for body in ("#[derive(zeroize::ZeroizeOnDrop)] struct Second(String);",
                     "struct Second(String); impl Drop for Second { fn drop(&mut self) { self.0.zeroize(); } }"):
            with self.subTest(body=body):
                self.wire.write_text(body)
                with self.assertRaisesRegex(RuntimeError, "Second declares a second zeroizing owner"):
                    self.verify()

    def test_stored_defaults_and_concrete_formatter_targets_are_holders(self):
        for body in [
            "struct Holder<T = crate::Secret>(T); impl std::fmt::Debug for Holder {}",
            "struct Holder<T>(T); struct Outer(Holder<crate::Secret>); impl std::fmt::Debug for Holder<crate::Secret> {}",
            "struct Holder<T>(T); impl std::fmt::Debug for Holder<crate::Secret> {}",
            "type Id<X> = X; struct Holder<T, U>(T, U); struct Consumer(Holder<crate::Secret, u8>);"
            " impl<T> std::fmt::Display for Holder<Id<T>, u8> {}",
            "type Slot<T = crate::Secret> = Option<T>; #[derive(serde::Serialize)] struct Holder(#[serde(skip)] Slot);",
            "struct Pair<A, B = A>(B, std::marker::PhantomData<A>); #[derive(Debug)] struct Holder(Pair<crate::Secret>);",
        ]:
            with self.subTest(body=body):
                self.wire.write_text(body)
                with self.assertRaisesRegex(RuntimeError, r"wire.rs: secret holder Holder (implements|derives)"):
                    self.verify()

    def test_generic_aliases_and_nonstoring_specializations_remain_distinct(self):
        self.wire.write_text("type Slot<T> = Option<T>; struct Input { password: Slot<crate::Secret> }"
                             "struct Marker<T = crate::Secret>(std::marker::PhantomData<T>);"
                             "#[derive(Debug)] struct Empty(Marker<crate::Secret>);"
                             "struct Callback<T>(fn() -> T); #[derive(Debug)] struct Factory(Callback<crate::Secret>);"
                             "struct Holder<T = crate::Secret>(T); impl std::fmt::Debug for Holder<u8> {}"
                             "#[derive(Debug)] struct Public(Holder<u8>);")
        self.verify()

    def test_unknown_field_default_argument_and_impl_target_name_the_type_and_file(self):
        for body in ["struct Outer(Missing);", "struct Outer<T = Missing>(T);",
                     "struct Hold<T>(T); struct Outer(Hold<Missing>);",
                     "trait Layout<A> {} struct Outer<T: Layout<Missing>>(T);",
                     "struct Hold<T>(T); impl std::fmt::Debug for Hold<Missing> {}",
                     "struct Outer(crate::holder::Missing);", "struct Outer(unknown_crate::Missing);"]:
            with self.subTest(body=body):
                self.wire.write_text(body)
                with self.assertRaisesRegex(RuntimeError, r"wire.rs: unresolved Rust type .*Missing"):
                    self.verify()

    def test_associated_field_follows_the_concrete_stored_parameter(self):
        declarations = ("trait Layout { type Item; } struct Public; struct Private;"
                        " impl Layout for Public { type Item = u8; }"
                        " impl Layout for Private { type Item = crate::Secret; }"
                        " struct Owner<D: Layout>(D::Item);")
        self.wire.write_text(declarations + "impl std::fmt::Debug for Owner<Public> {}")
        self.verify()
        self.wire.write_text(declarations + "impl std::fmt::Debug for Owner<Private> {}")
        with self.assertRaisesRegex(RuntimeError, r"wire.rs: secret holder Owner implements Debug"):
            self.verify()

    def test_associated_bounds_preserve_the_projection_and_do_not_displace_generic_arguments(self):
        declarations = """
            trait Record {}
            trait Layout { type Source; }
            struct Public;
            struct Private;
            impl Record for u8 {}
            impl Record for crate::Secret {}
            impl Layout for Public { type Source = u8; }
            impl Layout for Private { type Source = crate::Secret; }
            struct Receipt<D: Layout<Source: Record + Send>>(D::Source);
        """
        self.wire.write_text(declarations + "impl std::fmt::Debug for Receipt<Public> {}")
        self.verify()
        self.wire.write_text(declarations + "impl std::fmt::Debug for Receipt<Private> {}")
        with self.assertRaisesRegex(RuntimeError, r"wire.rs: secret holder Receipt implements Debug"):
            self.verify()

    def test_associated_bounds_check_every_trait_including_nested_constraints(self):
        for bound in ["Missing", "Send + Missing", "Record<Inner: Send + Missing>"]:
            with self.subTest(bound=bound):
                self.wire.write_text(
                    "trait Layout { type Source; } trait Record { type Inner; }"
                    f"struct Receipt<D: Layout<Source: {bound}>>(D::Source);"
                )
                with self.assertRaisesRegex(RuntimeError, r"wire.rs: unresolved Rust type .*Missing"):
                    self.verify()

    def test_inherited_associated_fields_follow_the_declaring_trait_once(self):
        declarations = """
            trait Export { type Source; }
            trait Left: Export {}
            trait Right: Export {}
            trait Record: Left + Right {}
            struct Data;
            struct Private;
            impl Export for Data { type Source = u8; }
            impl Export for Private { type Source = crate::Secret; }
            impl Left for Data {}
            impl Left for Private {}
            impl Right for Data {}
            impl Right for Private {}
            impl Record for Data {}
            impl Record for Private {}
            struct Receipt<D: Record<Source: Send>>(D::Source);
        """
        self.wire.write_text(declarations + "impl std::fmt::Debug for Receipt<Data> {}")
        self.verify()
        self.wire.write_text(declarations + "impl std::fmt::Debug for Receipt<Private> {}")
        with self.assertRaisesRegex(RuntimeError, r"wire.rs: secret holder Receipt implements Debug"):
            self.verify()

    def test_ambiguous_inherited_fields_fail_at_the_field_declaration(self):
        self.wire.write_text("""
            trait Export { type Source; }
            trait Native { type Source; }
            trait Record: Export + Native {}
            struct Receipt<D: Record>(D::Source);
        """)
        with self.assertRaisesRegex(RuntimeError, r"wire.rs: unresolved associated type D::Source"):
            self.verify()

    def test_nested_associated_fields_follow_the_specific_source_and_its_dataset(self):
        declarations = """
            trait Layout { type Source; }
            trait Snapshot { type Dataset; }
            struct Public;
            struct Private;
            struct PublicSource;
            struct PrivateSource;
            impl Layout for Public { type Source = PublicSource; }
            impl Layout for Private { type Source = PrivateSource; }
            impl Snapshot for PublicSource { type Dataset = u8; }
            impl Snapshot for PrivateSource { type Dataset = crate::Secret; }
            struct Receipt<D: Layout<Source: Snapshot>> {
                value: <D::Source as Snapshot>::Dataset,
            }
        """
        self.wire.write_text(declarations + "impl std::fmt::Debug for Receipt<Public> {}")
        self.verify()
        self.wire.write_text(declarations + "impl std::fmt::Debug for Receipt<Private> {}")
        with self.assertRaisesRegex(RuntimeError, r"wire.rs: secret holder Receipt implements Debug"):
            self.verify()
        self.wire.write_text(declarations + "struct Other; struct Missing;"
                             "impl Layout for Other { type Source = Missing; } struct Rejected(Receipt<Other>);")
        with self.assertRaisesRegex(RuntimeError, "unresolved associated type"):
            self.verify()

    def recursive_session(self, declarations):
        self.wire.write_text("""
            trait Session {}
            struct Native(crate::Secret);
            impl Session for Native {}
            struct Reader<R>(R);
            impl<R: Session> Session for Reader<R> {}
            struct Batch<'a, R: Session> { owner: &'a mut Reader<R> }
        """ + declarations)
        return self.verify()

    def test_recursive_session_bounds_keep_the_concrete_reader_and_borrow(self):
        from boundary_secret_types import Type
        holders = self.recursive_session("""
            struct Public;
            impl Session for Public {}
            impl std::fmt::Debug for Batch<'_, Reader<Reader<Public>>> {}
            #[derive(Debug)] struct Marker<S: Session>(std::marker::PhantomData<S>);
        """)
        root = (self.src / "lib.rs", "holder")
        native = Type((*root, "Native"))
        reader = Type((*root, "Reader"), (native,))
        self.assertIn(reader, holders)
        self.assertIn(Type((*root, "Batch"), (native,)), holders)
        self.assertIn(Type((*root, "Batch"), (reader,)), holders)

    def test_recursive_inference_preserves_nested_specializations_and_witnesses(self):
        for body, reason in [
            ("impl<R: Session> std::fmt::Display for Reader<R> {}", "Reader implements Display"),
            ("type Layer<R> = Reader<Reader<Reader<R>>>;"
             " impl<R: Session> serde::Serialize for Batch<'_, Layer<R>> {}", "Batch implements Serialize"),
            ("trait Issued {} impl<R: Session> Issued for Reader<Reader<Reader<R>>> {}"
             " #[derive(Debug)] struct Published<R: Issued>(R);", "Published derives Debug"),
            ("struct Bridge<R>(R); impl<R: Session> Session for Bridge<R> {}"
             " struct Lease<R: Session>(Bridge<Reader<R>>);"
             " impl<R: Session> std::fmt::Debug for Batch<'_, Reader<Bridge<Reader<R>>>> {}", "Batch implements Debug"),
            ("struct Pair<A,B>(A,B); struct Receipt<R: Session>(Pair<R, Reader<Reader<Native>>>);"
             " impl<T> std::fmt::Display for Pair<Reader<Reader<T>>, T> {}", "Pair implements Display"),
        ]:
            with self.subTest(body=body):
                with self.assertRaisesRegex(RuntimeError, reason):
                    self.recursive_session(body)

    def test_a_real_expanding_storage_field_still_fails_closed(self):
        self.wire.write_text("struct Expanding<T>(Box<Expanding<Vec<T>>>);")
        with self.assertRaisesRegex(RuntimeError, r"cannot resolve nested type arguments of Expanding"):
            self.verify()

    def test_native_readers_and_frozen_source_hold_the_resolved_session(self):
        from boundary_secret_types import Type, variable
        root = BOUNDARIES.ROOT
        holders = BOUNDARIES.verify_secret_holders(root, BOUNDARIES.RustSources(root, strict=True))
        session = Type((root / "crates/culprit-pgwire-host/src/lib.rs", "read", "ReadSession"))
        reader = Type((root / "crates/engines/postgres/provider/src/lib.rs", "jobs", "JobReader"), (session,))
        adapter = (root / "crates/culprit-read/src/lib.rs", "frozen")
        mapped = Type((*adapter, "MappedReader"), (variable("D"), variable("F"), variable("W")))
        self.assertIn(reader, holders)
        self.assertIn(mapped, holders)
        self.assertIn(Type((*adapter, "FrozenSource"), (variable("D"),)), holders)

        engine = root / "crates/engines/mssql"
        session = Type((engine / "provider/src/lib.rs", "read", "ReadSession"))
        query_store = (engine / "knowledge/src/lib.rs", "query_store", "reads", "reader")
        self.assertIn(Type((*query_store, "Reader"), (session,)), holders)
        self.assertIn(Type((*query_store, "batch", "PopulationBatch"), (session,)), holders)

    def test_erased_native_capture_handles_reject_formatting(self):
        self.wire.write_text("")
        read = self.root / "crates/culprit-read"
        (read / "src").mkdir(parents=True)
        (read / "Cargo.toml").write_text('[package]\nname="culprit-read"\nversion="0.1.0"\n')
        source = read / "src/lib.rs"
        interfaces = "pub trait NativeFrozenCapture {} pub trait NativePagedCapture {} pub trait ObservationReader<D> {}"
        for interface in ("NativeFrozenCapture", "NativePagedCapture", "ObservationReader<()>"):
            with self.subTest(interface=interface):
                source.write_text(f"{interfaces} struct Session(Box<dyn {interface}>); impl std::fmt::Debug for Session {{}}")
                with self.assertRaisesRegex(RuntimeError, r"secret holder Session implements Debug"):
                    self.verify()

    def test_erased_session_rejects_formatting_after_controller_binding(self):
        self.wire.write_text("")
        protocol = self.root / "crates/culprit-protocol/src/lib.rs"
        with protocol.open("a") as source:
            source.write(" type Session = dyn CaptureSource<()>; struct Owned(Box<Session>); impl std::fmt::Debug for Owned {}")
        with self.assertRaisesRegex(RuntimeError, r"secret holder Owned implements Debug"):
            self.verify()

    def test_native_example_connection_input_requires_protection(self):
        self.wire.write_text("")
        examples = self.crate / "examples"
        examples.mkdir()
        source = examples / "connection.rs"
        source.write_text('fn main() { let url = std::env::var("CULPRIT_PG_URL").unwrap(); }')
        with self.assertRaisesRegex(RuntimeError, "connection.rs: native connection environment input"):
            self.verify()
        source.write_text('fn main() { let url = std::env::var("CULPRIT_PG_URL").map(culprit_core::Secret::from).unwrap(); }')
        self.verify()
        source.write_text('use culprit_core::Secret as Key; fn main() { let url = Key::new(std::env::var("CULPRIT_PG_URL")?); }')
        self.verify()
        source.write_text('struct Secret; fn main() { let url = std::env::var("CULPRIT_PG_URL").map(Secret::from); }')
        with self.assertRaisesRegex(RuntimeError, "connection.rs: native connection environment input"):
            self.verify()

    def test_unreachable_and_test_only_impls_are_ignored(self):
        self.wire.write_text('struct Draft(crate::Secret); #[cfg(test)] impl Debug for Draft {}')
        (self.src / "unused.rs").write_text('#[derive(Debug)] struct Draft(crate::Secret);')
        self.verify()

    def test_connection_inputs_cannot_revert_to_plain_text(self):
        self.wire.write_text("")
        engine = self.root / "crates/culprit-workspace/src/lib.rs"
        engine.write_text("struct NewConnection { input: String, password: Option<culprit_core::Secret> }")
        with self.assertRaisesRegex(RuntimeError, "NewConnection: missing production Secret fields.*input"):
            self.verify()
        self.wire.write_text("struct Other { password: Option<String> }")
        with self.assertRaisesRegex(RuntimeError, "Other.password requires Secret"):
            self.verify()

    def test_secret_itself_forbids_all_four_traits_derived_or_implemented_through_an_alias(self):
        owner = self.secret
        original = owner.read_text()
        self.wire.write_text("")
        consumer = self.root / "crates/culprit-workspace/src/lib.rs"
        with (consumer.parent.parent / "Cargo.toml").open("a") as manifest:
            manifest.write('serde="1"\n')
        connection = consumer.read_text()
        for trait in ["std::fmt::Debug", "std::fmt::Display", "std::clone::Clone", "serde::Serialize"]:
            name = trait.split("::")[-1]
            with self.subTest(trait=trait):
                owner.write_text(original.replace("pub struct Secret", f"#[derive({trait})] pub struct Secret"))
                with self.assertRaisesRegex(RuntimeError, f"secret.rs: secret holder Secret derives {name}"):
                    self.verify()
                owner.write_text(original)
                self.wire.write_text(f"impl<T: zeroize::Zeroize> {trait} for crate::Secret<T> {{}}")
                with self.assertRaisesRegex(RuntimeError, f"wire.rs: secret holder Secret implements {name}"):
                    self.verify()
                self.wire.write_text("")
                consumer.write_text(connection + f" use {trait} as Forbidden; type Key = culprit_core::Secret<Vec<u8>>;"
                                    " impl Forbidden for Key {}")
                with self.assertRaisesRegex(RuntimeError, f"implements {name}"):
                    self.verify()
                consumer.write_text(connection)
        self.wire.write_text("#[derive(Clone)] struct Shared(std::sync::Arc<crate::Secret>);")
        self.verify()

    def test_secret_trait_guard_includes_local_and_unit_test_impls_in_the_defining_library(self):
        self.wire.write_text("macro_rules! unused { () => { impl Clone for crate::Secret {} }; }")
        self.verify()
        with self.secret.with_name("lib.rs").open("a") as source:
            source.write(" #[cfg(test)] mod private_tests;")
        unit = self.secret.with_name("private_tests.rs")
        unit.write_text("fn example() { use crate::Secret as Key; use std::clone::Clone as Duplicate;"
                        " impl Duplicate for Key {} }")
        with self.assertRaisesRegex(RuntimeError, r"private_tests.rs: secret holder Secret implements Clone"):
            self.verify()
        unit.write_text("type Key = crate::Secret<Vec<u8>>; impl std::fmt::Debug for Key {}")
        with self.assertRaisesRegex(RuntimeError, r"private_tests.rs: secret holder Secret implements Debug"):
            self.verify()
        unit.write_text("macro_rules! forbidden [ () => { #[cfg(test)] impl Clone for crate::Secret {} }; ]; forbidden!();")
        with self.assertRaisesRegex(RuntimeError, r"private_tests.rs: secret holder Secret implements Clone"):
            self.verify()

    def test_trait_object_limit_is_reported_when_a_reachable_holder_fails(self):
        from boundary_secrets import GRAPH_LIMIT
        owners = ("trait Dispatch {} struct Actual(crate::Secret); impl Dispatch for Actual {}"
                  " struct Erased(Box<dyn Dispatch>); impl std::fmt::Debug for Erased {}")
        self.wire.write_text(owners)
        self.verify()
        self.wire.write_text(owners + " impl std::fmt::Debug for Actual {}")
        with self.assertRaisesRegex(RuntimeError, "Actual implements Debug") as refusal:
            self.verify()
        self.assertIn(GRAPH_LIMIT, str(refusal.exception))

    def test_item_catalogs_accept_all_definition_delimiters_and_report_the_expanded_holder(self):
        for opener, closer in [("{", "}"), ("(", ");"), ("[", "];")]:
            with self.subTest(opener=opener):
                self.wire.write_text("macro_rules! catalog " + opener + " ($name:ident) => ["
                                     "struct $name(crate::Secret); impl std::fmt::Display for $name {"
                                     'fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("label") } }'
                                     "]; " + closer + " catalog!(Hidden);")
                with self.assertRaisesRegex(RuntimeError, "wire.rs: secret holder Hidden implements Display"):
                    self.verify()
        self.wire.write_text("macro_rules! catalog [ (only) => { struct Hidden(crate::Secret); }; ]; catalog![other];")
        with self.assertRaisesRegex(RuntimeError, "wire.rs: cannot expand catalog"):
            self.verify()

    def test_explicit_reexports_follow_the_selected_macro_declaration(self):
        declarations = """
            mod shape {
                macro_rules! record {
                    ($(#[$attribute:meta])* $visibility:vis $name:ident { $($fields:tt)* }) => {
                        $(#[$attribute])*
                        $visibility struct $name { $($fields)* }
                    };
                    (no_item $name:ident) => {};
                }
                record! { #[allow(dead_code)] pub WireRecord { pub value: u8 } }
            }
            pub use shape::WireRecord;
            struct Envelope(WireRecord);
        """
        self.wire.write_text(declarations)
        self.verify()
        self.wire.write_text(declarations.replace("pub value: u8", "pub value: crate::Secret")
                             + "#[derive(Debug)] struct DebugEnvelope(Envelope);")
        with self.assertRaisesRegex(RuntimeError, r"wire.rs: secret holder DebugEnvelope derives Debug"):
            self.verify()
        self.wire.write_text(declarations.replace(
            "#[allow(dead_code)] pub WireRecord { pub value: u8 }", "no_item WireRecord",
        ))
        with self.assertRaisesRegex(RuntimeError, r"wire.rs: unresolved Rust type .*WireRecord"):
            self.verify()

    def test_catalogs_require_one_tag_each_and_reject_other_compiler_errors(self):
        from boundary_secret_macros import TAG
        self.wire.write_text("macro_rules! catalog { ($id:ident) => { struct $id; } } catalog!(One); catalog![Two];")

        def result(messages, status=1):
            diagnostics = [json.dumps({"$message_type": "diagnostic", "level": "error", "message": msg, "spans": []})
                           for msg in messages]
            return subprocess.CompletedProcess([], status, "", "\n".join(diagnostics))

        tags = [TAG + "0:struct One;", TAG + "1:struct Two;"]
        for output, reason in [
            (result(tags[:1]), "missing catalog diagnostic"),
            (result(tags + tags[:1]), "duplicate catalog diagnostic"),
            (result(tags + [TAG + "2:"]), "unexpected catalog tag"),
            (result(tags + ["unexpected compiler error"]), "unexpected compiler error"),
            (result(tags, 0), "rustc returned 0"),
            (subprocess.CompletedProcess([], 1, "", "invalid JSON"), "unreadable rustc diagnostic"),
        ]:
            with self.subTest(reason=reason), patch("boundary_secret_macros.run_compiler", return_value=output) as compiler:
                with self.assertRaisesRegex(RuntimeError, reason) as refusal:
                    self.verify()
                self.assertIn("wire.rs", str(refusal.exception))
                compiler.assert_called_once()

    def test_missing_or_changed_secret_owner_names_the_input(self):
        self.wire.write_text('')
        for source in ['pub type Secret = String;', 'pub struct Secret(String);',
                       'struct Zeroizing<T>(T); pub struct Secret<T>(Zeroizing<T>);']:
            self.secret.write_text(source)
            with self.assertRaisesRegex(RuntimeError, r"secret\.rs: expected.*Secret"):
                self.verify()
        self.secret.with_name("lib.rs").write_text("")
        with self.assertRaisesRegex(RuntimeError, r"secret\.rs: expected.*Secret"):
            self.verify()


class TestWorkspaceBoundaries(unittest.TestCase):
    def test_refuses_a_default_opener_and_a_raw_cli_launch(self):
        examples = [
            ("crates/fixture/src/lib.rs", "#[test] fn sample() { Workspace::open(roster); }"),
            ("crates/fixture/tests/all.rs", 'fn sample() { Command::new(env!("CARGO_BIN_EXE_culprit")); }'),
            ("crates/fixture/tests/all.rs", 'fn sample() { Command::new("./target/debug/culprit"); }'),
            ("crates/culprit-cli/src/main.rs", "#[test] fn sample() { entrypoint(cli, roster); }"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, body in examples:
                with self.subTest(name=name, body=body):
                    source = root / name
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_text(body)
                    with self.assertRaisesRegex(RuntimeError, "isolated test workspace launcher"):
                        BOUNDARIES.verify_test_workspaces(root, [source])

    def test_shared_launcher_and_explicit_workspaces_pass(self):
        root = BOUNDARIES.ROOT
        BOUNDARIES.verify_test_workspaces(root, BOUNDARIES.boundary_source_files(root))


class SemanticBoundaryTests(unittest.TestCase):
    @staticmethod
    def write_execution_violation(path, violation):
        # Keep the real wait-sample admission path intact so the engine check sees the mutation.
        original = (BOUNDARIES.ROOT / "crates/culprit-workspace/src/execution.rs").read_text()
        path.write_text(f"{original}\n{violation}\n")

    def test_presentation_code_and_native_dependencies_cannot_return_to_front_doors(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            owner = root / "crates/engines/mysql/knowledge"
            owner.mkdir(parents=True)
            (owner / "Cargo.toml").write_text('[package]\nname = "culprit-mysql-knowledge"\n')
            (root / "Cargo.toml").write_text('[workspace.dependencies]\n'
                'meaning = { package = "culprit-mysql-knowledge", path = "crates/engines/mysql/knowledge" }\n')
            for path in BOUNDARIES.FRONT_DOOR_MANIFESTS:
                manifest = root / path
                manifest.parent.mkdir(parents=True)
                manifest.write_text('[dev-dependencies]\nmeaning.workspace = true\n')
                BOUNDARIES.verify_front_door_ownership(root)
                for table in ("dependencies", "build-dependencies", "target.'cfg(unix)'.dependencies"):
                    manifest.write_text(f'[{table}]\nmeaning = {{ workspace = true, optional = true }}\n')
                    with self.assertRaisesRegex(RuntimeError, "directly depends on native engine"):
                        BOUNDARIES.verify_front_door_ownership(root)
                manifest.write_text('[dev-dependencies]\nmeaning.workspace = true\n')
            for paths, owner in ((BOUNDARIES.RETIRED_RENDERER_DIRECTORIES, "shared presentation"),
                                 (BOUNDARIES.RETIRED_COLLECTOR_DIRECTORIES, "crates/culprit-native-collector")):
                for path in paths:
                    stray = root / path / "rows.rs"
                    stray.parent.mkdir(parents=True)
                    stray.write_text("pub fn render() {}")
                    with self.assertRaisesRegex(RuntimeError, owner):
                        BOUNDARIES.verify_front_door_ownership(root)
                    stray.unlink()
                    stray.parent.rmdir()

    def test_archive_adapter_alias_and_feature_gated_desktop_product_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            adapter = root / "crates/telemetry/culprit-store-example"
            adapter.mkdir(parents=True)
            (adapter / "Cargo.toml").write_text('[package]\nname = "culprit-store-example"\n')
            (root / "Cargo.toml").write_text('[workspace.dependencies]\n'
                'example = { package = "culprit-store-example", path = "crates/telemetry/culprit-store-example" }\n')
            viewer = root / "crates/culprit-archive-web/Cargo.toml"
            viewer.parent.mkdir(parents=True)
            viewer.write_text("[target.'cfg(unix)'.build-dependencies]\nexample.workspace = true\n")
            with self.assertRaisesRegex(RuntimeError, "directly depends on concrete adapter package culprit-store-example"):
                BOUNDARIES.verify_front_door_ownership(root)
            viewer.write_text('[dev-dependencies]\nexample.workspace = true\n')

            desktop = root / "app/src-tauri"
            (desktop / "src").mkdir(parents=True)
            (desktop / "Cargo.toml").write_text('[package]\nname = "desktop"\n')
            (desktop / "src/lib.rs").write_text('#[cfg(feature = "native")]\n#[path = "../menu.rs"] mod menu;\n')
            menu = desktop / "menu.rs"
            menu.write_text('#[cfg(test)] mod tests { const LABEL: &str = "MariaDB"; }\n'
                            '/// PostgreSQL in documentation.\npub fn menu() {}\n')
            BOUNDARIES.verify_front_door_ownership(root)
            with menu.open("a") as out:
                out.write('const LABEL: &str = "MariaDB";\n')
            with self.assertRaisesRegex(RuntimeError, "menu.rs:4: front door names native engine or product"):
                BOUNDARIES.verify_front_door_ownership(root)

    def test_portable_plan_rules_take_product_policy_from_the_admitted_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plans = root / "crates/culprit-plans"
            (plans / "src").mkdir(parents=True)
            (plans / "Cargo.toml").write_text('[package]\nname = "culprit-plans"\n')
            source = plans / "src/lib.rs"
            source.write_text('/// Timescale documentation.\n#[cfg(test)] mod test { const KIND: &str = "timescale-chunk"; }\n')
            BOUNDARIES.verify_generic_package_names(root, BOUNDARIES.RustSources(root), plans, "portable plan code")
            with source.open("a") as out:
                out.write('pub fn target(kind: &str) -> bool { kind == "timescale-chunk" }\n')
            with self.assertRaisesRegex(RuntimeError, "portable plan code names native engine or product"):
                BOUNDARIES.verify_generic_package_names(root, BOUNDARIES.RustSources(root), plans, "portable plan code")

    def test_collection_contracts_have_one_production_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Cargo.toml").write_text("[workspace]\nmembers = []\n")
            owners = BOUNDARIES.CAPTURE_TYPE_OWNERS | BOUNDARIES.MYSQL_PRODUCT_TYPES
            batches = BOUNDARIES.NATIVE_FAILURE_BATCHES
            for name in set(owners.values()) | {owner for owner, _ in batches.values()} | {"culprit-core"}:
                src = root / "crates" / name / "src"
                src.mkdir(parents=True)
                (src.parent / "Cargo.toml").write_text(f'[package]\nname = "{name.replace("/", "-")}"\n')
                (src / "lib.rs").write_text("\n".join(f"pub struct {symbol};" for symbol, owner in
                                                    owners.items() if owner == name))
            for alias, (owner, event) in batches.items():
                with (root / "crates" / owner / "src/lib.rs").open("a") as out:
                    out.write(f"\npub type {alias} = culprit_model::native_failures::NativeFailureBatch<{event}>;")
            core = root / "crates/culprit-core/src/lib.rs"
            permitted = 'pub use culprit_protocol::CollectionTarget; #[cfg(test)] mod fixture { struct CaptureRevision; }'
            core.write_text(permitted)
            BOUNDARIES.verify_capture_type_ownership(root, BOUNDARIES.RustSources(root))
            for alias, (owner, event) in batches.items():
                source = root / "crates" / owner / "src/lib.rs"
                original = source.read_text()
                for altered in (
                    original.replace(f"<{event}>", "<ForeignEvent>"),
                    original.replace(f"type {alias}", f"struct {alias}"),
                    original.replace("culprit_model::native_failures::NativeFailureBatch", "NativeBatchCopy"),
                ):
                    source.write_text(altered)
                    with self.assertRaisesRegex(RuntimeError, f"{alias} must bind"):
                        BOUNDARIES.verify_capture_type_ownership(root, BOUNDARIES.RustSources(root))
                source.write_text(original)
            for declaration in (
                "pub struct NativeFailureBatch<T>(T);", "pub struct PostgresLogFailureObservation;",
                "pub struct MssqlExtendedEventObservation;",
                "pub enum CollectionTarget {}", "pub type SharedResourceKind = u64;", "pub struct MssqlReplicationScope;",
                "pub enum MariadbGaleraPoint {}", "pub type ClusterHealth = u64;",
                "pub struct CounterEndpoint;", "pub type InnodbWaitInterval = u64;", "pub struct MssqlManagedInstanceResourceSample;",
            ):
                core.write_text(permitted + "\n" + declaration)
                with self.assertRaisesRegex(RuntimeError, "must be declared once"):
                    BOUNDARIES.verify_capture_type_ownership(root, BOUNDARIES.RustSources(root))
            core.write_text(permitted)
            driver = root / "crates/engines/mysql/provider/src/lib.rs"
            driver.parent.mkdir(parents=True)
            (driver.parent.parent / "Cargo.toml").write_text('[package]\nname = "mysql-provider"\n')
            driver.write_text("pub enum Flavor { Mysql, Mariadb }")
            with self.assertRaisesRegex(RuntimeError, "Flavor must be declared once in engines/mysql/knowledge"):
                BOUNDARIES.verify_capture_type_ownership(root, BOUNDARIES.RustSources(root))

    def test_sqlite_provider_has_no_inline_read_or_draft_escape_hatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / "crates/engines/sqlite/provider/src/lib.rs"
            provider.parent.mkdir(parents=True)
            for expression, error in (
                ('r#"/* culprit */ SELECT * FROM sqlite_schema"#', "SQLite read SQL"),
                ('include_str!("pragmas.sql")', "SQLite read SQL"),
                ('"PRAGMA main.page_size"', "SQLite read SQL"),
                ('"/* culprit */ PRAGMA query_only=1"', "SQLite read SQL"),
                ('SnapshotAcquisition::from_snapshot(draft)', "declared acquisition"),
                ('culprit_core::SnapshotDraft::default()', "declared acquisition"),
            ):
                with self.subTest(expression=expression):
                    provider.write_text(f"fn read() {{ let _ = {expression}; }}")
                    with self.assertRaisesRegex(RuntimeError, error):
                        BOUNDARIES.verify_sqlite_read_ownership(root, BOUNDARIES.RustSources(root))
            provider.write_text('#[cfg(test)] fn fixture() { let _ = "SELECT 1"; }\n'
                                "fn read() { SnapshotAcquisition::from_sqlite(acquired); }")
            BOUNDARIES.verify_sqlite_read_ownership(root, BOUNDARIES.RustSources(root))

    def test_sqlite_catalog_binding_cannot_interpret_recorded_catalog_properties(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host = root / "crates/culprit-core/src/retained_synthesis/collected_evidence/catalogs/projection.rs"
            host.parent.mkdir(parents=True)
            host.write_text("fn project_sqlite_catalog() { retained_catalog::project(dataset, rows); }")
            BOUNDARIES.verify_sqlite_read_ownership(root, BOUNDARIES.RustSources(root))
            host.write_text('fn project_sqlite_catalog() { let filtered = row.properties.get("partial"); }')
            with self.assertRaisesRegex(RuntimeError, "retained catalog interpretation belongs to Knowledge"):
                BOUNDARIES.verify_sqlite_read_ownership(root, BOUNDARIES.RustSources(root))

    def test_family_catalog_transport_cannot_restore_native_read_policy(self):
        for location, module, mutation in (
            ("crates/culprit-pgwire-host/src/catalog.rs", "mod catalog;",
             'fn decode(row: Row) { let _ = row.value("native_values"); }'),
            ("crates/engines/yugabyte/provider/src/native/schema.rs", "mod native { mod schema; }",
             'fn decode(row: Row) { let _ = row.value("has_definition"); }'),
            ("crates/engines/yugabyte/provider/src/telemetry.rs", "mod telemetry;",
             'fn probe() -> &\'static str { "SELECT pg_catalog.row_security_active(1)" }'),
        ):
            with self.subTest(location=location), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / location
                source.parent.mkdir(parents=True)
                crate = root / location.split("/src/")[0] / "src"
                (crate / "lib.rs").write_text(module)
                source.write_text("#[cfg(test)] " + mutation)
                BOUNDARIES.verify_family_catalog_wire_binding(root, BOUNDARIES.RustSources(root))
                source.write_text(mutation)
                with self.assertRaisesRegex(RuntimeError, "family catalog read and decoding belong to Knowledge"):
                    BOUNDARIES.verify_family_catalog_wire_binding(root, BOUNDARIES.RustSources(root))

    def test_selected_capture_host_cannot_restore_sqlite_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host = root / "crates/culprit-native-collector/src/collector/native_capture.rs"
            host.parent.mkdir(parents=True)
            for condition in ("engine_ids::SQLITE == owner.id()", 'source == "sqlite-file-metadata"'):
                with self.subTest(condition=condition):
                    host.write_text(f"fn check() {{ if {condition} {{}} }}")
                    with self.assertRaisesRegex(RuntimeError, "SQLite capture selection"):
                        BOUNDARIES.verify_sqlite_read_ownership(root, BOUNDARIES.RustSources(root))

    def test_sql_server_provider_cannot_restore_a_draft_acquisition(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / "crates/engines/mssql/provider/src"
            provider.mkdir(parents=True)
            (provider / "lib.rs").write_text("mod collect;")
            collect = provider / "collect.rs"
            collect.write_text(
                "fn acquire() { SnapshotAcquisition::from_mssql(pair); } "
                "#[cfg(test)] mod tests { fn saved() -> SnapshotDraft { fixture } }"
            )
            BOUNDARIES.verify_mssql_scan_ownership(root, BOUNDARIES.RustSources(root))
            for mutation in (
                "fn acquire(value: SnapshotDraft) {}",
                "fn acquire() { Acquisition::from_snapshot(value); }",
                "fn acquire_populations() -> PopulationSnapshots { batch }",
                "fn acquire() { pair.into_draft(); }",
                "fn acquire() { previous.checked_pair(); }",
            ):
                with self.subTest(mutation=mutation):
                    collect.write_text(mutation)
                    with self.assertRaisesRegex(RuntimeError, "must return its paired acquisition"):
                        BOUNDARIES.verify_mssql_scan_ownership(root, BOUNDARIES.RustSources(root))

    def test_yugabyte_provider_cannot_restore_the_shared_draft_or_native_catalog_sql(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / "crates/engines/yugabyte/provider/src"
            provider.mkdir(parents=True)
            (provider / "lib.rs").write_text("mod catalog;")
            catalog = provider / "catalog.rs"
            catalog.write_text("fn scan() { SnapshotAcquisition::from_yugabyte(input, workload, options); }")
            BOUNDARIES.verify_family_scan_ownership(root, BOUNDARIES.RustSources(root))
            for mutation, error in (
                ("fn acquire(value: SnapshotDraft) {}", "declared acquisition"),
                ("fn acquire() { SnapshotAcquisition::from_snapshot(value); }", "declared acquisition"),
                ('const SQL: &str = "SELECT yb_table_properties(c.oid)";', "Knowledge declaration"),
            ):
                with self.subTest(mutation=mutation):
                    catalog.write_text(mutation)
                    with self.assertRaisesRegex(RuntimeError, error):
                        BOUNDARIES.verify_family_scan_ownership(root, BOUNDARIES.RustSources(root))

    def test_postgres_provider_cannot_restore_the_shared_draft_or_native_index_sql(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / "crates/engines/postgres/provider/src"
            provider.mkdir(parents=True)
            (provider / "lib.rs").write_text("mod indexes;")
            catalog = provider / "indexes.rs"
            catalog.write_text("fn scan() { SnapshotAcquisition::from_postgres(input, bindings, options); }")
            BOUNDARIES.verify_family_scan_ownership(root, BOUNDARIES.RustSources(root))
            for mutation, error in (
                ("fn acquire(value: SnapshotDraft) {}", "declared acquisition"),
                ('const SQL: &str = "SELECT pg_get_indexdef(x.indexrelid)";', "Knowledge declaration"),
            ):
                with self.subTest(mutation=mutation):
                    catalog.write_text(mutation)
                    with self.assertRaisesRegex(RuntimeError, error):
                        BOUNDARIES.verify_family_scan_ownership(root, BOUNDARIES.RustSources(root))
            catalog.write_text("fn scan() { SnapshotAcquisition::from_postgres(input, bindings, options); }")
            (provider / "lib.rs").write_text("mod indexes; mod sequences;")
            (provider / "sequences.rs").write_text('const SQL: &str = "SELECT * FROM pg_sequences";')
            with self.assertRaisesRegex(RuntimeError, "counter SQL belongs to"):
                BOUNDARIES.verify_family_scan_ownership(root, BOUNDARIES.RustSources(root))


    def test_mysql_live_scan_cannot_restore_a_host_draft_or_an_aliased_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / "crates/engines/mysql/provider/src"
            provider.mkdir(parents=True)
            (provider / "lib.rs").write_text("mod collect;")
            collect = provider / "collect.rs"
            collect.write_text("fn scan() { SnapshotAcquisition::from_mysql(input, bindings, options); }")
            BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            for mutation in (
                "use culprit_core::SnapshotDraft as Draft; fn scan(value: Draft) {}",
                "use culprit_core::SnapshotAcquisition as Output; fn scan() { Output::from_snapshot(value); }",
            ):
                with self.subTest(mutation=mutation):
                    collect.write_text("#[cfg(test)] mod test { " + mutation + " }")
                    BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
                    collect.write_text(mutation)
                    with self.assertRaisesRegex(RuntimeError, "must return its declared acquisition"):
                        BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))

    def test_mysql_request_cannot_restore_native_payload_or_sql_in_core_or_provider(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core = root / "crates/culprit-core/src"
            provider = root / "crates/engines/mysql/provider/src"
            core.mkdir(parents=True)
            provider.mkdir(parents=True)
            host = core / "lib.rs"
            driver = provider / "lib.rs"
            host.write_text("pub use owner::MysqlCurrentRequestWorkObservation;")
            driver.write_text("fn read() { owner::stage_query(); }")
            BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            host.write_text("pub struct MysqlCurrentRequestWorkObservation;")
            with self.assertRaisesRegex(RuntimeError, "fact declaration belongs to Knowledge"):
                BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            host.write_text("pub use owner::MysqlCurrentRequestWorkObservation;")
            driver.write_text('const SQL: &str = "SELECT EVENT_ID FROM performance_schema.events_stages_current";')
            with self.assertRaisesRegex(RuntimeError, "native read SQL belongs to Knowledge"):
                BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))

            for declaration in (
                "pub enum MysqlFact { MetadataLockContextScope }",
                "pub struct MysqlEventsSnapshot;",
                "pub struct MysqlStatusReading;",
                "pub struct ReplicationMemberInterval;",
            ):
                with self.subTest(declaration=declaration):
                    host.write_text(declaration)
                    with self.assertRaisesRegex(RuntimeError, "fact declaration belongs to Knowledge"):
                        BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            host.write_text("pub struct MetadataLockContextDescription;")
            with self.assertRaisesRegex(RuntimeError, "fact declaration belongs to Knowledge"):
                BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            host.write_text("pub use owner::MetadataLockContextDescription;")
            for sql in (
                "JOIN performance_schema.events_transactions_current tx ON tx.THREAD_ID=m.OWNER_THREAD_ID",
                "SELECT GROUP_ID FROM information_schema.THREAD_POOL_GROUPS WHERE GROUP_ID < 128",
            ):
                with self.subTest(sql=sql):
                    driver.write_text(f'const SQL: &str = "{sql}";')
                    with self.assertRaisesRegex(RuntimeError, "native read SQL belongs to Knowledge"):
                        BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))


    def test_mysql_settings_binding_cannot_restore_the_allowlist(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host = root / "crates/culprit-core/src/telemetry/settings/mysql.rs"
            host.parent.mkdir(parents=True)
            host.write_text("fn bind() { owner::project(fields); }")
            BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            host.write_text("fn bind() { operations::global_variables(flavor); }")
            with self.assertRaisesRegex(RuntimeError, "settings projection belongs to Knowledge"):
                BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))

    def test_mysql_catalog_policy_cannot_return_to_the_shared_projector(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host = root / "crates/culprit-core/src"
            host.mkdir(parents=True)
            (host / "lib.rs").write_text("mod catalog_projection;")
            projection = host / "catalog_projection.rs"
            projection.write_text("fn bind() { owner::delete_rule(raw); }")
            BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            for name in ("apply_mysql_mixed_collations", "mysql_delete_rule", "mysql_index_key_part"):
                with self.subTest(name=name):
                    projection.write_text(f"fn {name}() {{}}")
                    with self.assertRaisesRegex(RuntimeError, "catalog projection belongs to Knowledge"):
                        BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))

    def test_mysql_member_report_meaning_cannot_return_to_core(self):
        for relative, mutation, expected in (
            ("reports/galera_report.rs", "struct GaleraReport {}", "fact declaration"),
            ("analysis/views/mysql/group_replication.rs",
             'fn label() { t!("view.group_replication.member_error"); }', "report interpretation"),
            ("analysis/pipeline/mysql/galera.rs",
             'fn overflow() { message!("view.galera.presentation_limited"); }', "report interpretation"),
        ):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                core = root / "crates/culprit-core/src"
                path = core / relative
                path.parent.mkdir(parents=True)
                (core / "lib.rs").write_text(f'#[path = "{relative}"] mod report;')
                path.write_text("use culprit_mysql_knowledge::replication_reports;")
                BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
                path.write_text(mutation)
                with self.assertRaisesRegex(RuntimeError, expected):
                    BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))

    def test_mysql_history_binding_cannot_restore_native_fields(self):
        for file, field in (("mysql_admission.rs", "counter_member"),
                            ("mysql_digest.rs", "mysql.rows-examined")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                binding = root / "crates/culprit-core/src/telemetry/counter_history/mysql" / file
                binding.parent.mkdir(parents=True)
                binding.write_text("fn bind() { record.read_actual_measurement(owner::METRIC); }")
                BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
                binding.write_text(f'fn bind() {{ record.read_actual_measurement("{field}"); }}')
                with self.assertRaisesRegex(RuntimeError, "history interpretation belongs to Knowledge"):
                    BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))

    def test_mysql_receiver_verdict_cannot_return_to_host_replication_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host = root / "crates/culprit-core/src/telemetry/diagnostics/originals/provider/replication.rs"
            host.parent.mkdir(parents=True)
            host.write_text("fn bind() { owner::channel_failure(row); }")
            BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))
            host.write_text("fn stopped_thread(data: &NativeCounterSet) -> Option<u32> { None }")
            with self.assertRaisesRegex(RuntimeError, "receiver verdict belongs to Knowledge"):
                BOUNDARIES.verify_mysql_native_ownership(root, BOUNDARIES.RustSources(root))

    def test_native_family_fact_and_recovery_sql_cannot_return_to_the_host_or_driver(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core = root / "crates/culprit-core/src"
            provider = root / "crates/engines/postgres/provider/src"
            core.mkdir(parents=True)
            provider.mkdir(parents=True)
            (core / "lib.rs").write_text("mod facts;")
            (provider / "lib.rs").write_text("mod recovery;")
            declarations = core / "facts.rs"
            recovery = provider / "recovery.rs"
            declarations.write_text("type PostgresFact = owner::PostgresFact<Actor>;")
            recovery.write_text("fn read() { owner::recovery_query(); }")
            BOUNDARIES.verify_family_fact_ownership(root, BOUNDARIES.RustSources(root))
            for native in ("PostgresFact", "PostgresQuestion", "PostgresSettingsRead",
                           "TimescaleJobsSnapshot", "MaintenanceProgressSnapshot",
                           "PostgresTransactionMetadata", "PostgresReadableSecondaryRecoveryPoint"):
                with self.subTest(native=native):
                    declarations.write_text(f"struct {native};")
                    with self.assertRaisesRegex(RuntimeError, "fact declaration belongs to Knowledge"):
                        BOUNDARIES.verify_family_fact_ownership(root, BOUNDARIES.RustSources(root))
            declarations.write_text("type PostgresFact = owner::PostgresFact<Actor>;")
            recovery.write_text('const SQL: &str = "WITH startup AS MATERIALIZED (SELECT 1)";')
            with self.assertRaisesRegex(RuntimeError, "recovery SQL belongs to Knowledge"):
                BOUNDARIES.verify_family_fact_ownership(root, BOUNDARIES.RustSources(root))

    def test_wire_and_provider_layers_cannot_restore_family_statements(self):
        for crate, sql in (
            ("culprit-pgwire-host", "SELECT name WHERE name=ANY($1::text[])"),
            ("culprit-pgwire-host", "SELECT a.pid::text AS pid, CASE WHEN pg_catalog.octet_length(a.query)<100 THEN a.query END"),
            ("engines/postgres/provider", "SELECT row_number() OVER (ORDER BY total_ms DESC)"),
            ("engines/yugabyte/provider", "SELECT CASE WHEN count(*)=1 THEN min(userid) END"),
            ("engines/yugabyte/provider", "SELECT CASE WHEN pg_catalog.octet_length(s.query)<100 THEN s.query END"),
            ("engines/yugabyte/provider", "SELECT to_jsonb(a)::text AS sample FROM pg_stat_activity a"),
        ):
            with self.subTest(crate=crate, sql=sql), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "crates" / crate / "src/lib.rs"
                source.parent.mkdir(parents=True)
                template = f'fn statement() {{ let _ = "{sql}"; }}'
                source.write_text("#[cfg(test)] " + template)
                BOUNDARIES.verify_family_read_ownership(root, BOUNDARIES.RustSources(root))
                source.write_text(template)
                with self.assertRaisesRegex(RuntimeError, "family native statement belongs to Knowledge"):
                    BOUNDARIES.verify_family_read_ownership(root, BOUNDARIES.RustSources(root))

    def test_clickhouse_provider_cannot_restore_an_inline_or_included_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / BOUNDARIES.driver_safety_inputs.provider("clickhouse") / "src/lib.rs"
            provider.parent.mkdir(parents=True)
            for statement in (
                'r#"/* culprit */\nSELECT 1"#',
                'include_str!("sql/reintroduced.sql")',
                'format!("SELECT count() FROM {table}")',
            ):
                with self.subTest(statement=statement):
                    provider.write_text(f"fn read() {{ let _ = {statement}; }}")
                    with self.assertRaisesRegex(RuntimeError, r"lib\.rs:1.*ClickHouse read SQL"):
                        BOUNDARIES.verify_clickhouse_read_ownership(root, BOUNDARIES.RustSources(root))

    def test_clickhouse_driver_cannot_rebuild_snapshot_or_decode_declared_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / BOUNDARIES.driver_safety_inputs.provider("clickhouse") / "src/lib.rs"
            provider.parent.mkdir(parents=True)
            for expression in (
                "SnapshotBase::assemble(fields, coverage)",
                "client.rows::<TableRow>(sql, params).await",
                "read.capture_health(session, owner, window, limit).await",
                "decode_response(&raw)",
                "scan_health_reads()",
            ):
                with self.subTest(expression=expression):
                    provider.write_text(f"fn read() {{ let _ = {expression}; }}")
                    with self.assertRaisesRegex(RuntimeError, r"lib\.rs:1.*ClickHouse read selection"):
                        BOUNDARIES.verify_clickhouse_read_ownership(root, BOUNDARIES.RustSources(root))

    def test_selected_capture_host_cannot_reintroduce_clickhouse_source_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host = root / "crates/culprit-native-collector/src/collector/native_capture.rs"
            host.parent.mkdir(parents=True)
            host.write_text("fn check() { DeclaredOperationalCapture::admit(source, owner); }")
            BOUNDARIES.verify_clickhouse_read_ownership(root, BOUNDARIES.RustSources(root))
            for condition in ("engine_ids::CLICKHOUSE == owner.id()", 'source == "clickhouse-system-tables-v3"'):
                with self.subTest(condition=condition):
                    host.write_text(f"fn check() {{ if {condition} {{}} }}")
                    with self.assertRaisesRegex(RuntimeError, r"native_capture\.rs:1.*registered read"):
                        BOUNDARIES.verify_clickhouse_read_ownership(root, BOUNDARIES.RustSources(root))

    def test_clickhouse_safety_versions_follow_resolved_edges_only(self):
        inputs = BOUNDARIES.driver_safety_inputs
        lock = [
            {"name": "culprit-clickhouse-provider", "dependencies": ["ureq 3.0", "ring"]},
            {"name": "ureq", "version": "2.0"},
            {"name": "ureq", "version": "3.0", "dependencies": ["ureq-proto", "rustls"]},
            {"name": "ureq-proto", "version": "1.0"},
            {"name": "rustls", "version": "0.1"},
            {"name": "ring", "version": "0.2"},
        ]
        original = inputs.driver_source(lock, "clickhouse")
        lock[1]["version"] = "2.1"
        self.assertEqual(inputs.driver_source(lock, "clickhouse"), original)
        lock[3]["version"] = "1.1"
        self.assertNotEqual(inputs.driver_source(lock, "clickhouse"), original)
        lock[0]["dependencies"] = ["ureq", "ring"]
        with self.assertRaisesRegex(RuntimeError, "ambiguous locked dependency on ureq"):
            inputs.driver_source(lock, "clickhouse")

    def test_declared_drivers_follow_the_native_transport_chain(self):
        inputs = BOUNDARIES.driver_safety_inputs
        for engine, (direct, *dependencies) in inputs.TRANSPORTS.items():
            package = f"culprit-{engine}-provider"
            edges = dict([(package, direct), *dependencies])
            names = {package, *(name for children in edges.values() for name in children)}
            lock = [{"name": name, "version": "1.0", "dependencies": list(edges.get(name, []))}
                    for name in sorted(names)]
            with self.subTest(engine=engine):
                initial = inputs.driver_source(lock, engine)
                self.assertNotIn(package, initial)
                self.assertEqual(inputs.driver_source(list(reversed(lock)), engine), initial)
                for driver in lock:
                    name = driver["name"]
                    driver["version"] = "2.0"
                    changed = inputs.driver_source(lock, engine)
                    self.assertEqual(initial == changed, name.startswith("culprit-"), name)
                    driver["version"] = "1.0"
                lock.append({"name": package})
                with self.assertRaisesRegex(RuntimeError, "expected exactly one"):
                    inputs.driver_source(lock, engine)

    def test_read_fingerprint_resolves_the_selected_package_source_and_refuses_missing_edges(self):
        inputs = BOUNDARIES.driver_safety_inputs
        locked = [{"name": "driver", "version": "2.0", "source": source} for source in ("one", "two")]
        host = {"name": "host", "dependencies": ["driver 2.0 (two)"]}
        self.assertEqual(inputs.dependency(locked, host, "driver"), locked[1])
        with self.assertRaisesRegex(RuntimeError, "exactly one edge"):
            inputs.dependency(locked, host, "unrelated")

    def test_check_registrations_require_kit_and_evidence(self):
        owner = Path("crates/culprit-core/src/analysis/checks/mod.rs")
        accepted = "check!(ThirdParty: owner::POLICY, kit = owner::run, observes = owner::present)"
        self.assertEqual(BOUNDARIES.check_registrations(owner, accepted), {"owner::POLICY": (0, True)})
        for rejected in (
            "ThirdParty: describe, decide = choose, render = word, case<'s> = Case<'s>",
            "ThirdParty: describe",
            "ThirdParty: owner::POLICY, kit = run, observes = ",
            "ThirdParty: owner::POLICY, kit = run, evidence = &[Requirement::Settings]",
            "ThirdParty: GRADED(), kit = owner::run",
            "ThirdParty: owner::POLICY, kit = run, evidence = ",
            "ThirdParty: owner::POLICY.info(), kit = owner::run",
            "@requirements",
            "@info $info, $engines, roster",
            "@decide $decide, $snapshot, $context, admitted",
        ):
            with self.subTest(rejected=rejected):
                with self.assertRaisesRegex(RuntimeError, "unrecognized production check registration"):
                    BOUNDARIES.check_registrations(owner, f"check!({rejected})")

    def test_retired_engine_entries_are_refused_in_production_and_tests(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            production = root / "crates/culprit-checks/src/summary.rs"
            integration = root / "crates/culprit-checks/tests/summary.rs"
            for source in (production, integration):
                source.parent.mkdir(parents=True)
            for spelling in (
                "EngineAccess::for_legacy_entry(id)",
                "super::builtin_profile(id)",
                "use EngineAccess::for_legacy_entry as saved;",
                "use CheckEngines::{Admitted, Saved};",
                "PlanInput::Saved(plan)",
                "DiscoveryScope::Saved",
                "Engine::ALL",
                "EngineId::spec(id)",
            ):
                for path, body in (
                    (production, f"fn summary() {{ {spelling}; }}"),
                    (production, f"#[cfg(test)] mod tests {{ fn fixture() {{ {spelling}; }} }}"),
                    (integration, f"fn fixture() {{ {spelling}; }}"),
                ):
                    with self.subTest(spelling=spelling, body=body):
                        path.write_text(body)
                        with self.assertRaisesRegex(RuntimeError, r"summary\.rs:\d+ retired engine entry"):
                            BOUNDARIES.verify_retired_engine_entries(root)
                        path.unlink()

    def test_saved_input_declarations_and_self_references_have_no_exemption(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "crates/demo/src/lib.rs"
            source.parent.mkdir(parents=True)
            for name in ("PlanInput", "CheckEngines", "DiscoveryScope"):
                for body in (f"enum {name}<'a> {{ Saved(&'a Plan) }}",
                             f"impl<'a> {name}<'a> {{ fn saved() {{ Self::Saved; }} }}"):
                    with self.subTest(body=body):
                        source.write_text(body)
                        with self.assertRaisesRegex(RuntimeError, "retired saved input"):
                            BOUNDARIES.verify_retired_engine_entries(root)
            source.write_text("""
                enum Draft { Saved }
                impl Draft { fn construct() -> Self { Self::Saved } }
                fn check() {
                    let _ = resolved.spec();
                    let _ = PlanInput::Resolved(view);
                    let _ = "Engine::ALL";
                    // PlanInput::Saved(plan)
                }
            """)
            BOUNDARIES.verify_retired_engine_entries(root)

    def test_explicit_error_locators_are_unique_across_production_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            crate = root / "crates/demo"
            src = crate / "src"
            src.mkdir(parents=True)
            (crate / "tests").mkdir()
            (crate / "Cargo.toml").write_text(
                '[package]\nname = "demo"\n[[test]]\nname = "custom"\npath = "isolated.rs"\n'
            )
            (src / "lib.rs").write_text(
                'fn refuse() { locate_error!(error, "demo.refusal"); }\n'
                '#[cfg(test)] mod inline { fn also() { locate_error!(error, "demo.refusal"); } }\n'
                '#[cfg(test)] mod external;\n'
                '#[cfg(feature = "native")] mod native;\n'
            )
            repeated = 'fn sample() { locate_error!(error, "demo.refusal"); }\n'
            (src / "external.rs").write_text(repeated)
            (crate / "tests/integration.rs").write_text(repeated)
            (crate / "isolated.rs").write_text(repeated)
            native = src / "native.rs"
            native.write_text('fn refuse() { locate_error!(error, "demo.native"); }\n')
            BOUNDARIES.verify_error_locators(root)

            other = root / "app/src-tauri/src"
            other.mkdir(parents=True)
            (other / "main.rs").write_text(repeated)
            with self.assertRaisesRegex(RuntimeError, r'duplicate production error locator .*demo.refusal'):
                BOUNDARIES.verify_error_locators(root)
            (other / "main.rs").unlink()

            for alias in ('r#"demo.refusal"#', r'"demo.\x72efusal"', r'"demo.\u{72}efusal"'):
                with self.subTest(alias=alias):
                    native.write_text(f'fn refuse() {{ locate_error!(error, {alias}); }}\n')
                    with self.assertRaisesRegex(RuntimeError, r'duplicate production error locator .*demo.refusal') as error:
                        BOUNDARIES.verify_error_locators(root)
                    self.assertIn("lib.rs:1", str(error.exception))
                    self.assertIn("native.rs:1", str(error.exception))

    def test_error_locator_rejects_runtime_values_outside_core(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "crates/culprit-cli/src/lib.rs"
            path.parent.mkdir(parents=True)
            valid = (
                '// locate_error!(error, format!("{input}"));\n'
                'locate_error!(make_error(a, b), "snapshot.selection.shape");\n'
                'locate_error!(make_error::<A, B>(format!("legacy error")));\n'
                'locate_error!(<() as Make<u8, u16>>::error(), "fixture.qualified");\n'
                'locate_error!(<() as Make<u8, u16>>::error());\n'
            )
            path.write_text(valid)
            with redirect_stdout(StringIO()):
                BOUNDARIES.verify_semantic_boundaries(root)
            for invalid in (
                'culprit_core::locate_error![make_error(a, b), (std::format!("{input}"))];',
                'culprit_core::locate_error!(if a < b { left() } else { right() }, format!("{input}"));',
                'culprit_core::locate_error!(<() as Make<u8, u16>>::error(), format!("{input}"));',
                'culprit_core::locate_error!(<() as Make<u8, u16>>::error(), input);',
                'culprit_core::locate_error!(error, String::from(input).leak());',
                'const RULE: &str = concat!("capture", ".shape"); culprit_core::locate_error!(error, RULE);',
            ):
                with self.subTest(invalid=invalid):
                    path.write_text(valid + invalid)
                    with self.assertRaisesRegex(RuntimeError, r"nonliteral error locator forbidden.*lib.rs:6"):
                        BOUNDARIES.verify_semantic_boundaries(root)
            path.write_text(valid + 'RuleLocator::__new_code_rule_locator(input.leak(), true);')
            with self.assertRaisesRegex(RuntimeError, r"locator constructor is reserved.*lib.rs:6"):
                BOUNDARIES.verify_semantic_boundaries(root)
            path.write_text(valid)
            integration = path.parent.parent / "tests" / "located.rs"
            integration.parent.mkdir()
            integration.write_text('#[test] fn bypass() { RuleLocator::__new_code_rule_locator(input.leak(), true); }')
            with self.assertRaisesRegex(RuntimeError, r"locator constructor is reserved.*tests/located.rs:1"):
                BOUNDARIES.verify_semantic_boundaries(root)

    def test_rust_source_include_inventory_rejects_new_and_duplicate_sites(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            model = root / "crates/culprit-model/src"
            generated = model / "i18n/mod.rs"
            generated.parent.mkdir(parents=True)
            generated.write_text('include!(concat!(env!("OUT_DIR"), "/catalogs.rs"));\n')
            (model / "plan").mkdir()
            (model / "plan/mod.rs").write_text('const STACK: usize = include!("decode_stack_mib.txt");\n')
            consumer = root / "crates/consumer/src/lib.rs"
            consumer.parent.mkdir(parents=True)
            consumer.write_text(
                '// include!("masked.inc");\n'
                'const DEMO: &str = r#"include!("masked.inc");"#;\n'
                'const DOC: &str = include_str!("doc.md");\n'
                'const DATA: &[u8] = include_bytes!("data.bin");\n'
            )
            storage = model / "error/classification.rs"
            storage.parent.mkdir()
            storage.write_text('include!(concat!(env!("OUT_DIR"), "/storage_wire.rs"));\n')
            BOUNDARIES.verify_rust_source_includes(root)

            storage.write_text('include!("../../../culprit-collector/schema/storage-code.rs");\n')
            with self.assertRaisesRegex(RuntimeError, r"new Rust source include.*error/classification\.rs:1"):
                BOUNDARIES.verify_rust_source_includes(root)
            storage.unlink()

            for added in (
                'include!("escape.inc");',
                'include!{concat!(env!("OUT_DIR"), "/generated.rs")}',
            ):
                with self.subTest(added=added):
                    consumer.write_text(added)
                    with self.assertRaisesRegex(RuntimeError, r"new Rust source include.*consumer/src/lib.rs:1"):
                        BOUNDARIES.verify_rust_source_includes(root)
            consumer.write_text('use core::{include as expand};')
            with self.assertRaisesRegex(RuntimeError, "Rust source include alias forbidden"):
                BOUNDARIES.verify_rust_source_includes(root)
            consumer.write_text("")
            generated.write_text(generated.read_text() * 2)
            with self.assertRaisesRegex(RuntimeError, r"new Rust source include.*i18n/mod.rs:2"):
                BOUNDARIES.verify_rust_source_includes(root)

    def test_real_comments_are_masked_while_literal_contents_and_line_numbers_survive(self):
        body = 'let url = "https://example.test/"; /* outer /* nested */ end */\n'
        body += 'let payload = r##"// /* raw " text */"##; // Engine::Mysql\n'
        body += '#[cfg(test)] mod tests { const BRACE: &str = "}"; }\n'
        body += '#[cfg(feature = "test-support")] fn fixture() { e == Engine::Mysql; }\ne == Engine::Mssql;'
        clean = BOUNDARIES.production_source(body)
        self.assertIn('"https://example.test/"', clean)
        self.assertIn('r##"// /* raw " text */"##', clean)
        self.assertNotIn("nested", clean)
        self.assertNotIn("Engine::Mysql", clean)
        self.assertNotIn("BRACE", clean)
        self.assertEqual(clean.index("e == Engine::Mssql"), body.index("e == Engine::Mssql"))

    def test_url_before_forbidden_code_does_not_hide_the_violation(self):
        examples = (
            ("crates/culprit-workspace/src/execution.rs",
             'let url = r#"https://example.test/a"#; e == Engine::Mssql', "Engine:: branch forbidden"),
            ("crates/culprit-core/src/retained_synthesis/collected_evidence/catalogs/selection.rs",
             'let url = r#"https://example.test/a"#; e == Engine::Mssql', "Engine:: branch forbidden"),
            ("app/src/views/Live.tsx",
             "const url = 'https://example.test/a'; return engine === 'postgres';", "engine === switch"),
        )
        for file, line, expected in examples:
            with self.subTest(file=file), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                path = root / file
                path.parent.mkdir(parents=True)
                if file == "crates/culprit-workspace/src/execution.rs":
                    self.write_execution_violation(path, line)
                else:
                    path.write_text(line)
                # Exercise the branch matcher after the ceiling check.
                with patch.dict(BOUNDARIES.ENGINE_REFERENCE_CEILINGS, {"culprit-workspace": 1}), \
                        self.assertRaisesRegex(RuntimeError, expected):
                    BOUNDARIES.verify_semantic_boundaries(root)

    def test_native_variants_must_stay_with_their_own_engine_in_each_capture_consumer(self):
        for crate in ("culprit-evidence", "culprit-collector", "culprit-synthesis", "culprit-warehouse",
                      "culprit-cli", "culprit-workspace", "culprit-mcp"):
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "crates" / crate / "src"
                for owner in ("mssql", "postgres"):
                    (source / owner).mkdir(parents=True)
                (source / "dispatch.rs").write_text("match scope { EngineFact::Mssql(fact) => mssql::project(fact) }")
                (source / "mssql/project.rs").write_text("match fact { MssqlFact::Sample(point) => project(point) }")
                with redirect_stdout(StringIO()):
                    BOUNDARIES.verify_semantic_boundaries(root)
                for path, body in (
                    ("publish.rs", "match fact { MssqlFact\n::Sample(point) => project(point) }"),
                    ("postgres/project.rs", "use mssql::MssqlFact as Native;"),
                    ("latest.rs", "type Native = MssqlFact;"),
                ):
                    leak = source / path
                    leak.write_text(body)
                    with self.assertRaisesRegex(RuntimeError, "inspects mssql fact outside mssql/"):
                        BOUNDARIES.verify_semantic_boundaries(root)
                    leak.unlink()

    def test_shared_lifecycle_and_storage_delegate_native_question_proofs(self):
        for crate in ("core", "checks", "evidence", "collector", "synthesis", "warehouse"):
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "crates" / f"culprit-{crate}" / "src"
                (source / "mysql").mkdir(parents=True)
                (source / "mysql/question.rs").write_text("MysqlQuestion::MetadataLockContext")
                shared = source / "replay.rs"
                shared.write_text("let catalogs = MysqlQuestion::ALL;")
                with redirect_stdout(StringIO()):
                    BOUNDARIES.verify_semantic_boundaries(root)
                shared.write_text("match proof { MysqlPrerequisite::\n  ObservedMetadataLockWait { .. } => true }")
                with self.assertRaisesRegex(RuntimeError, "inspects mysql prerequisite outside mysql/"):
                    BOUNDARIES.verify_semantic_boundaries(root)

    def test_native_questions_proofs_and_answers_cannot_join_the_shared_catalog(self):
        for file, name in (("source_read/question.rs", "SourceReadQuestion"),
                           ("source_read.rs", "SourceReadPrerequisite"),
                           ("source_read/answer.rs", "SourceReadAnswer")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                model = root / "crates/culprit-core/src/telemetry" / file
                model.parent.mkdir(parents=True)
                model.write_text(f"pub enum {name} {{ Mssql(MssqlItem), NativeProbe }}")
                with self.assertRaisesRegex(RuntimeError, f"non-portable variant.*{name}"):
                    BOUNDARIES.verify_semantic_boundaries(root)

    def test_hosts_delegate_native_datasets_and_analysis_menus(self):
        for crate in ("core", "checks", "collector", "evidence", "warehouse", "synthesis", "cli", "mcp", "workspace"):
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "crates" / f"culprit-{crate}" / "src"
                (source / "mysql").mkdir(parents=True)
                for kind in ("Dataset", "CaptureAnalysis", "FocusedRecipeKind", "DiagnosticFocus"):
                    (source / "mysql/catalog.rs").write_text(f"Mysql{kind}::NativeProbe")
                    shared = source / "catalog.rs"
                    for leak in (f"Mysql{kind}::\n  NativeProbe", f"use Mysql{kind}::{{NativeProbe}};",
                                 f"type Native = culprit_core::Mysql{kind};"):
                        shared.write_text(leak)
                        with self.assertRaisesRegex(RuntimeError, f"inspects mysql {kind.lower()} outside mysql/"):
                            BOUNDARIES.verify_semantic_boundaries(root)
                    shared.unlink()
                    with redirect_stdout(StringIO()):
                        BOUNDARIES.verify_semantic_boundaries(root)

    def test_a_shared_dataset_needs_two_providers_that_declare_or_acquire_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            model = root / "crates/culprit-protocol/src/dataset.rs"
            model.parent.mkdir(parents=True)
            model.write_text("pub enum DatasetFields<D> { Example, Native(D) }")
            paths = [root / "crates/engines" / engine / "provider/src/read.rs" for engine in ("mssql", "mysql")]
            for path in paths:
                path.parent.mkdir(parents=True)
            paths[0].write_text("StateSnapshotDescription { dataset: SnapshotDataset::Example }")
            paths[1].write_text("match requested { SnapshotDataset::Example => Err(unsupported()) }")
            with self.assertRaisesRegex(RuntimeError, "Example needs two provider owners"):
                BOUNDARIES.verify_dataset_owners(root)
            emission = "TelemetryCollection::Snapshot(SnapshotDataset::Example)"
            for inactive in (
                f"/* {emission} */", f'const LABEL: &str = r#"{emission}"#;',
                f"#[cfg(test)] fn fixture() {{ {emission} }}",
                f'#[cfg(feature = "native-test-support")] fn fixture() {{ {emission} }}',
                f'const LINK: &str = "https://example"; {emission}',
            ):
                with self.subTest(inactive=inactive):
                    paths[1].write_text(inactive)
                    with self.assertRaisesRegex(RuntimeError, "Example needs two provider owners"):
                        BOUNDARIES.verify_dataset_owners(root)
            paths[1].write_text(emission)
            BOUNDARIES.verify_dataset_owners(root)
            paths[1].write_text("const DATASET: SnapshotDataset = SnapshotDataset::Example;")
            with self.assertRaisesRegex(RuntimeError, "Example needs two provider owners"):
                BOUNDARIES.verify_dataset_owners(root)
            registration = paths[1].with_name("recipes.rs")
            registration.write_text(
                'const REGISTRATIONS: &[Registration] = &['
                'streamed!("mysql.example", SnapshotDataset::Example, read::Example)];'
            )
            BOUNDARIES.verify_dataset_owners(root)

    def test_runtime_dataset_proof_covers_every_shared_variant_exactly_once(self):
        registry = (BOUNDARIES.ROOT / "crates/culprit-workspace/src/registry.rs").read_text()
        model = (BOUNDARIES.ROOT / "crates/culprit-protocol/src/dataset.rs").read_text()
        variants = BOUNDARIES._extract_pub_enum_variants(model, "DatasetFields")
        self.assertIn("Native", variants)
        shared = variants - {"Native"}
        BOUNDARIES.verify_runtime_dataset_inventory(registry, shared)
        for mutation in ("", "SnapshotDataset::Other,", "SnapshotDataset::Tables, SnapshotDataset::Tables,"):
            with self.subTest(replacement=mutation), self.assertRaisesRegex(RuntimeError, "dataset inventory"):
                BOUNDARIES.verify_runtime_dataset_inventory(
                    registry.replace("SnapshotDataset::Tables,", mutation), shared
                )
        with self.assertRaisesRegex(RuntimeError, "NewDataset"):
            BOUNDARIES.verify_runtime_dataset_inventory(registry, shared | {"NewDataset"})

    def test_native_paged_dataset_needs_the_registered_original_and_its_host_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            model = root / "crates/culprit-protocol/src/dataset.rs"
            other = root / "crates/engines/mssql/provider/src/read.rs"
            routes = root / "crates/engines/yugabyte/provider/src/telemetry/recipes.rs"
            binding = root / "crates/culprit-core/src/read_adapter/yugabyte.rs"
            for path in (model, other, routes, binding):
                path.parent.mkdir(parents=True)
            model.write_text("pub enum DatasetFields<D> { RetainedPlans, Native(D) }")
            other.write_text("StateSnapshotDescription { dataset: SnapshotDataset::RetainedPlans }")
            binding.write_text(
                "fn dataset_for(page: PageRead) -> SnapshotDataset {"
                " match page { PageRead::Plans => SnapshotDataset::RetainedPlans, } }"
            )
            register = 'Registration::snapshot("yugabyte.retained-plans", Recipe::Recorded)'
            select = "fn select(read: Recipe) { dataset_for(read.public_kind()); }"
            translate = "fn public_kind(self) -> PageRead { match self { Self::Recorded => PageRead::Plans, } }"
            def write_provider(registration, selector=select):
                routes.write_text(f"{translate}\n{selector}\nconst READ: Registration = {registration};")
            for registration, selector in (
                (register.replace("Recipe::Recorded", "Recipe::Other"), select),
                (register.replace("retained-plans", "other"), select),
                (f"/* {register} */ OTHER", select),
                (f'r#"{register}"#', select),
                (register, f"#[cfg(test)] {select}"),
                (register, '// dataset_for(page)'),
            ):
                with self.subTest(registration=registration, selector=selector):
                    write_provider(registration, selector)
                    with self.assertRaisesRegex(RuntimeError, "RetainedPlans needs two provider owners"):
                        BOUNDARIES.verify_dataset_owners(root)
            write_provider(register)
            BOUNDARIES.verify_dataset_owners(root)
            write_provider('Registration::baseline("yugabyte.retained-plans", ReadKind::Snapshot(Recipe::Recorded))')
            BOUNDARIES.verify_dataset_owners(root)

    def test_workspace_recipe_must_be_installed_and_call_a_real_native_reader(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def write(relative, content):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            write("crates/culprit-protocol/src/dataset.rs", "pub enum DatasetFields<D> { RetainedPlans, Native(D) }")
            write("crates/culprit-core/src/read_adapter/yugabyte.rs",
                  "fn dataset_for(page: PageRead) -> SnapshotDataset { match page {"
                  " PageRead::Plans => SnapshotDataset::RetainedPlans, } }")
            write("crates/engines/mssql/provider/src/lib.rs", "StateSnapshotDescription { dataset: SnapshotDataset::RetainedPlans }")
            registry = "crates/culprit-workspace/src/registry"
            write(registry + "/yugabyte/recipes.rs",
                  'const ENTRY: Registration = Registration::snapshot("yugabyte.retained-plans", Recipe::Plans);'
                  'fn describe(recipe: Recipe) { dataset_for(recipe); }'
                  'fn open(driver: &Driver, recipe: Recipe) { driver.read_page_stream(recipe, budget); }')
            failure = "RetainedPlans needs two provider owners"
            for install, dispatch, reader in (
                ("unused()", "recipes::open(driver, request)", "pub fn read_page_stream() {}"),
                ("yugabyte::declarations()", "other::open(driver, request)", "pub fn read_page_stream() {}"),
                ("yugabyte::declarations()", "recipes::open(driver, request)", "#[cfg(test)] pub fn read_page_stream() {}"),
            ):
                with self.subTest(install=install, dispatch=dispatch, reader=reader):
                    write(registry + ".rs", install)
                    write(registry + "/yugabyte.rs", dispatch)
                    write("crates/engines/yugabyte/provider/src/lib.rs", reader)
                    with self.assertRaisesRegex(RuntimeError, failure):
                        BOUNDARIES.verify_dataset_owners(root)
            write("crates/engines/yugabyte/provider/src/lib.rs", "pub fn read_page_stream() {}")
            BOUNDARIES.verify_dataset_owners(root)

    def test_host_selected_capture_requires_installed_native_dispatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def write(relative, content):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            write("crates/culprit-protocol/src/dataset.rs", "pub enum DatasetFields<D> { Jobs, CheckConstraints, Native(D) }")
            write("crates/culprit-core/src/read_adapter/mysql.rs",
                  "pub fn prepare_mysql_capture() { match kind { Jobs => snapshot(SnapshotDataset::Jobs), "
                  "Snapshot(kind) => snapshot(dataset_for(kind)), }} "
                  "fn dataset_for(kind: ReadKind) -> SnapshotDataset { "
                  "match kind { Kind::Checks => SnapshotDataset::CheckConstraints, } }")
            write("crates/engines/mssql/provider/src/lib.rs",
                  "Description { dataset: SnapshotDataset::Jobs } "
                  "Description { dataset: SnapshotDataset::CheckConstraints }")
            registry = "crates/culprit-workspace/src/registry"
            install = "mysql::recipe_catalog()"
            bind = "prepare_mysql_capture(request, &declared_reads()); self.0.open_capture(selection, budget);"
            reader = ("pub fn open_capture() { match selection { CaptureSelection::Jobs => jobs(), "
                      "CaptureSelection::Paged(kind) => paged(kind), } }")
            reads = ('Registration::investigation("mysql.jobs", ReadKind::Jobs), '
                     'Registration::investigation("mysql.check-constraints", '
                     'ReadKind::Snapshot(Recipe::Catalog(Kind::Checks)))')
            for entry, adapter, native, registrations in (
                ("unused()", bind, reader, reads),
                (install, "unused()", reader, reads),
                (install, bind, "#[cfg(test)] " + reader, reads),
                (install, bind, reader.replace("::Jobs", "::Other"), reads),
                (install, bind, reader, ""),
            ):
                with self.subTest(entry=entry, adapter=adapter, native=native, registrations=registrations):
                    write(registry + ".rs", entry)
                    write(registry + "/mysql.rs", adapter)
                    write("crates/engines/mysql/provider/src/lib.rs", native + "\n" + registrations)
                    with self.assertRaisesRegex(RuntimeError, "needs two provider owners"):
                        BOUNDARIES.verify_dataset_owners(root)
            write("crates/engines/mysql/provider/src/lib.rs", reader + "\n" + reads)
            BOUNDARIES.verify_dataset_owners(root)

    def test_installed_route_follows_only_the_imported_reader_and_its_driver(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def write(relative, text):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            registry = "crates/culprit-workspace/src/registry"
            write(registry + ".rs", "postgres::recipes::declarations()")
            write(registry + "/postgres.rs", "mod telemetry; impl Adapter { fn source() { recipes::open(driver, request) } }")
            write(registry + "/postgres/recipes.rs",
                  "use super::telemetry::{progress as bound}; "
                  "Registration { route: Route::Progress } Registration { route: Route::Work } "
                  "Self::Progress => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress), "
                  "Self::Work => { TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork) }, "
                  "Self::Progress | Self::Work => bound::source(driver, request),")
            write(registry + "/postgres/telemetry.rs", "mod progress;")
            module = registry + "/postgres/telemetry/progress.rs"
            delegated = ("fn source(driver: &Driver) { open(driver, request) } "
                         "fn open(driver: &Driver) { driver.read_focused(selection) }")
            native = "pub fn read_focused<Q>(&self, question: Q) {}"
            def acquired():
                return BOUNDARIES.installed_dataset_routes(root, "postgres", native, BOUNDARIES.RustSources(root))[1]
            for body in (delegated.replace("open(driver, request)", "unused(driver, request)"),
                         delegated.replace("driver.read_focused", "driver.read_other"),
                         delegated.replace("fn open", "#[cfg(test)] fn open")):
                write(module, body)
                self.assertFalse(acquired())
            write(module, delegated)
            self.assertEqual(acquired(), {"MaintenanceProgress", "CurrentRequestWork"})
            write(registry + "/postgres/telemetry.rs", "#[cfg(test)] mod progress;")
            self.assertFalse(acquired())

    def assert_installed_dataset(self, engine, dataset, mutations):
        root = BOUNDARIES.ROOT
        rust = BOUNDARIES.RustSources(root)
        files = list(BOUNDARIES.legacy_rust_files(root / "crates/engines" / engine / "provider/src"))

        def datasets():
            return BOUNDARIES.registered_capture_datasets(root, engine, files, rust)

        self.assertIn(dataset, datasets())
        for relative, old, new in mutations:
            with self.subTest(path=relative, old=old):
                path = root / relative
                unmodified = rust.read
                original = unmodified(path)
                self.assertIn(old, original.code)

                def modified(candidate):
                    if candidate == path:
                        return original._replace(code=original.code.replace(old, new))
                    return unmodified(candidate)

                with patch.object(rust, "read", side_effect=modified):
                    self.assertNotIn(dataset, datasets())

    def test_postgres_catalog_registration_reaches_the_protocol_dataset_through_the_host_binder(self):
        recipes = "crates/culprit-workspace/src/registry/postgres/recipes.rs"
        driver = "crates/engines/postgres/provider/src"
        knowledge = "crates/engines/postgres/knowledge/src"
        host = "crates/culprit-core/src/read_adapter/postgres.rs"
        self.assert_installed_dataset("postgres", "CheckConstraints", (
            (recipes, "CatalogDefinitionKind::Checks", "CatalogDefinitionKind::Other"),
            (recipes, "REGISTRATIONS.iter().map(Registration::descriptor)", "OTHER.iter().map(Registration::descriptor)"),
            (recipes, "route: Route::Snapshot(recipe)", "route: Route::Snapshot(other)"),
            (recipes, "Snapshot(recipe.dataset())", "Snapshot(other.dataset())"),
            (recipes, "registration.route.open(driver", "unused.route.open(driver"),
            (recipes, "driver.read_pages(", "driver.unused("),
            (recipes, "snapshot_source(driver, request, recipe)", "snapshot_source(driver, request, other)"),
            (recipes, "bound_source(reader, request)", "bound_source(other, request)"),
            ("crates/culprit-workspace/src/registry/postgres/telemetry.rs",
             "SnapshotSource::new(reader, PostgresPageBinding", "SnapshotSource::new(reader, OtherBinding"),
            (driver + "/capture.rs", "PostgresSnapshotReader::new(self.connector.clone(), recipe,",
             "PostgresSnapshotReader::new(self.connector.clone(), other,"),
            (driver + "/telemetry/paged.rs", "Self::with_request(io, request, profile)", "Self::with_request(io, other, profile)"),
            (driver + "/telemetry/paged.rs", "request.describe(&mut self.io", "other.describe(&mut self.io"),
            (knowledge + "/reads/paged.rs", "read: self.recipe,", "read: other,"),
            (knowledge + "/reads/paged.rs", "self.header(&meta, target, execution)", "other.header(&meta, target, execution)"),
            (knowledge + "/paged_capture.rs", "Self::Catalog(kind) => kind.into()", "Self::Catalog(kind) => unavailable()"),
            (knowledge + "/paged_capture.rs", "fn dataset<D>(", "fn unused<D>("),
            (knowledge + "/paged_capture.rs", "dataset: self.read.dataset()", "dataset: other.dataset()"),
            (host, "let snapshot = header.snapshot();", "let snapshot = other.snapshot();"),
            (host, "header.qualify(row)", "other.qualify(row)"),
            ("crates/culprit-protocol/src/dataset.rs",
             "CatalogDefinitionKind::Checks", "CatalogDefinitionKind::Other"),
        ))

    def test_yugabyte_uses_its_installed_knowledge_recipe_and_own_driver(self):
        driver = "crates/engines/yugabyte/provider/src/lib.rs"
        reader = "crates/engines/yugabyte/provider/src/paged.rs"
        knowledge = "crates/engines/yugabyte/knowledge/src"
        recipes = "crates/culprit-workspace/src/registry/yugabyte/recipes.rs"
        host = "crates/culprit-core/src/read_adapter/yugabyte.rs"
        self.assert_installed_dataset("yugabyte", "RetainedPlans", (
            ("crates/engines/yugabyte/knowledge/src/reads/recipes.rs", "Recipe::Plans", "Recipe::Other"),
            (driver, "pub use culprit_yugabyte_knowledge::reads::recipes;", "pub use other::recipes;"),
            (driver, "pub fn read_page_stream(", "pub fn unused("),
            (recipes, "REGISTRATIONS.iter().map(bind_descriptor)", "UNUSED.iter().map(bind_descriptor)"),
            (recipes, "open_route(registration.route", "open_route(unused.route"),
            (recipes, "driver.read_page_stream(recipe", "driver.read_page_stream(other"),
            (recipes, "Snapshot(recipe.dataset())", "Snapshot(other.dataset())"),
            (recipes, "SnapshotSource::new(native, YugabytePageBinding", "SnapshotSource::new(native, OtherBinding"),
            (knowledge + "/reads/recipes.rs", "route: Route::Snapshot(recipe)", "route: Route::Snapshot(other)"),
            (driver, "PageReader::new(self.connector.clone(), read,", "PageReader::new(self.connector.clone(), other,"),
            (reader, "connector.owner(), recipe,", "connector.owner(), other,"),
            (reader, "self.capture.describe(", "self.other.describe("),
            (reader, "self.capture.decode(", "self.other.decode("),
            (knowledge + "/reads/paged.rs", "port, owner, recipe, budget, baseline:", "port, owner, other, budget, baseline:"),
            (knowledge + "/reads/paged.rs", "read: self.recipe,", "read: other,"),
            (knowledge + "/reads/paged.rs", "query(self.recipe,", "query(other,"),
            (knowledge + "/reads/paged.rs", "Recipe::Plans => native::plans::query", "Recipe::Other => native::plans::query"),
            (knowledge + "/reads/paged.rs", "decode(self.recipe, row,", "decode(other, row,"),
            (knowledge + "/reads/paged.rs", "Recipe::Plans => native::plans::decode", "Recipe::Other => native::plans::decode"),
            (knowledge + "/paged_capture.rs", "mod evidence;", "mod unused;"),
            (knowledge + "/paged_capture.rs", "fn dataset<D>(", "fn unused<D>("),
            (knowledge + "/paged_capture.rs", "Self::Plans => DatasetFields::RetainedPlans", "Self::Plans => DatasetFields::Tables"),
            (knowledge + "/paged_capture/evidence.rs", "dataset: self.read.dataset()", "dataset: other.dataset()"),
            (host, "SourceObservation::paged(header.snapshot())", "SourceObservation::paged(other.snapshot())"),
            (host, "header.retained(row, description)", "other.retained(row, description)"),
        ))

    def test_paged_catalog_preserves_the_native_selection_and_header(self):
        knowledge = "crates/engines/mysql/knowledge/src"
        recipes = knowledge + "/reads/capture/recipes.rs"
        catalog = knowledge + "/read_request/catalog.rs"
        driver = "crates/engines/mysql/provider/src/telemetry/mod.rs"
        host = "crates/culprit-core/src/read_adapter/mysql.rs"
        self.assert_installed_dataset("mysql", "Sequences", (
            (recipes, "MysqlSnapshotKind::Catalog(native::catalog::Kind::Sequences)", "MysqlSnapshotKind::Catalog(native::catalog::Kind::Tables)"),
            (knowledge + "/read_request.rs", "mod catalog;", "mod unrelated;"),
            (catalog, "Kind::Sequences => DatasetFields::Sequences", "Kind::Sequences => DatasetFields::Tables"),
            (catalog, "Self::Snapshot(kind) => TelemetryCollection::Snapshot(kind.dataset())",
             "Self::Snapshot(kind) => TelemetryCollection::Snapshot(DatasetFields::Settings)"),
            (knowledge + "/reads/capture/paged.rs", "Self::Catalog(kind) => [Recipe::Catalog(kind)].into()",
             "Self::Catalog(kind) => [Recipe::Catalog(other)].into()"),
            (knowledge + "/read_request.rs", "mod selection;", "mod unused;"),
            (host, "declaration.kind.capture_selection(&request)", "other.kind.capture_selection(&request)"),
            (knowledge + "/read_request/selection.rs",
             "self.collection() != request.selection.collection()", "false"),
            (knowledge + "/read_request/selection.rs",
             "kind.plain_snapshot(&request.subject)", "other.plain_snapshot(&request.subject)"),
            (knowledge + "/read_request/selection.rs", "CaptureSelection::Paged(kind)", "CaptureSelection::Paged(other)"),
            (knowledge + "/reads/capture/paged.rs", "declared: kind.recipes()", "declared: other.recipes()"),
            (knowledge + "/reads/capture/paged.rs", "kind: self.kind,", "kind: other,"),
            (knowledge + "/reads/capture/paged.rs", "recipes: self.declared.clone()", "recipes: other.clone()"),
            (host, "if !header.accepts(&row.source, &row.record)", "if !other.accepts(&row.source, &row.record)"),
            (knowledge + "/reads/capture/paged.rs", "        self.kind\n", "        MysqlSnapshotKind::Settings\n"),
            (host, "dataset: header.kind().dataset()", "dataset: SnapshotDataset::Settings"),
            (driver, "paged_native_source(connector, kind, budget)", "paged_native_source(connector, other, budget)"),
            (driver, "read: PagedRead::new(kind, budget)", "read: PagedRead::new(other, budget)"),
        ))

    def test_mysql_host_selected_capture_requires_the_actual_knowledge_read_and_dispatch(self):
        driver = "crates/engines/mysql/provider/src/telemetry/mod.rs"
        recipes = "crates/engines/mysql/knowledge/src/reads/capture/recipes.rs"
        self.assert_installed_dataset("mysql", "NativeFailures", (
            (recipes, "ReadKind::Instance(InstanceRead::NativeFailures)", "ReadKind::Instance(InstanceRead::ThreadPool)"),
            (recipes, "kind: self.acquisition,", "kind: ReadKind::Jobs,"),
            ("crates/engines/mysql/knowledge/src/read_request/catalog.rs",
             "Self::NativeFailures => DatasetFields::NativeFailures", "Self::NativeFailures => DatasetFields::Operational"),
            ("crates/engines/mysql/knowledge/src/read_request/selection.rs",
             "CaptureSelection::Instance { identity: resource.clone(), read }",
             "CaptureSelection::Instance { identity: resource.clone(), read: InstanceRead::ThreadPool }"),
            ("crates/engines/mysql/knowledge/src/read_request/catalog.rs",
             "Self::Instance(read) => TelemetryCollection::Snapshot(read.dataset())",
             "Self::Instance(read) => TelemetryCollection::Snapshot(DatasetFields::Operational)"),
            ("crates/engines/mysql/knowledge/src/read_request/catalog.rs",
             "selector: bind(self.kind)", "selector: bind(ReadKind::Jobs)"),
            ("crates/culprit-core/src/read_adapter/mysql.rs",
             "mysql_read_selector(declaration.kind).matches(request)", "unrelated.matches(request)"),
            ("crates/engines/mysql/knowledge/src/read_request/selection.rs",
             "!self.accepts_subject(&request.subject)", "false"),
            ("crates/engines/mysql/knowledge/src/read_request/selection.rs",
             "CollectionSubject::Shared { resource } = subject", "CollectionSubject::Shared { resource } = other"),
            ("crates/culprit-core/src/read_adapter/mysql.rs",
             "TelemetryCollection::Snapshot(read.dataset())", "TelemetryCollection::Snapshot(SnapshotDataset::Operational)"),
            ("crates/engines/mysql/provider/src/telemetry/mod.rs",
             "instance::source(connector, identity, read, budget)",
             "instance::source(connector, identity, InstanceRead::ThreadPool, budget)"),
            ("crates/engines/mysql/provider/src/telemetry/instance.rs",
             "open::<NativeFailures>", "open::<ThreadPool>"),
            (recipes, "REGISTRATIONS.iter().map(Registration::declaration)", "UNUSED.iter().map(Registration::declaration)"),
            (driver, "recipes::read_declarations()", "recipes::other()"),
            ("crates/engines/mysql/provider/src/telemetry/instance.rs",
             "InstanceRead::NativeFailures", "InstanceRead::Other"),
            ("crates/culprit-workspace/src/registry/mysql.rs",
             "prepare_mysql_capture(request, &declared_reads()", "prepare_mysql_capture(request, &unused()"),
        ))

    def test_streamed_catalog_ownership_requires_the_registered_concrete_reader_and_installed_binding(self):
        root = BOUNDARIES.ROOT
        rust = BOUNDARIES.RustSources(root)
        telemetry = "crates/engines/mssql/provider/src/telemetry/"
        workspace = "crates/culprit-workspace/src/registry/"
        binding = "crates/culprit-core/src/facts/mssql/catalog_capture.rs"
        declaration = "crates/engines/mssql/knowledge/src/catalog/capture.rs"
        native_recipes = "crates/engines/mssql/knowledge/src/capture_recipes.rs"
        def datasets():
            return BOUNDARIES.installed_streamed_datasets(root, "mssql", rust, "catalog")

        self.assertIn("CheckConstraints", datasets())
        for relative, old, new in (
            (workspace + "mssql/recipes.rs", "registrations().map(Registration::descriptor)",
             "uninstalled().map(Registration::descriptor)"),
            (workspace + "mssql/recipes.rs", "REGISTRATIONS.iter().chain(", "UNINSTALLED.iter().chain("),
            (workspace + "mssql/recipes.rs", "native::CHECK_CONSTRAINTS", "native::OTHER"),
            (workspace + "mssql/recipes.rs", "native.guard else", "other.guard else"),
            (native_recipes, "CatalogRead::CheckConstraints", "CatalogRead::Other"),
            (native_recipes, "GuardedRead::Catalog(read)", "GuardedRead::Catalog(other)"),
            (binding, "catalog::capture::", "catalog::other::"),
            (binding, "read.dataset(", "read.obsolete_dataset("),
            (binding, "plain_snapshot(catalog_dataset(read))", "plain_snapshot(other(read))"),
            (binding, "dataset: catalog_dataset(header.read)", "dataset: other(header.read)"),
            (declaration, "impl CatalogRead {", "impl RetiredCatalogRead {"),
            (declaration, "Self::CheckConstraints => DatasetFields::CheckConstraints",
             "Self::CheckConstraints => DatasetFields::ForeignKeys"),
            (telemetry + "streamed/catalog.rs", "reader!(check_constraints::CheckConstraints)", "reader!(unused::Other)"),
            (telemetry + "streamed/catalog.rs", "read_budget(read, budget)", "read_budget(other, budget)"),
            (telemetry + "streamed/catalog.rs", "bounded.clone(), profile", "budget.clone(), profile"),
            (telemetry + "streamed/catalog.rs", "from_reader(io, read, bounded", "from_reader(other, read, bounded"),
            (telemetry + "streamed/catalog.rs", "from_reader(io, read, bounded", "from_reader(io, read, budget"),
            (telemetry + "streamed/catalog.rs", "CatalogDeclaration::new($recipe", "CatalogDeclaration::new(other"),
            (telemetry + "streamed/catalog.rs", "StreamReader::bind(io,", "StreamReader::bind(other,"),
            (telemetry + "streamed/catalog.rs", "CatalogCapture as CatalogDeclaration", "Other as CatalogDeclaration"),
            ("crates/engines/mssql/knowledge/src/catalog/reads/capture/check_constraints.rs",
             "const READ: CatalogRead = CatalogRead::CheckConstraints",
             "const READ: CatalogRead = CatalogRead::Other"),
            (workspace + "mssql/catalog.rs", "self.0.open_catalog(read", "self.0.unused(read"),
            (workspace + "mssql/catalog.rs", "prepare_catalog_capture(request, read)",
             "prepare_catalog_capture(request, read, map_work)"),
            (workspace + "mssql/catalog.rs", "SnapshotSource::new(native, binding, request)",
             "SnapshotSource::new(other, binding, request)"),
            (workspace + "mssql/catalog.rs", "SnapshotSource::new(native, binding, request)",
             "SnapshotSource::new(native, other, request)"),
            (workspace + "mssql/catalog.rs", "SnapshotSource::new(native, binding, request)",
             "SnapshotSource::new(native, binding, request, map_work)"),
            (workspace + "mssql.rs", "self.catalog_source(read", "self.unused(read"),
            ("crates/culprit-workspace/src/registry.rs", "mssql::recipes::declarations()",
             "empty_catalog()"),
        ):
            with self.subTest(relative=relative):
                path = root / relative
                original = rust.read(path)
                self.assertIn(old, original.code)
                unmodified = rust.read
                def modified(candidate):
                    if candidate == path:
                        return original._replace(code=original.code.replace(old, new))
                    return unmodified(candidate)
                with patch.object(rust, "read", side_effect=modified):
                    self.assertNotIn("CheckConstraints", datasets())

    def test_focused_work_requires_the_registered_reader_and_its_host_projection(self):
        native = "crates/engines/mssql/provider/src/"
        host = "crates/culprit-workspace/src/registry/mssql.rs"
        projection = "crates/culprit-core/src/facts/mssql/current_work_capture.rs"
        frame = "crates/culprit-core/src/read_adapter/request_work.rs"
        capture = "crates/culprit-protocol/src/source_observation/capture.rs"
        self.assert_frozen_dataset_route("CurrentRequestWork", (
            (host, "TelemetryRequest::Ordinary(request)", "TelemetryRequest::Other(request)"),
            (host, "self.ordinary_source(request)", "self.unregistered_source(request)"),
            (host, "self.ordinary_source(request)", "self.ordinary_source(other)"),
            ("crates/culprit-workspace/src/registry/mssql/recipes.rs", "Constructor::Frozen(MssqlFrozenKind::CurrentRequestWork)",
             "Constructor::Frozen(MssqlFrozenKind::Other)"),
            (host, "self.current_work_source(&request", "self.other_source(&request"),
            (host, "self.0.open_current_work(", "self.0.unused("),
            (host, "prepare_current_work_capture(request)", "prepare_current_work_capture(request, map_work)"),
            (host, "FrozenSource::from_binding(reader, binding)", "FrozenSource::from_binding(other, binding)"),
            (host, "FrozenSource::from_binding(reader, binding)", "FrozenSource::from_binding(reader, other)"),
            (host, "FrozenSource::from_binding(reader, binding)",
             "FrozenSource::from_binding(reader, binding, map_work)"),
            (projection, "FrozenBinding<NativeCurrentWorkRead>", "FrozenBinding<OtherRead>"),
            (projection, "request: &CollectionRequest)", "request: &CollectionRequest, map_work: fn(OtherMetrics))"),
            (projection, "FrozenBinding::new(request.clone(), bind_current_work_read)",
             "{let _ = FrozenBinding::new(request.clone(), bind_current_work_read); FrozenBinding::new(request.clone(), bind_other)}"),
            (projection, "FrozenBinding::new(request.clone(), bind_current_work_read)",
             "FrozenBinding::new(request.clone(), bind_current_work_read, |work| map_work(work))"),
            (projection, "FrozenBinding::new(request.clone(), bind_current_work_read)",
             "FrozenBinding::new(other, bind_current_work_read)"),
            (native + "telemetry/mod.rs", "current_request_work::open as open_current_work",
             "other::open as open_current_work"),
            (native + "telemetry/current_request_work.rs", "Reader::new(reader, origin)", "Reader::new(other, origin)"),
            (native + "telemetry/current_request_work.rs", "Reader::new(reader, origin)", "Reader::new(reader, other)"),
            (native + "telemetry/held.rs", "HeldCapture::new(reader, request)", "HeldCapture::new(other, request)"),
            (native + "telemetry/held.rs", "self.0.observe().await", "self.0.unused().await"),
            ("crates/engines/mssql/knowledge/src/activity/reads/held/telemetry.rs",
             "self.request.observe(&mut self.reader)", "self.request.observe(&mut self.other)"),
            ("crates/engines/mssql/knowledge/src/activity/reads/held/telemetry/statements.rs",
             "type Frame = NativeCurrentWorkRead", "type Frame = OtherRead"),
            ("crates/engines/mssql/knowledge/src/activity/reads/held/telemetry/statements.rs",
             "reader.read_current_request_work(self.as_origin())", "reader.read_current_request_work(other)"),
            (projection, "FrozenBinding::new(request.clone(), bind_current_work_read",
             "FrozenBinding::new(request.clone(), bind_other_read"),
            (projection, "database_request_focus(SnapshotDataset::CurrentRequestWork)",
             "database_request_focus(SnapshotDataset::Other)"),
            (projection, "current_work_frame(captured)", "current_work_frame(other)"),
            (projection, "Some(Box::new(focus.clone()))", "None"),
            (frame, "Some(snapshot.profile)", "None"),
            (frame, "snapshot.observations,", "other,"),
            (frame, "context.observed_until,", "context.observed_from,"),
            (capture, "header.profile.is_some()", "header.profile.is_none()"),
            (capture, "DatasetFields::CurrentRequestWork", "DatasetFields::Other"),
            (capture, "Self::focused_request(snapshot, header)", "Self::focused_request(snapshot, other)"),
        ))

    def test_native_failures_requires_the_installed_extended_events_capture(self):
        native = "crates/engines/mssql/provider/src/"
        host = "crates/culprit-workspace/src/registry/mssql"
        projection = "crates/culprit-core/src/facts/mssql/extended_events_capture.rs"
        self.assert_frozen_dataset_route("NativeFailures", (
            (host + "/recipes.rs", "Constructor::Frozen(MssqlFrozenKind::ExtendedEvents)",
             "Constructor::Frozen(MssqlFrozenKind::Other)"),
            (host + ".rs", "self.0.open_extended_events(", "self.0.open_other("),
            (host + ".rs", "::prepare_extended_events_capture(", "::prepare_other_capture("),
            (native + "lib.rs", "native_failures::open(self.pool.clone()", "other::open(self.pool.clone()"),
            (native + "native_failures.rs", "Box::new(FrozenReader::bind", "Box::new(OtherReader::bind"),
            (native + "native_failures.rs", "FrozenReader::bind(io, capture)", "FrozenReader::bind(other, capture)"),
            (native + "native_failures.rs", "let capture = Capture::new", "let capture = Other::new"),
            (native + "read/frozen.rs", "observe(&mut self.io)", "observe(&mut unused_io)"),
            ("crates/engines/mssql/knowledge/src/native_failures/reads.rs",
             "type Frame = ExtendedEventsFrame", "type Frame = OtherFrame"),
            (projection, "let capture = bind_extended_events(frame)", "let capture = bind_other(frame)"),
            (projection, "Ok(capture)", "Ok(other)"),
            (projection, "Ok(capture)\n    })", "Ok(capture)\n    }, map_work)"),
            (projection, "dataset: SnapshotDataset::NativeFailures", "dataset: SnapshotDataset::Other"),
        ))

    def test_cleanup_requires_the_installed_session_reader_and_forwarded_frame(self):
        native = "crates/engines/mssql/provider/src/telemetry/cleanup.rs"
        host = "crates/culprit-workspace/src/registry/mssql"
        projection = "crates/culprit-core/src/facts/mssql/cleanup_capture.rs"
        self.assert_frozen_dataset_route("Cleanup", (
            (host + "/recipes.rs", "Constructor::Frozen(MssqlFrozenKind::Cleanup)", "Constructor::Frozen(MssqlFrozenKind::Other)"),
            (host + ".rs", "FrozenSource::from_binding(reader, binding)", "FrozenSource::from_binding(other, binding)"),
            (native, "Ok(from_reader(io, host", "Ok(other_reader(io, host"),
            (native, "Ok(from_reader(io, host", "Ok(from_reader(unused, host"),
            (native, "Box::new(FrozenReader::bind", "Box::new(OtherReader::bind"),
            (native, "bind(io, capture)", "bind(io, other)"),
            (native, "operations::reads::cleanup::Capture", "operations::reads::cleanup::Other"),
            ("crates/engines/mssql/knowledge/src/operations/reads/cleanup.rs",
             "type Frame = CleanupRead", "type Frame = OtherFrame"),
            (projection, "|read, _| bind_cleanup(read)", "|read, _| bind_cleanup(other)"),
            (projection, "|read, _| bind_cleanup(read)", "|read, _| bind_cleanup(read), map_work"),
            (projection, "dataset: SnapshotDataset::Cleanup", "dataset: SnapshotDataset::Other"),
        ))

    def test_frozen_replication_keeps_the_bound_session_and_native_frame(self):
        reader = "crates/engines/mssql/provider/src/telemetry/replication.rs"
        native = "crates/engines/mssql/knowledge/src/replication/reads/capture.rs"
        projection = "crates/culprit-core/src/facts/mssql/replication_capture.rs"
        self.assert_frozen_dataset_route("Replication", (
            ("crates/culprit-workspace/src/registry/mssql.rs", "mod catalog;", "mod retired;"),
            ("crates/culprit-workspace/src/registry/mssql/catalog.rs",
             "self.0.open_replication(&request.budget", "self.0.open_retired(&request.budget"),
            (reader, "ReadSession::bounded_collection(pool,", "ReadSession::bounded_collection(other,"),
            (reader, "FrozenReader::bind(io, Capture::new", "FrozenReader::bind(other, Capture::new"),
            (reader, "Capture::new(limit", "Other::new(limit"),
            (native, "type Frame = ReplicationFrame", "type Frame = OtherFrame"),
            (projection, "|frame, _| bind_replication_frame(frame)", "|frame, _| bind_replication_frame(other)"),
            (projection, "dataset: SnapshotDataset::Replication", "dataset: SnapshotDataset::Other"),
        ))

    def test_job_capture_reaches_the_registered_inventory_via_its_own_session(self):
        reader = "crates/engines/mssql/provider/src/jobs.rs"
        native = "crates/engines/mssql/knowledge/src/agent_jobs/reads/inventory.rs"
        projection = "crates/culprit-core/src/facts/mssql/agent_capture.rs"
        self.assert_frozen_dataset_route("Jobs", (
            (reader, "reads::inventory::Capture", "reads::other::Capture"),
            (reader, "FrozenReader::bind(io, capture)", "FrozenReader::bind(other, capture)"),
            (native, "capture(io, ReadSubject::Selected", "capture(other, ReadSubject::Selected"),
            (projection, "FrozenBinding::new(request.clone(), bind_agent_read)",
             "FrozenBinding::new(request.clone(), unrelated)"),
            (projection, "dataset: SnapshotDataset::Jobs", "dataset: SnapshotDataset::Other"),
        ))

    def test_secondary_recovery_requires_the_original_point_and_returned_source_read(self):
        native = "crates/engines/mssql/provider/src/telemetry/readable_secondary_recovery.rs"
        host = "crates/culprit-workspace/src/registry/mssql.rs"
        projection = "crates/culprit-core/src/facts/mssql/recovery_capture.rs"
        source = "crates/culprit-core/src/telemetry/readable_secondary_recovery"
        held = "crates/engines/mssql/knowledge/src/activity/reads/held/telemetry"
        reads = "crates/culprit-core/src/telemetry/source_read/"
        protocol = "crates/culprit-protocol/src/"
        self.assert_frozen_dataset_route("ReadableSecondaryRecovery", (
            (host, "let binding = prepare_recovery_capture(request)?;\n        let reader = self.0.open_recovery(origin, scope, &request.budget, guard.clone())?;\n        let source = FrozenSource::from_binding(reader, binding)?;",
             "let binding = prepare_recovery_capture(request)?;\n        let reader = self.0.open_recovery(origin, scope, &request.budget, guard.clone())?;\n        let source = FrozenSource::from_binding(other, binding)?;"),
            (native, "let request = RecoveryRequest", "let request = OtherRequest"),
            (native, "Reader::new(reader, request)", "Reader::new(other, request)"),
            (native, "Reader::new(reader, request)", "Reader::new(reader, unused)"),
            (held + ".rs", "Ok(frame)", "Ok(other)"),
            (held + ".rs", "mod recovery;", "mod unused;"),
            (held + "/recovery.rs", "type Frame = RecoveryRead", "type Frame = OtherFrame"),
            (held + "/recovery.rs", "Ok((captured, proof))", "Ok((other, proof))"),
            (projection, "let point = bind_recovery_point(read,", "let point = bind_recovery_point(other,"),
            (projection, "bind_recovery_point(read, focus)", "bind_recovery_point(read, unrelated)"),
            (projection, "read.bind_original(focus.", "other.bind_original(focus."),
            (projection, "read.bind_original(focus.", "read.bind_original(unrelated."),
            (projection, "recovery_source_read(point, focus)", "recovery_source_read(other, focus)"),
            (projection, "records: vec![record]", "records: vec![other]"),
            (source + ".rs", "let fact = point.into()", "let fact = other.into()"),
            ("crates/culprit-core/src/facts/mssql.rs", "MssqlFact::ReadableSecondaryRecovery(Box::new(point))",
             "MssqlFact::ReadableSecondaryRecovery(Box::new(other))"),
            (source + ".rs", "|fact| fact.recovery_window()", "|fact| other.recovery_window()"),
            ("crates/culprit-core/src/facts/ask.rs", "(recovery, $($ask:tt)+) => { ask!(@ [Mssql Postgres]",
             "(recovery, $($ask:tt)+) => { ask!(@ [Postgres]"),
            ("crates/engines/mssql/knowledge/src/facts.rs",
             "Self::ReadableSecondaryRecovery(point) => point.verified_window()",
             "Self::ReadableSecondaryRecovery(point) => other.verified_window()"),
            (source + ".rs", "fact.recovery_window().ok_or_else", "other.recovery_window().ok_or_else"),
            (source + ".rs", "let context = window.context()", "let context = other.context()"),
            (source + ".rs", "focus.snapshot_description(SourceReadQuestion::ReadableSecondaryRecovery",
             "focus.snapshot_description(SourceReadQuestion::Other"),
            (reads + "question.rs", "Self::ReadableSecondaryRecovery => QuestionDefinition::secondary_recovery()",
             "Self::Other => QuestionDefinition::secondary_recovery()"),
            (protocol + "secondary_recovery.rs", "dataset: crate::DatasetFields::ReadableSecondaryRecovery",
             "dataset: crate::DatasetFields::Other"),
            (reads + "scope.rs", "self.question != native", "self.question != other"),
            (reads + "scope.rs", "Snapshot(contract) = native.definition()", "Snapshot(contract) = other.definition()"),
            (reads + "scope.rs", "contract.single_source(&context, coverage)", "other.single_source(&context, coverage)"),
            (reads + "scope.rs", "source_read(snapshot, native,", "source_read(other, native,"),
            (reads + "scope.rs", "source_read(snapshot, native,", "source_read(snapshot, other,"),
            (protocol + "source_read/policy.rs", "single_source(self.dataset, context,", "single_source(other, context,"),
            (protocol + "snapshot.rs", "let snapshot = Self {\n            dataset,",
             "let snapshot = Self {\n            dataset: other,"),
            (source + ".rs", "Ok((description, record))", "Ok((description, other))"),
        ))

    def assert_frozen_dataset_route(self, dataset, mutations):
        root = BOUNDARIES.ROOT
        rust = BOUNDARIES.RustSources(root)
        def acquired():
            return BOUNDARIES.installed_frozen_datasets(root, "mssql", rust)

        self.assertIn(dataset, acquired())
        for relative, old, new in mutations:
            with self.subTest(relative=relative, change=old):
                path = root / relative
                original = rust.read(path)
                self.assertIn(old, original.code)
                read = rust.read
                with patch.object(rust, "read", side_effect=lambda p: (
                    original._replace(code=original.code.replace(old, new)) if p == path else read(p)
                )):
                    self.assertNotIn(dataset, acquired())

    def test_retained_plan_source_needs_the_installed_cache_binding_and_its_imported_native_reader(self):
        root = BOUNDARIES.ROOT
        rust = BOUNDARIES.RustSources(root)
        native = root / "crates/engines/mssql/provider/src/telemetry/streamed/cache.rs"
        host = root / "crates/culprit-workspace/src/registry/mssql/cache.rs"
        binding = root / "crates/culprit-core/src/facts/mssql/cache_capture.rs"
        declaration = root / "crates/engines/mssql/knowledge/src/plan_capture/cache.rs"
        def datasets():
            return BOUNDARIES.installed_streamed_datasets(root, "mssql", rust, "cache")
        self.assertIn("RetainedPlans", datasets())
        for path, old, new in (
            (native, "retained_definitions::RetainedPlans", "unused"),
            (native, "plan_capture::cache::", "plan_capture::other::"),
            (binding, "plan_capture::cache::", "plan_capture::other::"),
            (binding, "plain_snapshot(cache_dataset(read))", "plain_snapshot(other(read))"),
            (binding, "dataset: cache_dataset(header.read)", "dataset: other(header.read)"),
            (binding, "match read.native_dataset()", "match read.obsolete_dataset()"),
            (binding, "NativeDataset::Mssql(native)", "NativeDataset::Foreign(native)"),
            (binding, "None => SnapshotDataset::RetainedPlans", "None => SnapshotDataset::Operational"),
            (declaration, "impl CacheRead {", "impl RetiredCacheRead {"),
            (declaration, "Self::RetainedPlans => None", "Self::RetainedPlans => Some(MssqlDataset::CachedRuntime)"),
            (native, "reader!(RetainedPlans)", "unused"),
            (host, "CacheBinding::admit", "OtherBinding::admit"),
            (host, "CacheBinding::admit(request, read)", "CacheBinding::admit(request, read, map_work)"),
            (host, "SnapshotSource::new(reader, binding, request)", "SnapshotSource::new(reader, other, request)"),
            (host, "SnapshotSource::new(reader, binding, request)", "SnapshotSource::new(other, binding, request)"),
            (host, "SnapshotSource::new(reader, binding, request)",
             "SnapshotSource::new(reader, binding, request, map_work)"),
        ):
            with self.subTest(path=path, old=old):
                unmodified = rust.read
                original = unmodified(path)
                self.assertIn(old, original.code)
                def modified(candidate):
                    return original._replace(code=original.code.replace(old, new)) if candidate == path else unmodified(candidate)
                with patch.object(rust, "read", side_effect=modified):
                    self.assertNotIn("RetainedPlans", datasets())

    def test_direct_capture_route_requires_both_registration_and_native_dispatch(self):
        describe = "Self::Progress => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress)"
        registration = 'Registration { id: "local.progress", route: Route::Progress }'
        dispatch = "Self::Progress => { driver.read_progress(origin) }"
        provider = "pub fn read_progress(&self) {}"
        def acquired(*parts):
            return BOUNDARIES.installed_capture_datasets(" ".join(parts), provider)
        self.assertEqual(acquired(describe, registration, dispatch), {"MaintenanceProgress"})
        self.assertFalse(acquired(describe, dispatch))
        self.assertFalse(acquired(describe, registration, dispatch.replace("read_progress", "read_other")))
        self.assertFalse(acquired(describe, registration.replace("Route::Progress", "Route::Other"), dispatch))

    def test_actual_repository_passes_semantic_boundaries(self):
        with redirect_stdout(StringIO()):
            BOUNDARIES.verify_semantic_boundaries(BOUNDARIES.ROOT)

    def test_provider_readers_must_use_declared_source_descriptors(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = root / "crates/engines/example/provider/src"
            provider.mkdir(parents=True)
            (provider / "sources.rs").write_text("pub const LISTED: Source = Source { name, reads, delivers };")
            reader = provider / "reader.rs"
            reader.write_text("let source = culprit_core::Source {\n name: id, ..LISTED };")
            with self.assertRaisesRegex(RuntimeError, "ad hoc Source descriptor"):
                BOUNDARIES.verify_semantic_boundaries(root)
            reader.write_text("coverage.source_failed(&LISTED, error);")
            with redirect_stdout(StringIO()):
                BOUNDARIES.verify_semantic_boundaries(root)

    def test_check_id_switches_source_literals_fail_open_archive_and_engine_leaks_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with redirect_stdout(StringIO()):
                BOUNDARIES.verify_semantic_boundaries(root)

            refine = root / "crates/culprit-checks/src/refine/coverage.rs"
            refine.parent.mkdir(parents=True)
            refine.write_text('fn bad(f: &Finding) -> bool { f.check == "heavy-query" }\n')
            with self.assertRaisesRegex(RuntimeError, "check-ID string switch forbidden"):
                BOUNDARIES.verify_semantic_boundaries(root)
            refine.unlink()

            diag = root / "crates/culprit-core/src/telemetry/diagnostics/source.rs"
            diag.parent.mkdir(parents=True)
            diag.write_text('const BAD: &str = "postgres-cleanup";\n')
            with self.assertRaisesRegex(RuntimeError, "raw provider source literal"):
                BOUNDARIES.verify_semantic_boundaries(root)
            diag.unlink()

            archive_ts = root / "app/src/lib/api/archive-web.ts"
            archive_ts.parent.mkdir(parents=True)
            archive_ts.write_text("import { demoApi } from '../demo';\n")
            with self.assertRaisesRegex(RuntimeError, "cannot delegate to demoApi"):
                BOUNDARIES.verify_semantic_boundaries(root)
            archive_ts.unlink()

            exec_rs = root / "crates/culprit-workspace/src/execution.rs"
            exec_rs.parent.mkdir(parents=True)
            self.write_execution_violation(exec_rs, "fn bad(e: Engine) -> bool { e == Engine::Mssql }")
            with self.assertRaisesRegex(RuntimeError, r"culprit-workspace: 1 Engine:: reference \(ratchet ceiling 0\)"):
                BOUNDARIES.verify_semantic_boundaries(root)
            exec_rs.unlink()

            live_tsx = root / "app/src/views/Live.tsx"
            live_tsx.parent.mkdir(parents=True)
            live_tsx.write_text('export const ok = (engine: string) => engine === "postgres";\n')
            with self.assertRaisesRegex(RuntimeError, "engine === switch"):
                BOUNDARIES.verify_semantic_boundaries(root)
            live_tsx.unlink()

            mssql_view = root / "app/src/views/mssql/Panel.tsx"
            mssql_view.parent.mkdir(parents=True)
            mssql_view.write_text('export const ok = (engine: string) => engine === "mssql";\n')
            with redirect_stdout(StringIO()):
                BOUNDARIES.verify_semantic_boundaries(root)
            mssql_view.unlink()

            shared_comp = root / "app/src/components/Shared.tsx"
            shared_comp.parent.mkdir(parents=True)
            shared_comp.write_text('export const bad = (fact: { kind: string }) => fact.kind === "mssql-agent-job";\n')
            with self.assertRaisesRegex(RuntimeError, "engine-specific facts outside views/<engine>/"):
                BOUNDARIES.verify_semantic_boundaries(root)
            shared_comp.unlink()

            shared_check = root / "crates/culprit-checks/src/checks/queries/heavy_query.rs"
            shared_check.parent.mkdir(parents=True)
            shared_check.write_text("fn bad(e: Engine) -> bool { e == Engine::Mssql }\n")
            with self.assertRaisesRegex(RuntimeError, "references Engine:: outside <engine>/"):
                BOUNDARIES.verify_semantic_boundaries(root)
            shared_check.write_text("fn bad(s: &Snapshot) { let _ = culprit_core::facts::mssql::suspect_pages(s); }\n")
            with self.assertRaisesRegex(RuntimeError, "references engine-specific facts outside <engine>/"):
                BOUNDARIES.verify_semantic_boundaries(root)
            shared_check.unlink()

            unsettled = root / "crates/engines/postgres/provider/src/live.rs"
            unsettled.parent.mkdir(parents=True)
            unsettled.write_text("async fn bad() { connect_unsettled_for_test().await; }\n")
            with self.assertRaisesRegex(RuntimeError, "connect_unsettled_for_test forbidden"):
                BOUNDARIES.verify_semantic_boundaries(root)
            unsettled.unlink()

            retired = root / "crates/culprit-core/src/legacy.rs"
            retired.parent.mkdir(parents=True, exist_ok=True)
            retired.write_text("pub enum JobsSnapshot {}\n")
            with self.assertRaisesRegex(RuntimeError, "JobsSnapshot is retired"):
                BOUNDARIES.verify_semantic_boundaries(root)
            retired.unlink()

            native_fact = root / "crates/culprit-core/src/facts/mssql.rs"
            native_fact.parent.mkdir(parents=True, exist_ok=True)
            native_fact.write_text("pub enum MssqlFact {}\n")
            with self.assertRaisesRegex(RuntimeError, "must bind MssqlFact to its Knowledge declaration"):
                BOUNDARIES.verify_semantic_boundaries(root)
            native_owner = root / "crates/engines/mssql/knowledge"
            native_owner.joinpath("src").mkdir(parents=True)
            native_owner.joinpath("Cargo.toml").write_text('[package]\nname = "culprit-mssql"\n')
            native_owner.joinpath("src/lib.rs").write_text("pub mod facts;\n")
            native_owner.joinpath("src/facts.rs").write_text("pub enum MssqlFact<Host> { Receipt(Host) }\n")
            native_fact.write_text("pub type MssqlFact = culprit_mssql::facts::MssqlFact<Receipt>;\n")
            BOUNDARIES.verify_engine_fact_catalogs(root, BOUNDARIES.RustSources(root))
            native_fact.unlink()

            untagged = root / "crates/culprit-core/src/observation.rs"
            untagged.parent.mkdir(parents=True, exist_ok=True)
            untagged.write_text("#[serde(untagged)]\npub enum ObservationBody {}\n")
            with self.assertRaisesRegex(RuntimeError, r"serde\(untagged\) forbidden"):
                BOUNDARIES.verify_semantic_boundaries(root)
            untagged.unlink()

            shared_ui_type = root / "app/src/components/Portable.tsx"
            shared_ui_type.parent.mkdir(parents=True, exist_ok=True)
            shared_ui_type.write_text("export type Leak = MssqlExtendedEventObservation;\n")
            with self.assertRaisesRegex(RuntimeError, "engine-prefixed type outside views/<engine>/"):
                BOUNDARIES.verify_semantic_boundaries(root)
            shared_ui_type.unlink()

            # Top-of-file `#[cfg(test)] mod tests;` must NOT hide production code below it.
            core_leak = root / "crates/culprit-core/src/redact/mod.rs"
            core_leak.parent.mkdir(parents=True, exist_ok=True)
            core_leak.write_text(
                "#[cfg(test)]\nmod tests;\n"
                "pub fn prod_leak(fact: &EngineFact) -> bool { matches!(fact, EngineFact::Mssql(_)) }\n"
            )
            with self.assertRaisesRegex(RuntimeError, "references engine-specific facts outside <engine>/"):
                BOUNDARIES.verify_semantic_boundaries(root)
            core_leak.unlink()

            # `facts/mod.rs` may delegate 6-way on `EngineFact`, never inspect `<Engine>Fact::<Variant>`.
            facts_mod = root / "crates/culprit-core/src/facts/mod.rs"
            facts_mod.parent.mkdir(parents=True, exist_ok=True)
            facts_mod.write_text(
                "pub fn bad(fact: &EngineFact) -> bool { matches!(fact, EngineFact::Mssql(MssqlFact::AgentJobs { .. })) }\n"
            )
            with self.assertRaisesRegex(RuntimeError, "inspects <Engine>Fact variants directly"):
                BOUNDARIES.verify_semantic_boundaries(root)
            facts_mod.unlink()

            # Cross-engine fact leak inside an `<engine>/` directory is rejected.
            cross_engine = root / "crates/culprit-checks/src/pipeline/mssql/cleanup.rs"
            cross_engine.parent.mkdir(parents=True, exist_ok=True)
            cross_engine.write_text("fn bad(f: PostgresFact) { let _ = f; }\n")
            with self.assertRaisesRegex(RuntimeError, "references foreign engine fact"):
                BOUNDARIES.verify_semantic_boundaries(root)
            cross_engine.unlink()

            # Adding a single-engine variant to ObservationBody or SourceObservation is rejected.
            obs_rs = root / "crates/culprit-core/src/observation.rs"
            obs_rs.parent.mkdir(parents=True, exist_ok=True)
            declared = "pub enum ObservationBody {\n    Space,\n    DeclaredSample(DeclaredSample),\n}\n"
            obs_rs.write_text(declared + "pub enum DeclaredSample {\n    SuspectPages(SuspectPageSample),\n}\n")
            BOUNDARIES.verify_semantic_boundaries(root)
            obs_rs.write_text(declared + "pub enum DeclaredSample {\n    ConfiguredLogRateLimits,\n}\n")
            with self.assertRaisesRegex(RuntimeError, "adds non-portable variant.*DeclaredSample"):
                BOUNDARIES.verify_semantic_boundaries(root)
            obs_rs.write_text("pub enum ObservationBody {\n    Space,\n    ConfiguredLogRateLimits,\n}\n")
            with self.assertRaisesRegex(RuntimeError, "adds non-portable variant"):
                BOUNDARIES.verify_semantic_boundaries(root)
            obs_rs.unlink()

            src_obs = root / "crates/culprit-core/src/telemetry/observation.rs"
            src_obs.parent.mkdir(parents=True, exist_ok=True)
            src_obs.write_text("pub enum SourceObservation {\n    Snapshot,\n    FocusedRequestMemory,\n}\n")
            with self.assertRaisesRegex(RuntimeError, "adds non-portable variant"):
                BOUNDARIES.verify_semantic_boundaries(root)
            src_obs.unlink()

            framing = root / "crates/culprit-protocol/src/capture.rs"
            framing.parent.mkdir(parents=True, exist_ok=True)
            for module, name in (
                ("source_observation", "SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>"),
                ("source_observation", "SourceObservationEnvelope<'a, Dataset, Scope>"),
                ("collection_selection", "CollectionSelection<D, Row, Target, Focus, Execution>"),
                ("collection_selection", "SnapshotInput<Row, Target>"),
            ):
                with self.subTest(name=name):
                    path = framing.with_name(module + ".rs")
                    path.write_text(f"pub enum {name} {{\n    PerEngineDetails,\n}}\n")
                    with self.assertRaisesRegex(RuntimeError, r"adds non-portable variant.*" + name.split("<")[0]):
                        BOUNDARIES.verify_semantic_boundaries(root)
                    path.unlink()
            for name in ("CollectionReadFields<R, C>", "SourceCompletionFields<Q, S, H>", "ObservationFrame"):
                with self.subTest(name=name):
                    framing.write_text(f"pub enum {name} {{\n    PerEngineDetails,\n}}\n")
                    with self.assertRaisesRegex(RuntimeError, r"adds non-portable variant.*" + name.split("<")[0]):
                        BOUNDARIES.verify_semantic_boundaries(root)


class NativeFailureTextTests(unittest.TestCase):
    def test_native_formats_cannot_feed_public_diagnostics(self):
        examples = [
            'Error::new(code, err.to_string());',
            'Error::internal(raw.to_string());',
            'let text = raw.to_string(); Error::internal(text);',
            'error.message = String::from_utf8_lossy(&output.stderr).into_owned();',
            'let reason = reply.error_description; error.hint = Some(reason);',
            'Error::invalid(format!("{err:?}"));',
            'Error::invalid(format!(r#"{err:?}"#));',
            'Error::invalid(format!("{:?}", err));',
            'Error::internal(t!("fail", text = server.message));',
            'error.with_hint(db.hint());',
            'coverage.note("source", format!("{stderr}"));',
            'coverage.partial(&SOURCE, t!("fail", value = output.stdout));',
            'SourceOutcome { reason: Some(reply.error_description.into()) };',
            'Error::internal(t!("fail", value = reply.error));',
            'let message = native_error.to_string(); Error::invalid(format!("{message}"));',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "crates/engines/fixture/provider/src/lib.rs"
            path.parent.mkdir(parents=True)
            for example in examples:
                with self.subTest(example=example):
                    path.write_text(f"fn example() {{ {example} }}")
                    with self.assertRaisesRegex(RuntimeError, "native failure text reaches a public diagnostic"):
                        BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
    def test_attachment_is_limited_to_the_exact_adapter_and_site_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "crates/engines/sqlite/provider/src/read.rs"
            path.parent.mkdir(parents=True)
            attachment = 'error.attach_native_detail(raw.to_string());'
            path.write_text(f"fn example() {{ {attachment} }}")
            BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            path.write_text(f"fn example() {{ {attachment} {attachment} }}")
            with self.assertRaisesRegex(RuntimeError, "unexpected native detail call: attach_native_detail"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            path.write_text("fn example() { let attach = Error::attach_native_detail; attach(error, text); }")
            with self.assertRaisesRegex(RuntimeError, "native detail function reference: attach_native_detail"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            path.unlink()
            path = path.with_name("other.rs")
            path.write_text(f"fn example() {{ {attachment} }}")
            with self.assertRaisesRegex(RuntimeError, "unexpected native detail call: attach_native_detail"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))

    def test_desktop_presenter_has_one_fixed_release_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "app/src-tauri/src/commands/operation_error.rs"
            path.parent.mkdir(parents=True)
            release = "culprit_core::error::local_operation_error_detail(error);"
            path.write_text(f"fn present() {{ {release} }}")
            BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            for other in (path, path.with_name("reports.rs")):
                with self.subTest(path=other.name):
                    if other == path:
                        other.write_text(f"fn present() {{ {release} {release} }}")
                    else:
                        path.write_text(f"fn present() {{ {release} }}")
                        other.write_text(f"fn present() {{ {release} }}")
                    with self.assertRaisesRegex(RuntimeError, "unexpected native detail call: local_operation_error_detail"):
                        BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))

    def test_storage_attachment_is_limited_to_os_and_journal_mappers_and_the_upload_bridge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            collector = root / "crates/culprit-collector/src/failure.rs"
            uploader = root / "crates/culprit-evidence/src/delivery/object_store/bridge.rs"
            for path in (collector, uploader):
                path.parent.mkdir(parents=True)
            attach = "error.attach_storage_detail(text, path);"
            collector.write_text(f"fn example() {{ {attach} }}")
            uploader.write_text(f"fn example() {{ {attach} }}")
            BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            collector.write_text("fn example() {}")
            with self.assertRaisesRegex(RuntimeError, r"expected 1 native detail site\(s\) for attach_storage_detail"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            collector.write_text(f"fn example() {{ {attach} {attach} }}")
            with self.assertRaisesRegex(RuntimeError, "unexpected native detail call: attach_storage_detail"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            collector.write_text(f"fn example() {{ {attach} }}")
            uploader.with_name("other.rs").write_text(f"fn example() {{ {attach} }}")
            with self.assertRaisesRegex(RuntimeError, "unexpected native detail call: attach_storage_detail"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))

    def test_mcp_presenter_rejects_function_items_and_duplicate_releases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "crates/culprit-mcp/src/lib.rs"
            path.parent.mkdir(parents=True)
            release = "mcp_operation_error(failure);"
            path.write_text(f"fn example() {{ {release} }}")
            BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            path.write_text(f"fn example() {{ {release} {release} }}")
            with self.assertRaisesRegex(RuntimeError, "unexpected native detail call: mcp_operation_error"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            path.write_text("fn example() { let render = mcp_operation_error; render(failure); }")
            with self.assertRaisesRegex(RuntimeError, "native detail function reference: mcp_operation_error"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))
            path.write_text(f"fn example() {{ {release} error.attach_native_detail(text); }}")
            with self.assertRaisesRegex(RuntimeError, "unexpected native detail call: attach_native_detail"):
                BOUNDARIES.verify_native_failure_text(root, BOUNDARIES.RustSources(root))


class OwnershipRatchetTests(unittest.TestCase):
    def test_archive_interpreters_require_a_scoped_callee_across_aliases_and_nested_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resources = root / "crates/culprit-core/src/retained_synthesis/collected_resources.rs"
            resources.parent.mkdir(parents=True)
            resources.write_text("""
                pub fn tuning_in(c: &Capture, scope: &culprit_model::Roster) {}
                pub fn tuning(c: &Capture) {}
            """)
            archive = root / "crates/culprit-workspace/src/presentation/archive.rs"
            area = archive.parent / "archive" / "operations"
            area.mkdir(parents=True)
            archive.write_text("use crate::collected_resources as interpreters; mod operations;")
            module = area / "tuning.rs"
            module.write_text("""
                use super::super::interpreters::tuning_in as explain;
                fn render(c: &Capture, admitted: &Roster) { explain(c, admitted); }
            """)
            BOUNDARIES.verify_ownership_ratchets(root)
            for bad in (
                "use crate::collected_resources as facts; fn render(roster: &Capture) { facts::tuning(roster); }",
                "use crate::collected_resources::{tuning as show}; fn render(c: &Capture) { show(c); }",
                "use super::super::interpreters; fn render(c: &Capture) { let show = interpreters::tuning; show(c); }",
            ):
                with self.subTest(bad=bad):
                    module.write_text(bad)
                    with self.assertRaisesRegex(RuntimeError, r"archive/operations/tuning.rs:1 calls resources::tuning without Roster"):
                        BOUNDARIES.verify_ownership_ratchets(root)

    def test_core_refine_and_workspace_ratchets_reject_engine_provider_and_unscoped_archive_regressions(self):
        cases = (
            (
                "crates/culprit-core/src/analysis/refine.rs",
                "fn bad(s: &SnapshotNative) {}\n",
                "engine-neutral Core refine/support",
            ),
            (
                "crates/culprit-core/src/analysis/support/handles.rs",
                "fn bad() { let _ = engine_ids::POSTGRES; }\n",
                "engine-neutral Core refine/support",
            ),
            (
                "crates/culprit-workspace/src/connstr.rs",
                "fn bad() { let _ = culprit_mssql_portable::PROFILE; }\n",
                "bypasses Roster profiles",
            ),
            (
                "crates/culprit-workspace/src/import.rs",
                "fn bad() { let _ = engine_ids::MSSQL; }\n",
                "bypasses Roster profiles",
            ),
            (
                "crates/culprit-workspace/src/native_logs/postgres.rs",
                "fn bad() { use culprit_postgres_provider::structured_logs; }\n",
                "couples Workspace native_logs/file_feeds",
            ),
            (
                "crates/culprit-workspace/src/native_logs/mssql.rs",
                "fn bad(f: EngineFact) { let _ = f; }\n",
                "couples Workspace native_logs/file_feeds",
            ),
            (
                "crates/culprit-native-collector/src/collector/diagnostics/store/writer.rs",
                "fn bad() { let _ = plan_page_task_holder_focus; }\n",
                "hardcodes MSSQL page-wait coupling",
            ),
            (
                "crates/culprit-workspace/src/presentation/archive.rs",
                "fn bad(c: &Capture) { let _ = resources::tuning(c); }\n",
                "calls resources::tuning without Roster admission",
            ),
        )
        for rel, bad_code, expected_error in cases:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                # Allowed inside #[cfg(test)] or comments/strings:
                path.write_text(
                    f"// {bad_code}"
                    f"const DOC: &str = {json.dumps(bad_code.strip())};\n"
                    f"#[cfg(test)]\nmod tests {{ {bad_code} }}\n"
                )
                BOUNDARIES.verify_ownership_ratchets(root)
                # Rejected in production code:
                path.write_text(bad_code)
                with self.assertRaisesRegex(RuntimeError, expected_error):
                    BOUNDARIES.verify_ownership_ratchets(root)

    def test_archive_web_post_routes_require_validation_roster_and_redacted_disclosure(self):
        path = Path("crates/culprit-archive-web/src/lib.rs")
        actual = (BOUNDARIES.ROOT / path).read_text()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / path
            target.parent.mkdir(parents=True)
            target.write_text(actual)
            BOUNDARIES.verify_ownership_ratchets(root)

            def refused(route, token, reason):
                # Retain the arguments and surrounding calls. Each change removes just one obligation.
                endpoint = f"/api/archive/{route}"
                with self.subTest(route=route, missing=token):
                    start = actual.index(f'"{endpoint}"')
                    arm, following, rest = actual[start:].partition('"POST"')
                    self.assertIn(token, arm)
                    replaced = arm.replace(token, f"/* {token} */ unchecked", 1)
                    target.write_text(actual[:start] + replaced + following + rest)
                    with self.assertRaisesRegex(RuntimeError, f"{endpoint} {reason}"):
                        BOUNDARIES.verify_ownership_ratchets(root)

            for route in ("fleet", "resources", "incident", "window", "window-comparison", "artifacts"):
                refused(route, "validate", "must call")
            for route in ("fleet", "window", "window-comparison"):
                refused(route, "admit_value", "must enforce self.roster admission")
            for route in ("fleet", "resources"):
                refused(route, "require", "must enforce self.roster admission")
            for route in ("incident", "window"):
                refused(route, "incident_report", "must redact via disclosure::incident_report")
            for route in ("incident", "window", "window-comparison"):
                refused(route, "present_json_for_owners", "must serialize via present_json_for_owners")
                refused(route, "Redacted", "must serialize via present_json_for_owners")
            refused("incident", "&self.roster", "must redact via disclosure::incident_report")
            for token in ("artifact_plans", "respond_with_plans"):
                refused("artifacts", token, "must redact via disclosure::artifact_plans")

            renamed = actual.replace("fn dispatch_api", "fn serve_api")
            wrapped = renamed.replace("self.roster.require(", "self.roster\n    .require(")
            target.write_text(wrapped)
            BOUNDARIES.verify_ownership_ratchets(root)
            target.write_text(wrapped.replace('"/api/archive/window"', '"/api/archive/other"', 1))
            with self.assertRaisesRegex(RuntimeError, "missing archive POST route guard.*archive/window"):
                BOUNDARIES.verify_ownership_ratchets(root)


if __name__ == "__main__":
    if sys.argv[1:] == ["--wasm-catalog-types"]:
        check_wasm_catalog_types()
    else:
        unittest.main()
