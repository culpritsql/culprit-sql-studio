import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import generated_bindings as bindings


class BindingFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.reference = self.root / "gen"
        self.reference.mkdir()
        self.owners = {
            "roster": {"Engine.ts", "engines.json"},
            "model": {"Finding.ts"},
            "protocol": {"protocol/Sample.ts", "WindowOriginal.ts"},
            "core": {"Report.ts"},
            "workspace": {"ConnectionInfo.ts"},
            "yugabyte": {"YugabytePlanFacts.ts"},
        }
        self.stages = {owner: self.root / owner for owner in self.owners}
        for stage in self.stages.values():
            stage.mkdir()
        self.emit("roster", "Engine.ts", b'export type Engine = "sample";\n')
        self.emit("roster", "engines.json", b'{"sample": {}}\n')
        self.emit("model", "Finding.ts", b"export type Finding = { count: number };\n")
        self.emit("protocol", "protocol/Sample.ts", b"export type Sample = { \t\ncount: number };\n")
        self.emit("protocol", "WindowOriginal.ts", b"export type WindowOriginal<Collection> = { captured: Collection };\n")
        self.emit("core", "Report.ts", b"export type Report = { findings: Finding[] };\n")
        self.emit("workspace", "ConnectionInfo.ts", b"export type ConnectionInfo = { name: string };\n")
        self.emit("yugabyte", "YugabytePlanFacts.ts", b"export type YugabytePlanFacts = { reads: number };\n")

    def emit(self, owner, name, data):
        file = self.stages[owner] / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)

    def assemble(self):
        return bindings.staged_bindings(self.stages, self.owners)

    def test_check_reports_all_changes_without_modifying_reference(self):
        emitted = self.assemble()
        bindings.publish_bindings(self.reference, emitted)
        bindings.compare_bindings(self.reference, emitted)
        (self.reference / "Engine.ts").write_bytes(b"old engine")
        (self.reference / "engines.json").unlink()
        (self.reference / "Obsolete.ts").write_bytes(b"obsolete")
        self.emit("model", "Finding.ts", b"export type Finding = { count: string };\n")
        with self.assertRaises(ValueError) as failure:
            bindings.compare_bindings(self.reference, self.assemble())
        error = str(failure.exception)
        self.assertIn("missing from app/src/gen: engines.json", error)
        self.assertIn("obsolete in app/src/gen: Obsolete.ts", error)
        self.assertIn("changed in app/src/gen: Engine.ts, Finding.ts", error)
        self.assertEqual((self.reference / "Engine.ts").read_bytes(), b"old engine")
        self.assertFalse((self.reference / "engines.json").exists())
        self.assertTrue((self.reference / "Obsolete.ts").exists())

    def test_declaration_changes_authorize_addition_and_removal(self):
        bindings.publish_bindings(self.reference, self.assemble())
        self.emit("workspace", "NewReply.ts", b"export type NewReply = string;\n")
        with self.assertRaisesRegex(ValueError, "workspace: unexpected binding: NewReply.ts"):
            self.assemble()
        self.owners["workspace"] = {"NewReply.ts"}
        (self.stages["workspace"] / "ConnectionInfo.ts").unlink()
        new = self.assemble()
        with self.assertRaisesRegex(ValueError, "missing from app/src/gen: NewReply.ts"):
            bindings.compare_bindings(self.reference, new)
        bindings.publish_bindings(self.reference, new)
        bindings.compare_bindings(self.reference, new)
        self.assertFalse((self.reference / "ConnectionInfo.ts").exists())
        self.assertTrue((self.reference / "NewReply.ts").is_file())

    def test_an_existing_copy_cannot_replace_a_missing_canonical_write(self):
        bindings.publish_bindings(self.reference, self.assemble())
        (self.stages["model"] / "Finding.ts").unlink()
        self.emit("core", "Finding.ts", (self.reference / "Finding.ts").read_bytes())
        with self.assertRaisesRegex(ValueError, "model: missing owned bindings: Finding.ts"):
            self.assemble()

    def test_expected_recursive_shadows_cannot_publish_or_mask_conflicts(self):
        self.emit("core", "Engine.ts", b"export type Engine = Engine;\n")
        self.emit("core", "Finding.ts", b"export type Finding = { count: number };\n")
        self.emit("core", "WindowOriginal.ts", b"export type WindowOriginal = { captured: TelemetryCollection };\n")
        output = self.assemble()
        self.assertEqual(output["protocol/Sample.ts"], b"export type Sample = {\ncount: number };\n")
        self.assertEqual(output["Engine.ts"], b'export type Engine = "sample";\n')
        self.assertIn(b"WindowOriginal<Collection>", output["WindowOriginal.ts"])
        self.emit("core", "WindowOriginal.ts", b"export type WindowOriginal = { captured: TelemetryCollection | null };\n")
        with self.assertRaisesRegex(ValueError, "core: conflicting binding: WindowOriginal.ts"):
            self.assemble()
        (self.stages["core"] / "WindowOriginal.ts").unlink()
        self.emit("core", "Finding.ts", b"export type Finding = { count: string };\n")
        with self.assertRaisesRegex(ValueError, "core: conflicting binding: Finding.ts"):
            self.assemble()

    def test_a_type_that_another_names_has_to_be_on_a_list(self):
        self.emit("core", "Report.ts", b'import type { Finding } from "./Finding";\nimport type { Sample } from "./protocol/Sample";\n\n'
                                       b"export type Report = { findings: Finding[], sample: Sample };\n")
        self.emit("protocol", "protocol/Sample.ts", b'import type { Finding } from "../Finding";\n\n'
                                                    b"export type Sample = { finding: Finding };\n")
        self.assemble()
        self.emit("core", "Report.ts", b'import type { Period } from "./Period";\n\nexport type Report = { period: Period };\n')
        self.emit("protocol", "protocol/Sample.ts", b'import type { Period } from "../Period";\n\n'
                                                    b"export type Sample = { period: Period };\n")
        with self.assertRaisesRegex(ValueError, r"\nPeriod\.ts, named by Report\.ts \(core\), protocol/Sample\.ts \(protocol\)$"):
            self.assemble()

    def test_exact_writer_rejects_foreign_copies_and_duplicate_ownership(self):
        self.emit("workspace", "Engine.ts", b'export type Engine = "sample";\n')
        with self.assertRaisesRegex(ValueError, "workspace: unexpected binding: Engine.ts"):
            self.assemble()
        self.owners["workspace"].add("Engine.ts")
        with self.assertRaisesRegex(ValueError, "Engine.ts: shared binding ownership"):
            self.assemble()

    def test_native_writer_cannot_shadow_another_native_writer(self):
        self.owners["mssql"] = {"MssqlPlanFacts.ts"}
        self.stages["mssql"] = self.root / "mssql"
        facts = b"export type MssqlPlanFacts = { elapsed: number };\n"
        self.emit("mssql", "MssqlPlanFacts.ts", facts)
        self.emit("yugabyte", "MssqlPlanFacts.ts", facts)
        with self.assertRaisesRegex(ValueError, "yugabyte: unexpected binding: MssqlPlanFacts.ts"):
            self.assemble()

    def test_an_engine_owns_the_rows_that_its_table_of_reads_exported(self):
        self.emit("yugabyte", "YugabyteRow.ts", b"export type YugabyteRow = { reads: number };\n")
        with self.assertRaisesRegex(ValueError, "yugabyte: unexpected binding: YugabyteRow.ts"):
            bindings.staged_bindings(self.stages, self.owners)
        self.emit("yugabyte", bindings.ROWS_OF_READS, b'["YugabyteRow.ts"]')
        owners = bindings.take_rows_of_reads(self.stages, self.owners)
        self.assertIn("YugabyteRow.ts", bindings.staged_bindings(self.stages, owners))
        (self.stages["yugabyte"] / "YugabyteRow.ts").unlink()
        with self.assertRaisesRegex(ValueError, "missing owned bindings: YugabyteRow.ts"):
            bindings.staged_bindings(self.stages, owners)
        self.emit("yugabyte", bindings.ROWS_OF_READS, b'["YugabyteRow.ts"]')
        with self.assertRaisesRegex(ValueError, "yugabyte: the table of reads exports these, .*: YugabyteRow.ts"):
            bindings.take_rows_of_reads(self.stages, owners)

    def test_a_merged_export_cannot_publish_two_declarations(self):
        self.emit("model", "Finding.ts", b"export type Finding = string;\nexport type Shadow = number;\n")
        with self.assertRaisesRegex(ValueError, "model: expected one TypeScript declaration: Finding.ts"):
            self.assemble()

    def test_publish_refuses_symlinks(self):
        (self.reference / "linked").symlink_to(self.stages["model"], target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "expected an ordinary binding or directory"):
            bindings.publish_bindings(self.reference, self.assemble())
        self.assertTrue((self.reference / "linked").is_symlink())

    def test_check_and_write_use_the_same_isolated_assembly(self):
        src = self.root / "app/src"
        src.mkdir(parents=True)
        self.reference.rename(src / "gen")
        self.reference = src / "gen"
        with (
            patch.object(bindings, "ROOT", self.root),
            patch.object(bindings, "binding_owners", return_value=self.owners),
            patch.object(bindings, "test_executables", return_value={}),
            patch.object(bindings, "export_bindings", return_value=self.stages),
            contextlib.redirect_stderr(io.StringIO()),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with patch.object(bindings.sys, "argv", ["generated_bindings.py", "--check"]):
                with self.assertRaises(SystemExit) as result:
                    bindings.main()
                self.assertEqual(result.exception.code, 1)
            self.assertEqual(list(self.reference.iterdir()), [])
            with patch.object(bindings.sys, "argv", ["generated_bindings.py", "--write"]):
                bindings.main()
            with patch.object(bindings.sys, "argv", ["generated_bindings.py", "--check"]):
                bindings.main()

    def test_a_failed_publication_restores_the_original_directory(self):
        stored = self.reference / "untouched.ts"
        stored.write_bytes(b"old bytes")
        rename = Path.rename

        def fail_publication(path, target):
            if path.name == "current":
                raise OSError("the destination could not be opened")
            return rename(path, target)

        with patch.object(Path, "rename", fail_publication):
            with self.assertRaisesRegex(OSError, "the destination could not be opened"):
                bindings.publish_bindings(self.reference, self.assemble())
        self.assertEqual(list(self.reference.iterdir()), [stored])
        self.assertEqual(stored.read_bytes(), b"old bytes")


class RecursiveExports(unittest.TestCase):
    def test_conflicting_shapes_fail_in_both_orders_even_within_one_crate(self):
        for first, last in [("native", "portable"), ("portable", "native")]:
            with self.subTest(first=first), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                destination = root / "merged"
                destination.mkdir()
                writers = []

                def export(args, *, cwd, env, check):
                    _, flag, writer = args
                    self.assertEqual(flag, "--exact")
                    stage = Path(env["TS_RS_EXPORT_DIR"])
                    self.assertEqual(list(stage.iterdir()), [])
                    writers.append(writer)
                    (stage / "TableStorage.ts").write_text(writer)

                package, filters = bindings.WRITERS["core"]
                listing = f"{first}: test\n{last}: test\n"
                with (
                    patch.object(subprocess, "check_output", return_value=listing),
                    patch.object(subprocess, "run", export),
                    self.assertRaisesRegex(ValueError, f"TableStorage.ts from {first} and {last}"),
                ):
                    bindings.export_recursive_bindings("core", Path(package), filters, destination, {})
                self.assertEqual(writers, [first, last])
                self.assertEqual((destination / "TableStorage.ts").read_text(), first)

    def test_identical_references_collapse_and_namespaces_stay_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "merged"
            destination.mkdir()
            origins = {}
            for writer in ("first", "second"):
                source = root / writer
                (source / "protocol").mkdir(parents=True)
                (source / "Description.ts").write_text("concrete")
                (source / "protocol/Description.ts").write_text("generic")
                bindings.merge_recursive_exports(destination, source, writer, origins)
            self.assertEqual(origins, {"Description.ts": "first", "protocol/Description.ts": "first"})
            self.assertEqual((destination / "Description.ts").read_text(), "concrete")
            self.assertEqual((destination / "protocol/Description.ts").read_text(), "generic")

    def test_an_empty_recursive_filter_cannot_count_as_validation(self):
        with patch.object(subprocess, "check_output", return_value="0 tests, 0 benchmarks"):
            with self.assertRaisesRegex(ValueError, "distinct recursive binding tests"):
                bindings.recursive_tests("bin", ("filter",), {})


class WriterDispatch(unittest.TestCase):
    def test_each_invocation_gets_only_its_own_empty_export_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            observed = set()

            def run(args, *, cwd, env, check):
                stage = Path(env["TS_RS_EXPORT_DIR"])
                self.assertEqual(cwd, bindings.ROOT)
                self.assertTrue(check)
                self.assertEqual(list(stage.iterdir()), [])
                if "--exact" in args:
                    self.assertIn(args[0], {Path(bindings.WRITERS[o][0]) for o in bindings.RECURSIVE_REFERENCES})
                    self.assertEqual(args[1:], ["--exact", "example::export"])
                else:
                    package, filters = bindings.WRITERS[stage.name]
                    self.assertEqual(args, [Path(package), "--test-threads", "1", *filters])
                self.assertNotIn("TS_RS_LARGE_INT", env)
                for owner, var in bindings.OWNER_ENV.items():
                    self.assertEqual(env.get(var), str(stage) if stage.name == owner else None)
                observed.add(stage)
                (stage / "written").touch()

            bins = {package: Path(package) for package, _ in bindings.WRITERS.values()}
            inherited = {var: "stale" for var in bindings.OWNER_ENV.values()}
            with (
                patch.dict(os.environ, {"TS_RS_LARGE_INT": "number", **inherited}),
                patch.object(subprocess, "run", run),
                patch.object(subprocess, "check_output", return_value="example::export: test"),
            ):
                stages = bindings.export_bindings(output, bins)
            self.assertEqual(len(observed), len(stages))
            for stage in stages.values():
                self.assertEqual(bindings.files_in(stage), {"written"})
            self.assertEqual(set(stages), set(bindings.binding_owners()))
