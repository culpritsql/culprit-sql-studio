"""Source-only checks for the portable roster and its public unions."""

from copy import deepcopy
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

SCRIPT = Path(__file__).with_name("engine-roster.py").resolve()
SPEC = importlib.util.spec_from_file_location("engine_roster", SCRIPT)
roster = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = roster
SPEC.loader.exec_module(roster)


def asks(owner):
    """An engine without incidents of its own can have datasets, and no question about an open case."""
    return owner.knowledge.datasets is not None and owner.knowledge.datasets.question is not None


class EngineRosterTests(unittest.TestCase):
    def setUp(self):
        self.source = roster.ROOT / roster.MANIFEST
        self.data = tomllib.loads(self.source.read_text(encoding="utf-8"))
        self.manifest = roster.parse_manifest(self.data)

    def test_generation_is_independent_of_manifest_row_order(self):
        rearranged = deepcopy(self.data)
        rearranged["engines"].reverse()
        reordered = roster.parse_manifest(rearranged)
        self.assertEqual(roster.generated_files(self.manifest), roster.generated_files(reordered))
        self.assertEqual(roster.typescript_preview(self.manifest), roster.typescript_preview(reordered))

    def test_duplicate_engine_tags_are_rejected(self):
        self.data["engines"].append(self.data["engines"][0].copy())
        with self.assertRaisesRegex(ValueError, "duplicate engine tag"):
            roster.parse_manifest(self.data)

    def test_selecting_a_capability_does_not_install_unselected_engines(self):
        for render, package in (
            (roster.render_cargo, lambda owner: owner.package),
            (roster.render_knowledge_cargo, lambda owner: owner.knowledge.package),
        ):
            cargo = tomllib.loads(render(self.manifest))
            features = cargo["features"]
            self.assertEqual(features["default"], ["all-engines"])
            self.assertEqual(features["all-engines"], sorted(o.tag for o in self.manifest.owners))
            for owner in self.manifest.owners:
                dependency = package(owner)
                self.assertTrue(cargo["dependencies"][dependency]["optional"])
                self.assertEqual(features[owner.tag], [f"dep:{dependency}"])
                for capability in ("native-profile", "plan-codecs"):
                    if capability in features:
                        self.assertIn(f"{dependency}?/{capability}", features[capability])
                        self.assertNotIn(f"{dependency}/{capability}", features[capability])

    def test_documented_sql_syntax_is_independent_of_the_public_unions(self):
        engines = {owner["tag"]: owner for owner in self.data["engines"]}
        self.assertEqual(engines["yugabyte"]["sql_syntax"], "postgres")
        engines["yugabyte"]["sql_syntax"] = "another-family"
        changed = roster.parse_manifest(self.data)
        self.assertEqual(roster.typescript_preview(self.manifest), roster.typescript_preview(changed))

    def test_duplicate_presentation_or_comparison_ranks_are_rejected(self):
        for field in ("presentation_rank", "comparison_rank"):
            with self.subTest(field=field):
                duplicates = deepcopy(self.data)
                duplicates["engines"][1][field] = duplicates["engines"][0][field]
                with self.assertRaisesRegex(ValueError, f"duplicate {field}"):
                    roster.parse_manifest(duplicates)

    def test_duplicate_product_tags_are_rejected(self):
        self.data["engines"][1]["products"].append(self.data["engines"][0]["products"][0])
        with self.assertRaisesRegex(ValueError, "duplicate product tag"):
            roster.parse_manifest(self.data)

    def test_rank_gaps_and_wrong_owner_paths_are_rejected(self):
        wrong_rank = deepcopy(self.data)
        wrong_rank["engines"][0]["presentation_rank"] = len(wrong_rank["engines"])
        with self.assertRaisesRegex(ValueError, "presentation_rank must be consecutive"):
            roster.parse_manifest(wrong_rank)
        self.data["engines"][0]["path"] = "crates/culprit-core"
        with self.assertRaisesRegex(ValueError, "package and path must identify"):
            roster.parse_manifest(self.data)

    def test_check_reports_missing_and_modified_files_without_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / roster.MANIFEST
            source.parent.mkdir(parents=True)
            source.write_bytes(self.source.read_bytes())
            for path in roster.application_manifests(self.manifest, roster.ROOT):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_bytes((roster.ROOT / path).read_bytes())
            app_binding = root / "app/src/gen/Engine.ts"
            app_binding.parent.mkdir(parents=True)
            app_binding.write_bytes(b"untouched")

            def command(mode):
                return subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), mode, "--root", str(root)],
                    capture_output=True,
                    text=True,
                )

            missing = command("--check")
            self.assertEqual(missing.returncode, 1)
            self.assertIn("Cargo.toml", missing.stderr)
            self.assertIn("src/entries.rs", missing.stderr)
            self.assertIn("src/plan_entries.rs", missing.stderr)
            self.assertIn(str(roster.KNOWLEDGE_CRATE / "src/lib.rs"), missing.stderr)
            self.assertFalse((root / roster.CRATE / "Cargo.toml").exists())
            result = command("--write")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(command("--check").returncode, 0)

            entries = root / roster.CRATE / "src/entries.rs"
            entries.write_bytes(b"stale")
            drift = command("--check")
            self.assertEqual(drift.returncode, 1)
            self.assertIn("src/entries.rs", drift.stderr)
            self.assertEqual(entries.read_bytes(), b"stale")
            self.assertEqual(command("--write").returncode, 0)
            self.assertEqual(command("--check").returncode, 0)
            plan_entries = root / roster.CRATE / "src/plan_entries.rs"
            plan_entries.write_bytes(b"stale plan registrations")
            drift = command("--check")
            self.assertEqual(drift.returncode, 1)
            self.assertIn("src/plan_entries.rs", drift.stderr)
            self.assertEqual(command("--write").returncode, 0)
            # The knowledge roster holds nothing by hand, so one added line is a difference too.
            union = root / roster.KNOWLEDGE_CRATE / "src/lib.rs"
            union.write_text(union.read_text(encoding="utf-8") + "\npub const LIMIT: usize = 5;\n", encoding="utf-8")
            drift = command("--check")
            self.assertEqual(drift.returncode, 1)
            self.assertIn(str(roster.KNOWLEDGE_CRATE / "src/lib.rs"), drift.stderr)
            self.assertEqual(command("--write").returncode, 0)
            self.assertEqual(app_binding.read_bytes(), b"untouched")

    def test_preview_matches_the_published_engine_and_product_unions(self):
        preview = roster.typescript_preview(self.manifest)
        self.assertEqual(set(roster.UNION_NAMES), {"Engine", "DatabaseProduct"})
        for name in ("Engine.ts", "DatabaseProduct.ts"):
            with self.subTest(name=name):
                tracked = (roster.ROOT / "app/src/gen" / name).read_bytes()
                self.assertEqual(preview[name], tracked)

    def test_plans_have_the_flat_versioned_schema_and_ordered_native_arms(self):
        preview = roster.typescript_preview(self.manifest)
        self.assertIn(b"PortablePlan & { plan_version: 1; native?: AnyNativePlan }", preview["Plan.ts"])
        self.assertEqual(preview["AnyNativePlan.ts"].splitlines()[-1],
                         b'export type AnyNativePlan = { "engine": "mssql", "facts": MssqlPlanFacts } | '
                         b'{ "engine": "yugabyte", "facts": YugabytePlanFacts } | '
                         b'{ "engine": "clickhouse", "facts": ClickHousePlanFacts };')
        ids = preview["PlanRule.ts"].splitlines()[-1].removeprefix(b"export type PlanRule = ").removesuffix(b";")
        self.assertEqual([rule.strip(b'"').decode() for rule in ids.split(b" | ")], list(self.manifest.plan_rules))
        self.assertEqual(len(self.manifest.plan_rules), 38)

    def test_rejects_repeated_rules_and_non_type_native_payloads(self):
        data = deepcopy(self.data)
        data["plan_rules"].append(data["plan_rules"][0])
        with self.assertRaisesRegex(ValueError, "duplicate plan rule ID"):
            roster.parse_manifest(data)
        self.data["engines"][0]["native_plan_facts"] = "../WrongPlanFacts"
        with self.assertRaisesRegex(ValueError, "must name a TypeScript plan facts type"):
            roster.parse_manifest(self.data)

    def test_plan_formats_match_the_tracked_priority_order(self):
        preview = roster.typescript_preview(self.manifest)
        self.assertEqual(preview["PlanFormat.ts"], (roster.ROOT / "app/src/gen/PlanFormat.ts").read_bytes())
        for name in ("Plan.ts", "AnyNativePlan.ts", "PlanRule.ts", "PlanFormat.ts"):
            self.assertIn(f'"{name}"', roster.render_entries(self.manifest))

    def test_manifest_rejects_bad_codec_declarations(self):
        cases = (
            ("plan_codecs", [{"tag": "sqlite-text", "priority": 99}], "duplicate plan_codecs tag"),
            ("plan_codecs", [{"tag": "different-codec", "priority": 7}], "duplicate plan_codecs priority"),
            ("plan_codecs", [{"tag": "culprit", "priority": 1}], "reserved for the portable"),
            ("plan_codecs", [{"tag": "custom", "priority": True}], "16-bit integer"),
            ("deadlock_codecs", [{"tag": "custom", "priority": 1}], "duplicate deadlock_codecs priority"),
            ("event_formats", [], "declared together"),
            ("event_formats", ["xel", "xel"], "duplicate event format"),
        )
        for field, value, message in cases:
            with self.subTest(field=field, value=value):
                modified = deepcopy(self.data)
                modified["engines"][0][field] = value
                with self.assertRaisesRegex(ValueError, message):
                    roster.parse_manifest(modified)

    def test_narrow_plan_entries_and_separate_feature_forwarders(self):
        emitted = roster.render_plan_entries(self.manifest)
        self.assertIn("PlanRegistration<AnyNativePlan, ExtendedEventsBatch>", emitted)
        self.assertNotRegex(emitted, r"\b(?:PROFILE|Profile|builtin_roster)\b")
        for owner in self.manifest.owners:
            self.assertIn(f"&{owner.alias}::PLAN_POLICY", emitted)
            for row in owner.plan_codecs:
                self.assertIn(f"::{roster.codec_name('CODEC', row.tag)}", emitted)
        features = tomllib.loads(roster.render_cargo(self.manifest))["features"]
        self.assertEqual(features["default"], ["all-engines"])
        self.assertEqual(features["plan-codecs"], sorted(f"{owner.package}?/plan-codecs" for owner in self.manifest.owners))
        self.assertTrue(all(entry.endswith("/native-profile") for entry in features["native-profile"]))

    def test_every_engine_has_a_place_among_the_facts_and_answers_only_its_groups(self):
        union = roster.render_knowledge_union(self.manifest)
        _, declared = union.split("macro_rules! engine_facts")
        declared, asked = declared.split("macro_rules! ask_engines")
        asked = asked.split("macro_rules! each_engine")[0]
        every = asked.split("    (")[1]
        for owner in self.manifest.owners:
            self.assertEqual(declared.count(f"            {owner.variant}($crate::"), 1)
            self.assertEqual(declared.count(f"own_rows::LendsMut<$crate::{owner.tag}::"), 1)
            self.assertIn(f"$($union)+::{owner.variant}($fact) => $answer,", every)
            self.assertEqual(asked.count(f"::{owner.variant}($fact)"), 1 + len(owner.knowledge.answers))
        self.assertNotIn("_ =>", every)
        self.assertNotIn("$none", every)

    def test_every_engine_is_in_the_list_of_those_that_answer_for_themselves(self):
        _, listed = roster.render_knowledge_union(self.manifest).split("macro_rules! engine_policies")
        for owner in self.manifest.owners:
            self.assertEqual(listed.count(f"    &$crate::{owner.tag.replace('-', '_')}::own_policies::ENGINE,\n"), 1)

    def test_only_an_engine_whose_server_counts_its_statements_has_a_report_of_them(self):
        _, listed = roster.render_knowledge_union(self.manifest).split("    (counted, $each:ident) => {")
        listed = listed.split("    };")[0]
        for owner in self.manifest.owners:
            tag = owner.tag.replace("-", "_")
            self.assertEqual(f"$each::<$crate::{tag}::{owner.knowledge.counted}>()," in listed, owner.knowledge.counted is not None)
            self.assertEqual(listed.count(f"$crate::{tag}::"), 1 if owner.knowledge.counted else 0)

    def test_a_group_hands_on_only_the_engines_that_answer_it(self):
        union = roster.render_knowledge_union(self.manifest)
        _, handed_on = union.split("macro_rules! each_engine")
        handed_on = handed_on.split("#[macro_export]")[0]
        for group in roster.LISTED:
            _, arm = handed_on.split(f"    ({group}, ")
            arm = arm.split("    };")[0]
            for owner in self.manifest.owners:
                given = f"$each($crate::{owner.tag}::ID, $($union)+::{owner.variant})," in arm
                self.assertEqual(given, group in owner.knowledge.answers, (group, owner.tag))

    def test_only_an_engine_with_reports_of_its_own_has_a_place_among_them(self):
        union = roster.render_knowledge_union(self.manifest)
        reports = union.split("macro_rules! engine_reports")[1].split("#[macro_export]")[0]
        reporting = {owner.tag for owner in self.manifest.owners if owner.knowledge.reports}
        self.assertTrue(reporting)
        for owner in self.manifest.owners:
            named = owner.tag in reporting
            self.assertEqual(f"$crate::{owner.tag}::{owner.knowledge.reports}" in reports, named, owner.tag)
            self.assertEqual(f"kind: $kinds::{owner.variant}," in reports, named)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("reports", None)
            row["knowledge"].pop("query_histories", None)
        self.assertNotIn("engine_reports", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_only_an_engine_with_a_history_of_its_server_s_resources_keeps_and_explains_one(self):
        text = roster.render_knowledge_union(self.manifest)
        histories = text.split("macro_rules! engine_intervals")[1].split("macro_rules!")[0]
        having = {owner.tag: owner.knowledge.interval for owner in self.manifest.owners if owner.knowledge.interval}
        self.assertTrue(having)
        for owner in self.manifest.owners:
            named = owner.tag in having
            self.assertEqual(f"{owner.variant}(Box<$crate::{owner.tag}::{owner.knowledge.interval}>)," in histories, named)
            # Its own rows are checked by its own rule, and only a capture of its server reaches that rule.
            self.assertEqual(f"if engine == $crate::{owner.tag}::ID {{" in histories, named, owner.tag)
            self.assertEqual(f"kind: $kinds::{owner.variant}," in histories, named, owner.tag)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("interval", None)
        self.assertNotIn("engine_intervals", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_an_engine_that_forgets_its_datasets_does_not_compile(self):
        _, captures = roster.render_knowledge_union(self.manifest).split("macro_rules! engine_captures")
        for owner in self.manifest.owners:
            place = captures.split(f"($crate::{owner.tag}::ID, ")[1].split("})),")[0]
            self.assertEqual(f"$datasets::{owner.variant}(own)" in place, owner.knowledge.datasets is not None, owner.tag)
            self.assertEqual(f"$questions::{owner.variant}(own)" in place, asks(owner), owner.tag)
            nothing = (owner.knowledge.datasets is None) + (not asks(owner))
            self.assertEqual(place.count("None::<::std::convert::Infallible>"), nothing, owner.tag)

    def test_only_an_engine_with_a_signal_of_its_own_has_a_place_among_them(self):
        signals = roster.render_knowledge_union(self.manifest).split("macro_rules! engine_signals")[1].split("macro_rules!")[0]
        having = {owner.variant: owner.knowledge.signal for owner in self.manifest.owners if owner.knowledge.signal}
        self.assertTrue(having)
        for owner in self.manifest.owners:
            self.assertEqual(f"Self::{owner.variant}(" in signals, owner.variant in having, owner.tag)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            for field in ("signal", "focus", "diagnosis"):
                row["knowledge"].pop(field, None)
        self.assertNotIn("engine_signals", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_only_an_engine_with_datasets_of_its_own_has_a_place_among_them(self):
        text = roster.render_knowledge_union(self.manifest)
        datasets = text.split("macro_rules! engine_datasets")[1].split("macro_rules!")[0]
        questions = text.split("macro_rules! engine_questions")[1].split("macro_rules!")[0]
        for owner in self.manifest.owners:
            self.assertEqual(f"Self::{owner.variant}(" in datasets, owner.knowledge.datasets is not None, owner.tag)
            self.assertEqual(f"Self::{owner.variant}(" in questions, asks(owner), owner.tag)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("datasets", None)
        self.assertNotIn("engine_datasets", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_an_engine_that_asks_follow_up_questions_answers_every_step_of_them_itself(self):
        text = roster.render_knowledge_union(self.manifest)
        followups = text.split("macro_rules! engine_followups")[1].split("macro_rules!")[0]
        # From the question to the comparison of a saved answer, and that nothing but its own proof belongs to its answer.
        steps = ("::questions_about(cause).includes(own)", "::nominate(own, incident)", "::origin(own, incident)",
                 "::from_input(own, origin, incident, source, row)", "::from_asked(own, incident, asked)", "::asked(own)",
                 "::matches_original(own, original, source, record)", "::matches_input(own, original, source, rows)",
                 "::nominated_by(own, source, row)",
                 "::fits_incident(own, basis, incident)", "::matches_scope(own, scope)", "::keeps(own, record)",
                 "::answer(own, proof, read)", "::answered(own)", "::matches_participant(own, proof)",
                 "::verify_reopened(own, proof, read, complete)")
        for owner in self.manifest.owners:
            has_questions = asks(owner)
            fact = f"$crate::{owner.tag.replace('-', '_')}::{owner.knowledge.fact}"
            of_owner = followups.split(fact)
            for step in steps:
                self.assertEqual(any(step in part.split("$crate::")[0] for part in of_owner[1:]), has_questions,
                                 (owner.tag, step))
            # What an earlier answer spares goes through the host's rule about the same original and the same server.
            spares = f"(Self::{owner.variant}(own), $proofs::{owner.variant}(proof)) => ::culprit_protocol::own_followups::earlier_input::<$host, "
            self.assertEqual(followups.count(spares), 1 if has_questions else 0, owner.tag)
            # The answers of another engine never reach it.
            earlier = f"($proofs::{owner.variant}(proof), $answers::{owner.variant}(answer)) => Some((proof, answer)), _ => None"
            self.assertEqual(followups.count(earlier), 3 if has_questions else 0, owner.tag)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("datasets", None)
        self.assertNotIn("engine_followups", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_an_engine_that_compares_its_counters_sees_only_its_own_captures(self):
        text = roster.render_knowledge_union(self.manifest)
        histories = text.split("macro_rules! engine_histories")[1].split("macro_rules!")[0]
        for owner in self.manifest.owners:
            compares = owner.knowledge.histories
            own = owner.variant
            for method in ("lies_between(own, now, &before)", "ends_in(own, now)"):
                arm = next((part for part in histories.split("(Self::")
                            if part.startswith(f"{own}(own), $readings::{own}(now))") and method in part), None)
                self.assertEqual(arm is not None, compares, (owner.tag, method))
            earlier = f"$readings::{own}(own) => Some(own), _ => None"
            self.assertEqual(histories.count(earlier), 3 if compares else 0, owner.tag)
            for step in ("series_of(own)", "series_of_unknown_server(target, source)", "readings(own, capture, rows)",
                         "::change(own)", "::series(own)", "::evidence(own)", "confirms(own, capture, row)",
                         "::happened(own)", "::follow_up(own, now, before)", "::changed_most_rows(own, now, &before)"):
                found = any(step in part.split("$crate::")[0] for part in histories.split(
                    f"<$crate::{owner.tag.replace('-', '_')}::{owner.knowledge.fact}")[1:])
                self.assertEqual(found, compares, (owner.tag, step))
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"]["histories"] = False
        self.assertNotIn("engine_histories", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_every_engine_with_cached_statements_names_them(self):
        text = roster.render_knowledge_union(self.manifest)
        named = text.split("macro_rules! engine_cached_statements")[1].split("macro_rules!")[0]
        asked = text.split("(cached_statements, ")[1].split("};")[0]
        for owner in self.manifest.owners:
            path, has = f"$crate::{owner.tag.replace('-', '_')}::{owner.knowledge.cached_statement}", owner.knowledge.cached_statement is not None
            self.assertEqual(f"{owner.variant}({path})," in named, has, owner.tag)
            self.assertEqual(f"impl From<{path}> for $union" in named, has, owner.tag)
            self.assertEqual(f"::{owner.variant}($fact) => $answer" in asked, has, owner.tag)

    def test_exactly_one_engine_counts_remote_reads(self):
        path = next(f"{owner.tag}::{owner.knowledge.remote_reads}" for owner in self.manifest.owners if owner.knowledge.remote_reads)
        self.assertIn(f"pub type RemoteReads = {path};", roster.render_knowledge_union(self.manifest))
        for counting in (0, 2):
            changed = deepcopy(self.data)
            for position, row in enumerate(changed["engines"]):
                row["knowledge"].pop("remote_reads", None)
                if position < counting:
                    row["knowledge"]["remote_reads"] = "Counts"
            with self.assertRaisesRegex(ValueError, "room for the remote reads of one engine"):
                roster.parse_manifest(changed)

    def test_saved_query_histories_are_independent_of_counting_remote_reads(self):
        knowledge = {row["tag"]: row["knowledge"] for row in self.data["engines"]}
        knowledge["mssql"].pop("query_histories")
        knowledge["mysql"]["query_histories"] = True
        manifest = roster.parse_manifest(self.data)
        bindings = roster.render_knowledge_union(manifest).split("fn query_histories()")[1].split("macro_rules!")[0]
        self.assertIn("engine: $crate::mysql::ID,", bindings)
        self.assertNotIn("engine: $crate::mssql::ID,", bindings)
        selection = roster.render_core_selection(manifest)
        self.assertIn('capability("engine_owns", "query_histories", MYSQL);', selection)
        self.assertIn('capability("engine_owns", "remote_reads", MSSQL);', selection)
        knowledge["sqlite"]["query_histories"] = True
        with self.assertRaisesRegex(ValueError, "requires an owner of reports"):
            roster.parse_manifest(self.data)

    def test_exactly_one_engine_counts_the_work_of_a_session(self):
        path = next(f"{owner.tag}::{owner.knowledge.session_work}" for owner in self.manifest.owners if owner.knowledge.session_work)
        self.assertIn(f"pub type SessionWork = {path};", roster.render_knowledge_union(self.manifest))
        for counting, answering in ((0, 0), (2, 2), (1, 0), (0, 1), (1, 2)):
            changed = deepcopy(self.data)
            for position, row in enumerate(changed["engines"]):
                knowledge = row["knowledge"]
                knowledge.pop("session_work", None)
                knowledge["answers"] = [group for group in knowledge["answers"] if group != "session_work"]
                if position < counting:
                    knowledge["session_work"] = "Counts"
                if position < answering:
                    knowledge["answers"].append("session_work")
            with self.assertRaisesRegex(ValueError, "session work of one engine|without a declaration or an engine"):
                roster.parse_manifest(changed)

    def test_an_engine_whose_rows_open_incidents_says_how_far_a_trouble_goes(self):
        for row in [row for row in self.data["engines"] if "conditions" in row["knowledge"]]:
            row["knowledge"]["answers"].remove("extents")
            with self.assertRaisesRegex(ValueError, f"{row['tag']}: its rows open incidents"):
                roster.parse_manifest(self.data)
            row["knowledge"]["answers"].append("extents")

    def test_every_engine_with_a_gauge_answers_for_it(self):
        text = roster.render_knowledge_union(self.manifest)
        gauges = text.split("macro_rules! engine_gauges")[1].split("macro_rules!")[0]
        for owner in self.manifest.owners:
            path = f"$crate::{owner.tag.replace('-', '_')}::{owner.knowledge.gauge}"
            self.assertEqual(f"{owner.variant}({path})," in gauges, owner.knowledge.gauge is not None, owner.tag)
            channel = f"if let Some((own, value)) = <{path} as ::culprit_check_kit::replication::OwnGauge>::of_channel"
            self.assertEqual(gauges.count(channel), 1 if owner.knowledge.gauge else 0, owner.tag)

    def test_every_engine_with_incidents_of_its_own_answers_for_them(self):
        text = roster.render_knowledge_union(self.manifest)
        incidents = text.split("macro_rules! engine_incidents")[1].split("macro_rules!")[0]
        asked = text.split("(incidents, ")[1].split("};")[0]
        for owner in self.manifest.owners:
            module, own = f"$crate::{owner.tag.replace('-', '_')}", owner.knowledge.incidents
            for kind in ("incident", "family"):
                path = f"{owner.variant}({module}::{getattr(own, kind)})," if own else f"{owner.variant}({module}::"
                self.assertEqual(incidents.count(path), 1 if own else 0, f"{owner.tag} {kind}")
            self.assertEqual(f"$each({module}::ID, $($union)+::{owner.variant})" in asked, own is not None, owner.tag)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("incidents", None)
        self.assertNotIn("engine_incidents", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_every_engine_whose_records_show_a_trouble_answers_for_it(self):
        text = roster.render_knowledge_union(self.manifest)
        conditions = text.split("macro_rules! engine_conditions")[1].split("macro_rules!")[0]
        asked = text.split("(conditions, ")[1].split("};")[0]
        for owner in self.manifest.owners:
            module, own = f"$crate::{owner.tag.replace('-', '_')}", owner.knowledge.conditions
            for kind in ("condition", "family"):
                path = getattr(own, kind, None)
                shown = conditions.count(f"            {owner.variant}({module}::{path}),")
                self.assertEqual(shown, 1 if path else 0, f"{owner.tag} {kind}")
            # The questions of an engine start from its own conditions, which the union lends to it.
            lent = f"Lends<{module}::{getattr(own, 'condition', None)}> for $conditions" in conditions
            self.assertEqual(lent, own is not None, owner.tag)
            self.assertEqual(f"$each({module}::ID, $($union)+::{owner.variant})" in asked, own is not None, owner.tag)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("conditions", None)
        self.assertNotIn("engine_conditions", roster.render_knowledge_union(roster.parse_manifest(nobody)))

    def test_only_the_engine_that_asks_a_focused_question_states_its_rules(self):
        text = roster.render_knowledge_union(self.manifest)
        recipes = text.split("macro_rules! engine_recipes")[1].split("macro_rules!")[0]
        for owner in self.manifest.owners:
            own = 0 if owner.knowledge.recipe is None else 1
            self.assertEqual(recipes.count(f"Self::{owner.variant}(own) => "), own, owner.tag)
            self.assertEqual(recipes.count(f"Self::{owner.variant}(_) => Some("), own, owner.tag)

    def test_only_the_engine_that_asks_a_question_of_its_own_answers_for_it(self):
        text = roster.render_knowledge_union(self.manifest)
        questions = text.split("macro_rules! engine_focuses")[1].split("macro_rules!")[0].split("BuildsOn for $Fact")[0]
        asked = [line for line in questions.splitlines() if "match self {" in line]
        for owner in self.manifest.owners:
            path, module = owner.knowledge.focus, f"$crate::{owner.tag.replace('-', '_')}"
            self.assertEqual(questions.count(f"            {owner.variant}({module}::{path}<$Request>),"), 1 if path else 0, owner.tag)
            for line in asked:
                self.assertEqual(f"Self::{owner.variant}(" in line, path is not None, (owner.tag, line))
            for place, values in (("$Dataset", ["dataset"]), ("$Fact", ["target", "scope"])):
                places = sum(questions.count(f"                match {value} {{\n") for value in values)
                arms = questions.count(f"                    {place}::{owner.variant}(own) => ")
                self.assertTrue(places)
                self.assertEqual(arms, places if path else 0, (owner.tag, place))
        for needed in ("recipe", "signal", "diagnosis"):
            without = deepcopy(self.data)
            del next(row for row in without["engines"] if row["tag"] == "mssql")["knowledge"][needed]
            with self.assertRaisesRegex(ValueError, "a focus needs the recipe that asks it, the signal that it follows and"):
                roster.parse_manifest(without)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("focus", None)
        with self.assertRaisesRegex(ValueError, "a diagnosis needs the focus that asks for it"):
            roster.parse_manifest(nobody)
        for row in nobody["engines"]:
            row["knowledge"].pop("diagnosis", None)
        without_any = roster.render_knowledge_union(roster.parse_manifest(nobody))
        self.assertNotIn("engine_focuses", without_any)
        self.assertNotIn("engine_diagnoses", without_any)

    def test_every_engine_that_asks_a_question_checks_what_it_is_made_from(self):
        text = roster.render_knowledge_union(self.manifest)
        questions, signals = (text.split(f"macro_rules! engine_{name}")[1].split("macro_rules!")[0] for name in ("focuses", "signals"))
        asking = [owner.variant for owner in self.manifest.owners if owner.knowledge.focus]
        silent = [owner.variant for owner in self.manifest.owners if not owner.knowledge.focus]
        own_signal_alone = [owner.variant for owner in self.manifest.owners if owner.knowledge.signal and not owner.knowledge.focus]
        self.assertTrue(asking and silent and own_signal_alone)
        checks = (("fn built_from(", "BuildsOn::built_from(own)", "None"),
                  ("fn is_shown_by_poll(", "is_shown_by_poll_of::<_, _, $Fact, _>(own, poll)", "Ok(false)"),
                  ("fn is_shown_by_row(", "is_shown_by_own_row::<_, $Request, _, _>(own, row)", "false"))
        for macro, union, without in ((questions, "$union", []), (questions, "$Fact", silent), (signals, "$union", own_signal_alone)):
            own = "".join(part.split("\n        }\n")[0] for contract in ("BuildsOn", "Provable<$Source, $Request, $Fact>")
                          for part in macro.split(f"::{contract} for {union} {{")[1:])
            for method, call, nothing in checks:
                self.assertEqual(own.count(method), 1, (union, method))
                answers = own.split(method)[1].split("            }")[0]
                for variant in asking:
                    self.assertIn(f"Self::{variant}(ref own) => ::culprit_protocol::own_focus::{call},", answers, (union, method))
                for variant in without:
                    self.assertIn(f"Self::{variant}(_) => {nothing},", answers)
                self.assertEqual(answers.count("(_)"), len(without), (union, method))
                self.assertNotIn(" _ =>", answers, "a new engine has to say whether it asks")

    def test_only_the_engine_of_an_incident_plans_its_own_questions(self):
        text = roster.render_knowledge_union(self.manifest)
        questions, signals = (text.split(f"macro_rules! engine_{name}")[1].split("macro_rules!")[0] for name in ("focuses", "signals"))
        for owner in self.manifest.owners:
            asks = 1 if owner.knowledge.focus else 0
            module, own = f"$crate::{owner.tag.replace('-', '_')}", owner.variant
            for call in ("next(incident)", "about_request(incident, request, seen, poll)"):
                planned = [line for line in questions.splitlines() if f"if *engine == {module}::ID " in line and call in line]
                self.assertEqual([f"::{own}" in line for line in planned], [True] * asks, (owner.tag, call))
            for macro, made in ((questions, f"{owner.knowledge.focus}<$Request>"), (signals, owner.knowledge.signal)):
                lines = [line for line in macro.splitlines() if f"from_own_row::<_, _, _, _, {module}::" in line]
                self.assertEqual([f"{module}::{made}>(row, poll)" in line and f"Self::{own}(*own)" in line for line in lines],
                                 [True] * asks, (owner.tag, made))

    def test_only_the_engine_that_asked_reads_what_came_back(self):
        questions = roster.render_knowledge_union(self.manifest).split("macro_rules! engine_focuses")[1].split("macro_rules!")[0]
        for owner in self.manifest.owners:
            asks = 1 if owner.knowledge.focus else 0
            path = f"<$crate::{owner.tag.replace('-', '_')}::{owner.knowledge.focus}<$Request> as "
            for call, into in (("::read(own, read)", f"answer.found.map($Answer::{owner.variant})"),
                               ("::has_rows_of(own, read, saved)", f"($Fact::{owner.variant}(own), $Answer::{owner.variant}(saved))"),
                               ("::is_about(&own, saved)", f"$Answer::{owner.variant}(ref saved)"),
                               ("::called_for_by(&own)", f"map($Recipe::{owner.variant})"), ("::finds_incidents(own)", "Some(")):
                lines = [line for line in questions.splitlines() if call in line and path in line]
                self.assertEqual([into in line for line in lines], [True] * asks, (owner.tag, call))

    def test_an_answer_counts_only_for_a_signal_of_its_own_engine(self):
        text = roster.render_knowledge_union(self.manifest)
        diagnoses = text.split("macro_rules! engine_diagnoses")[1].split("macro_rules!")[0]
        for owner in self.manifest.owners:
            path, own = owner.knowledge.diagnosis, owner.variant
            self.assertEqual(diagnoses.count(f"            {own}($crate::{owner.tag.replace('-', '_')}::{path}),"), 1 if path else 0, owner.tag)
            pairs = [line for line in diagnoses.splitlines() if f"(Self::{own}(own), " in line]
            following = f"(Self::{own}(own), Self::{own}(earlier)) => Self::{own}("
            self.assertEqual([f"$Signal::{own}(signal)" in line or following in line for line in pairs], [True] * 2 if path else [], owner.tag)
            self.assertEqual(diagnoses.count(following), 1 if path else 0, owner.tag)

    def test_every_engine_with_a_scheduler_of_its_own_says_what_its_runs_are(self):
        text = roster.render_knowledge_union(self.manifest)
        unions = text.split("macro_rules! engine_runs")[1].split("macro_rules!")[0]
        for part, into in (("identity", "$union"), ("time", "$whole"), ("diagnostics", "$whole")):
            union = unions.split(f"    ({part}")[1].split("\n    };")[0]
            for owner in self.manifest.owners:
                path = f"$crate::{owner.tag}::{getattr(owner.knowledge.runs, part, None)}"
                own = 1 if getattr(owner.knowledge.runs, part, None) else 0
                self.assertEqual(union.count(f"            {owner.variant}({path}),"), own, (part, owner.tag))
                self.assertEqual(union.count(f"impl From<{path}> for {into} "), own, (part, owner.tag))
                answered = 0 if part == "diagnostics" else own
                self.assertEqual(union.count(f"Self::{owner.variant}(ref own) => "), answered, (part, owner.tag))

    def test_engines_that_record_a_session_alike_share_one_variant_and_each_answers_the_census(self):
        text = roster.render_knowledge_union(self.manifest)
        union = text.split("macro_rules! engine_sessions")[1].split("macro_rules!")[0]
        census = text.split("    (session, $each:ident)")[1].split("\n    };")[0]
        recorded = {owner.tag: f"$crate::{owner.tag}::{owner.knowledge.session}" for owner in self.manifest.owners if owner.knowledge.session}
        self.assertIn("postgres", recorded)
        for owner in self.manifest.owners:
            own, path = owner.knowledge.session, recorded.get(owner.knowledge.session_of or owner.tag)
            self.assertEqual(union.count(f"            {owner.variant}({path}),"), 1 if own else 0, owner.tag)
            self.assertEqual(union.count(f"own_rows::Lends<{path}> for $union "), 1 if path else 0, owner.tag)
            self.assertEqual(union.count(f"impl From<{path}> for $union "), 1 if path else 0, owner.tag)
            if owner.knowledge.session_of:
                path = path.replace(f"$crate::{owner.knowledge.session_of}::", f"$crate::{owner.tag}::")
                self.assertIn(f'#[cfg(all(feature = "{owner.tag}", not(feature = "{owner.knowledge.session_of}")))]', union)
            self.assertEqual(census.count(f"$each::<{path}>($crate::{owner.tag}::ID),"), 1 if path else 0, owner.tag)
        nobody = deepcopy(self.data)
        next(row for row in nobody["engines"] if row["tag"] == "yugabyte")["knowledge"]["session_of"] = "sqlite"
        with self.assertRaisesRegex(ValueError, "session_of must name an engine with a session of its own"):
            roster.parse_manifest(nobody)

    def test_a_shared_type_keeps_its_wire_variant_whichever_family_members_are_installed(self):
        knowledge = {row["tag"]: row["knowledge"] for row in self.data["engines"]}
        knowledge["mysql"]["kept_of"] = {"command": "postgres"}
        union = roster.render_knowledge_union(roster.parse_manifest(self.data))
        # Neither the original producer nor another selected member needs to be a dependency.
        path = knowledge["postgres"]["kept"]["command"]
        for tag, guard in (
            ("postgres", 'feature = "postgres"'),
            ("yugabyte", 'all(feature = "yugabyte", not(feature = "postgres"))'),
            ("mysql", 'all(feature = "mysql", not(any(feature = "postgres", feature = "yugabyte")))'),
        ):
            expected = f'#[cfg({guard})]\n            Postgres(Box<$crate::{tag}::{path}>),'
            self.assertIn(expected, union)
        knowledge["mysql"]["kept_of"] = {"command": "yugabyte"}
        with self.assertRaisesRegex(ValueError, "kept_of.command must name an engine with a command type of its own"):
            roster.parse_manifest(self.data)

    def test_a_shared_scan_borrows_and_updates_the_same_family_variant(self):
        owner = next(row["knowledge"] for row in self.data["engines"] if row["tag"] == "sqlite")
        owner["kept_of"] = {"scan": "mssql"}
        union = roster.render_knowledge_union(roster.parse_manifest(self.data))
        places = union.split("macro_rules! engine_places")[1].split("macro_rules!")[0]
        place = places.split("engine: $crate::sqlite::ID,")[1].split("}),")[0]
        self.assertIn("recorded: |fact: &$recorded| match fact { $recorded::Mssql(own)", place)
        self.assertIn("recorded_mut: |fact: &mut $recorded| match fact { $recorded::Mssql(own)", place)

    def test_an_engine_that_saves_its_settings_answers_for_its_own_formats(self):
        text = roster.render_knowledge_union(self.manifest)
        union = text.split("macro_rules! engine_settings")[1].split("macro_rules!")[0]
        for owner in self.manifest.owners:
            path, saves = f"$crate::{owner.tag}::{owner.knowledge.settings}", 1 if owner.knowledge.settings else 0
            self.assertEqual(union.count(f"            {owner.variant}({path}),"), saves, owner.tag)
            self.assertEqual(union.count(f"Self::{owner.variant}(_) => $crate::{owner.tag}::ID,"), saves, owner.tag)
            self.assertEqual(union.count(f"Self::{owner.variant}(own) => ::culprit_check_kit::own_settings::OwnSettings::"), 6 * saves, owner.tag)
            self.assertEqual(union.count(f"impl From<{path}> for $union "), saves, owner.tag)

    def test_each_engine_has_a_place_only_where_it_knows_something_alone(self):
        unions = roster.render_knowledge_union(self.manifest).split("macro_rules! engine_kept")[1]
        for place in roster.KEPT:
            union = unions.split(f"    ({place}, ")[1].split("\n    };")[0]
            for owner in self.manifest.owners:
                path = f"$crate::{owner.tag}::{owner.knowledge.kept.get(place)}"
                known = place in owner.knowledge.kept
                self.assertEqual(f"{owner.variant}(Box<{path}>)" in union, known, (place, owner.tag))
                self.assertEqual(f"Self::{owner.variant}(ref mut own) => ::culprit_model::own_facts::ShareOwn::share" in union, known)
                self.assertEqual(f"Self::{owner.variant}(ref own) => ::culprit_model::own_facts::OwnTable::parts" in union,
                                 known and place == "table")
                self.assertEqual(f"Self::{owner.variant}(ref own) => ::culprit_model::own_facts::DescribesScan::has_plan_cache" in union,
                                 known and place == "scan")
                self.assertEqual(f"Self::{owner.variant}(ref own) => ::culprit_model::own_facts::OwnQuery::compilation_memory" in union,
                                 known and place == "query")

    def test_replica_roles_and_retained_plans_belong_only_to_engines_that_declare_them(self):
        text = roster.render_knowledge_union(self.manifest)
        roles = text.split("macro_rules! engine_replica_roles")[1].split("macro_rules!")[0]
        plans = text.split("macro_rules! engine_retained_plans")[1].split("macro_rules!")[0]
        recipes = text.split("macro_rules! engine_recipes")[1].split("macro_rules!")[0]
        reports = text.split("macro_rules! engine_reports")[1].split("macro_rules!")[0]
        diagnoses = text.split("macro_rules! engine_diagnoses")[1].split("macro_rules!")[0]
        self.assertIn("OwnReport::try_shown(own, policy)", reports)
        self.assertIn("ExplainsDiagnosis::<$Source, $Request>::explain(own, read)", diagnoses)
        for owner in self.manifest.owners:
            module = f"$crate::{owner.tag.replace('-', '_')}"
            role_path = f"{module}::{owner.knowledge.replica_role}"
            self.assertEqual(f"            {owner.variant}({role_path})," in roles, owner.knowledge.replica_role is not None, owner.tag)
            self.assertEqual(f"impl From<{role_path}> for $union" in roles, owner.knowledge.replica_role is not None, owner.tag)
            plan_path = f"{module}::{owner.knowledge.retained_plan}"
            self.assertEqual(f"            {owner.variant}({plan_path})," in plans, owner.knowledge.retained_plan is not None, owner.tag)
            self.assertEqual(f"impl From<{plan_path}> for $union" in plans, owner.knowledge.retained_plan is not None, owner.tag)
            recipe_path = f"{module}::{owner.knowledge.recipe}"
            self.assertEqual(f"impl From<{recipe_path}> for $union" in recipes, owner.knowledge.recipe is not None, owner.tag)
            report_path = f"{module}::{owner.knowledge.reports}"
            self.assertEqual(f"own_rows::Lends<{report_path}> for $union" in reports, owner.knowledge.reports is not None, owner.tag)
        nobody = deepcopy(self.data)
        for row in nobody["engines"]:
            row["knowledge"].pop("replica_role", None)
            row["knowledge"].pop("retained_plan", None)
        without = roster.render_knowledge_union(roster.parse_manifest(nobody))
        self.assertNotIn("engine_replica_roles", without)
        self.assertNotIn("engine_retained_plans", without)

    def test_each_engine_s_checks_reach_only_what_that_engine_keeps(self):
        checking = [owner for owner in self.manifest.owners if owner.knowledge.prepared]
        self.assertTrue(checking)
        macro = roster.render_knowledge_union(self.manifest).split("macro_rules! engine_places")[1].split("macro_rules!")[0]
        places = {owner.tag: place for owner, place in zip(checking, macro.split("Box::new(Place {")[1:], strict=True)}
        for owner in checking:
            self.assertIn(f"engine: $crate::{owner.tag}::ID,", places[owner.tag])
            fields = [(field, owner.variant, kept in owner.knowledge.kept)
                      for kept, field in (("scan", "recorded"), ("query", "measured"), ("index", "on_index"))]
            for field, variant, known in (*fields, ("planned", owner.native_plan_facts and owner.native_variant, owner.native_plan_facts)):
                lends = f"{field}: |fact: &${field}| match fact {{ ${field}::{variant}(own) => Some(own), _ => None }},"
                self.assertIn(lends if known else f"{field}: |_| None,", places[owner.tag], (owner.tag, field))
            writes = f"recorded_mut: |fact: &mut $recorded| match fact {{ $recorded::{owner.variant}(own) => Some(own), _ => None }},"
            self.assertIn(writes if "scan" in owner.knowledge.kept else "recorded_mut: |_| None,", places[owner.tag], owner.tag)

    def test_manifest_rejects_bad_knowledge_declarations(self):
        cases = (
            ({"package": "culprit-core"}, "must name the engine's own package"),
            ({"fact": "facts::MssqlFact<Row>"}, "must be the path of a Rust type"),
            ({"over": ["Row", "Row"]}, "duplicate mssql over"),
            ({"over": ["row"]}, "must name types of the host"),
            ({"answers": ["samples", "samples"]}, "duplicate mssql answers"),
            ({"answers": ["every"]}, "answer groups without a declaration or an engine"),
            ({"reports": "own_reports::reports()"}, "must be the path of a Rust type"),
            ({"datasets": True}, "datasets must be the path of a Rust type, dataset, and may have a question"),
            ({"datasets": {"question": "dataset::MssqlQuestion"}}, "datasets must be the path of a Rust type, dataset"),
            ({"histories": 2}, "histories must say whether"),
            ({"signal": "signal()"}, "must be the path of a Rust type"),
            ({"gauge": "gauge<Row>"}, "must be the path of a Rust type"),
            ({"interval": "history()"}, "must be the path of a Rust type"),
            ({"cached_statement": "cached<Row>"}, "must be the path of a Rust type"),
            ({"remote_reads": "remote<Row>"}, "must be the path of a Rust type"),
            ({"session_work": "work()"}, "must be the path of a Rust type"),
            ({"replica_role": "role()"}, "must be the path of a Rust type"),
            ({"retained_plan": "plan<Row>"}, "must be the path of a Rust type"),
            ({"recipe": 7}, "must be the path of a Rust type"),
            ({"focus": "Question<Row>"}, "focus must be the path of a Rust type"),
            ({"diagnosis": "found()"}, "diagnosis must be the path of a Rust type"),
            ({"recipe": None, "focus": "question::Question"}, "recipe must be the path of a Rust type"),
            ({"incidents": {"incident": "incidents::Own"}}, "incidents must be the paths of two Rust types"),
            ({"incidents": {"incident": "incidents::Own", "family": "own()"}}, "incidents must be the paths of two Rust types"),
            ({"runs": {"time": "jobs::RunTime"}}, "runs must be the path of a Rust type"),
            ({"runs": {"identity": "jobs::Run", "status": "jobs::Status"}}, "runs must be the path of a Rust type"),
            ({"kept": {"table": "table()"}}, "table must be the path of a Rust type"),
            ({"session": "session"}, "session must be the path of a Rust type"),
            ({"session": "sessions::Session", "session_of": "mysql"}, "session_of must stand alone"),
            ({"session_of": []}, "session_of must name a producer"),
            ({"kept_of": {"query": None}}, "kept_of must name a producer"),
            ({"kept": {"query": "Family"}, "kept_of": {"query": "mysql"}}, "cannot also name a producer"),
            ({"session": None, "session_of": "sqlite"}, "session must be the path of a Rust type"),
            ({"settings": ["Format"]}, "settings must be the path of a Rust type"),
            ({"kept": {"column": "Column"}}, "kept must name types for scan, table, index, query, retries, command, wait"),
            ({"conditions": {"family": "conditions::Family"}}, "conditions must be the path of a Rust type"),
            ({"conditions": {"condition": "own()"}}, "conditions must be the path of a Rust type"),
            ({"limit": 5}, "knowledge must declare"),
        )
        for change, message in cases:
            with self.subTest(change=change):
                modified = deepcopy(self.data)
                next(row for row in modified["engines"] if row["tag"] == "mssql")["knowledge"].update(change)
                with self.assertRaisesRegex(ValueError, message):
                    roster.parse_manifest(modified)
        nobody = deepcopy(self.data)
        nobody["answer_groups"]["unasked"] = "A group that no engine answers."
        with self.assertRaisesRegex(ValueError, "answer groups without a declaration or an engine: unasked"):
            roster.parse_manifest(nobody)
        everyone = deepcopy(self.data)
        everyone["answer_groups"]["every"] = "Declared by hand."
        with self.assertRaisesRegex(ValueError, "asks all engines"):
            roster.parse_manifest(everyone)


if __name__ == "__main__":
    unittest.main()
