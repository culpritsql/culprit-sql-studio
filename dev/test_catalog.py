import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import catalog_ownership

spec = importlib.util.spec_from_file_location("catalog", Path(__file__).with_name("catalog.py"))
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)
merge_spec = importlib.util.spec_from_file_location("merge_catalog", Path(__file__).with_name("merge-catalog.py"))
merge_catalog = importlib.util.module_from_spec(merge_spec)
merge_spec.loader.exec_module(merge_catalog)


class CatalogSourcePaths(unittest.TestCase):
    def test_browser_scans_model_facets_and_the_manifest_owners(self):
        from types import SimpleNamespace
        root = Path("/source")
        manifest = SimpleNamespace(owners=[SimpleNamespace(path="crates/engines/example/portable")])
        sources = catalog.browser_catalog_source_dirs(root, manifest)
        self.assertIn(root / "crates/culprit-model/src", sources)
        self.assertIn(root / "crates/engines/example/portable/src", sources)
        self.assertIn(root / "crates/engines/postgres-family/portable/src", sources)
        moved = {
            "engines/mod.rs": "engine_facts.rs",
            "engines/profile.rs": "profile.rs",
            "engines/presentation.rs": "presentation.rs",
            "model/capability.rs": "capability.rs",
            "model/span.rs": "span.rs",
        }
        for previous, current in moved.items():
            self.assertIn(f"crates/culprit-model/src/{current}", catalog.BROWSER_CATALOG_RAW)
            self.assertNotIn(f"crates/culprit-core/src/{previous}", catalog.BROWSER_CATALOG_RAW)


class TranslationSources(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.locales = self.root / "locales"
        self.locales.mkdir()
        rule = self.root / "catalog-owners.toml"
        rule.write_text('metadata = "metadata"\n[owners.model]\nfragment = "model"\nkeys = ["message"]\n')
        state = patch.multiple(catalog, ROOT=self.root, LOCALES=self.locales, OWNERSHIP=rule)
        state.start()
        self.addCleanup(state.stop)
        self.write("en", "Read {name}.")
        self.write("fr", "Lire {name}.")

    def write(self, code, message):
        catalog.save(code, {"_meta": {"english_name": code}, "message": message})

    def test_rewording_without_argument_changes_requires_review(self):
        catalog.review("fr")
        self.write("en", "Inspect {name}.")
        stale = catalog.stale_messages(catalog.load("en"), catalog.load("fr"))
        self.assertEqual(stale["message"]["status"], "stale")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(catalog.stale("fr", check=True), 1)
        catalog.review("fr")
        self.assertEqual(catalog.stale_messages(catalog.load("en"), catalog.load("fr")), {})

    def test_adding_a_translation_tracks_only_the_submitted_messages(self):
        changes = self.root / "translation.json"
        changes.write_text(json.dumps({"message": "Inspecter {name}."}))
        with contextlib.redirect_stdout(io.StringIO()):
            catalog.add("fr", changes)
        self.assertEqual(catalog.stale_messages(catalog.load("en"), catalog.load("fr")), {})
        self.write("en", "Read {table}.")
        with self.assertRaisesRegex(SystemExit, "arguments differ"):
            catalog.add("fr", changes)

    def test_history_keeps_the_original_english_source(self):
        def commit():
            subprocess.run(["git", "-C", str(self.root), "add", "locales"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(self.root), "-c", "user.name=Catalog test", "-c", "user.email=catalog@example.invalid", "commit", "-m", "Catalog"], check=True, capture_output=True)

        subprocess.run(["git", "init", "-q", str(self.root)], check=True, capture_output=True)
        for sentence in ("Read {name}.", "Inspect {name}."):
            self.write("en", sentence)
            for code in ("en", "fr"):
                (self.locales / f"{code}.json").write_text(catalog_ownership.catalog_text(catalog.load(code)))
            commit()
        catalog.track("fr")
        self.assertEqual(catalog.load("fr")["_meta"]["source_hashes"]["message"], catalog.fingerprint("Read {name}."))
        self.assertEqual(catalog.stale_messages(catalog.load("en"), catalog.load("fr"))["message"]["status"], "stale")

    def test_history_reads_fragment_edits_without_published_bundles(self):
        def commit():
            subprocess.run(["git", "-C", str(self.root), "add", "catalog-owners.toml", "metadata", "model"],
                           check=True, capture_output=True)
            subprocess.run(["git", "-C", str(self.root), "-c", "user.name=Catalog test",
                            "-c", "user.email=catalog@example.invalid", "commit", "-m", "Fragments"],
                           check=True, capture_output=True)

        subprocess.run(["git", "init", "-q", str(self.root)], check=True, capture_output=True)
        commit()
        self.write("en", "Inspect {name}.")
        commit()
        catalog.track("fr")
        self.assertEqual(catalog.stale_messages(catalog.load("en"), catalog.load("fr"))["message"]["status"], "stale")
        self.assertEqual(catalog.load("fr")["_meta"]["source_hashes"]["message"], catalog.fingerprint("Read {name}."))

    def test_add_and_stale_ignore_the_flattened_projection(self):
        self.write("en", "Read {name}.")
        (self.locales / "en.json").write_text('{"_meta": {}, "message": "Read {wrong}."}')
        changes = self.root / "translation.json"
        changes.write_text(json.dumps({"message": "Inspecter {name}."}))
        with contextlib.redirect_stdout(io.StringIO()):
            catalog.add("fr", changes)
            self.assertEqual(catalog.stale("fr", check=True), 0)
        self.assertEqual(catalog.load("fr")["message"], "Inspecter {name}.")
        self.assertTrue((self.root / "model/fr.json").is_file())
        self.assertFalse((self.locales / "fr.json").exists())

    def test_a_batch_cannot_claim_to_translate_english_changed_after_export(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            catalog.todo("fr")
        batch = json.loads(output.getvalue())
        batch["message"] = "Lire {name}."
        path = self.root / "translation.json"
        path.write_text(json.dumps(batch))
        self.write("en", "Inspect {name}.")
        with self.assertRaisesRegex(SystemExit, "English changed since this batch was exported"):
            catalog.add("fr", path)
        self.assertEqual(catalog.load("fr")["message"], "Lire {name}.")


class CatalogMerges(unittest.TestCase):
    def test_independent_translation_reviews_merge_alongside_their_messages(self):
        base = {"_meta": {"source_hashes": {}}, "first": "old", "second": "old"}
        ours = {"_meta": {"source_hashes": {"first": "source1"}}, "first": "new1", "second": "old"}
        theirs = {"_meta": {"source_hashes": {"second": "source2"}}, "first": "old", "second": "new2"}
        merged, conflicts = merge_catalog.merge(base, ours, theirs)
        self.assertEqual(conflicts, [])
        self.assertEqual(merged, {"_meta": {"source_hashes": {"first": "source1", "second": "source2"}}, "first": "new1", "second": "new2"})

    def test_conflicting_sources_are_reported_at_the_message_key(self):
        merged, conflicts = merge_catalog.merge(
            {"_meta": {"source_hashes": {"first": "old"}}},
            {"_meta": {"source_hashes": {"first": "one"}}},
            {"_meta": {"source_hashes": {"first": "two"}}})
        self.assertEqual(conflicts, ["_meta.source_hashes.first"])
        self.assertEqual(merged["_meta"]["source_hashes"]["first"], "one")


class CatalogOwnership(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.root = root
        self.map_path = root / "catalog-owners.toml"
        self.browser = root / "browser-catalog.keys"
        self.english_path = root / "en.json"
        self.english = {
            "_meta": {"name": "English", "source_hashes": {"common.read": "fingerprint", "removed.key": "old"}},
            "common.read": "Read {name}.",
            "model.explicit": "Done.",
            "provider.example.denied": "Échec de la lecture.",
        }
        self.rules = """
metadata = "metadata"

[owners.model]
fragment = "model/locales"
prefixes = ["common."]
keys = ["model.explicit"]

[owners."engine.example.provider"]
fragment = "engines/example/locales/provider"
browser_limit = 1
prefixes = ["provider.example."]
"""
        self.map_path.write_text(self.rules, encoding="utf-8")
        self.browser.write_text("common.read\n", encoding="utf-8")
        self.write_english()

    def write_english(self):
        # Build fixtures by file placement; the check itself must diagnose unowned keys.
        ownership = catalog_ownership.Ownership.read(self.map_path)
        owners = {
            key: ownership.exact.get(key) or catalog_ownership.prefix_owner(ownership.prefixes, key) or "model"
            for key in self.english if key != "_meta"
        }
        metadata, fragments = catalog_ownership.project(self.english, owners, ownership.fragments)
        catalog_ownership.write_projection(
            catalog_ownership.projection_files(self.root, ownership, "en", metadata, fragments)
        )
        self.english_path.write_bytes(catalog_ownership.catalog_text(self.english).encode("utf-8"))

    def check(self, *, write=True):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            catalog_ownership.check(self.english_path.parent, self.map_path, self.browser, root=self.root, write=write)
        return output.getvalue()

    def test_disk_fragments_recombine_exact_bytes_and_detect_drift(self):
        self.check()
        metadata = json.loads((self.root / "metadata/en.json").read_bytes())
        self.assertEqual(metadata["source_hashes"], {"removed.key": "old"})
        path = self.root / "model/locales/en.json"
        expected = path.read_bytes()
        self.assertIn(b'"common.read": "fingerprint"', expected)
        self.check(write=False)
        path.write_bytes(expected.replace(b"Read", b"Find"))
        with self.assertRaisesRegex(ValueError, "do not round-trip byte for byte"):
            self.check(write=False)
        self.check()
        self.assertNotEqual(path.read_bytes(), expected)
        self.assertIn(b"Find", self.english_path.read_bytes())
        self.check(write=False)

    def test_check_refuses_a_message_in_the_wrong_owner(self):
        self.check()
        left = self.root / "model/locales/en.json"
        right = self.root / "engines/example/locales/provider/en.json"
        model = json.loads(left.read_bytes())
        engine = json.loads(right.read_bytes())
        engine["model.explicit"] = model.pop("model.explicit")
        for path, data in [(left, model), (right, engine)]:
            path.write_text(catalog_ownership.catalog_text(data), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "fragment differs"):
            self.check(write=False)

    def test_write_moves_a_message_to_its_new_owner_in_every_language(self):
        ownership = catalog_ownership.Ownership.read(self.map_path)
        french = {"_meta": {"name": "Français", "source_hashes": {"common.read": "fingerprint"}},
                  "common.read": "Lire {name}.", "model.explicit": "Terminé."}
        metadata, fragments = catalog_ownership.project(
            french, ownership.resolve(self.english, self.map_path), ownership.fragments)
        catalog_ownership.write_projection(
            catalog_ownership.projection_files(self.root, ownership, "fr", metadata, fragments))
        self.check()
        bundles = [self.root / f"{language}.json" for language in ("en", "fr")]
        published = [path.read_bytes() for path in bundles]

        self.map_path.write_text(self.rules.replace('prefixes = ["common."]\n', "")
                                 .replace('prefixes = ["provider.example."]', 'prefixes = ["common.", "provider.example."]')
                                 .replace("browser_limit = 1", "browser_limit = 2"), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"fragment differs .*ownership --write"):
            self.check(write=False)
        fragment, english = self.root / "model/locales/fr.json", self.root / "model/locales/en.json"
        whole, unmoved = fragment.read_bytes(), english.read_bytes()
        fragment.write_bytes(whole.replace(b"model.explicit", b"model.unknown"))
        with self.assertRaisesRegex(ValueError, "absent from English"):
            self.check()
        self.assertEqual(english.read_bytes(), unmoved)
        fragment.write_bytes(whole)
        self.check()
        self.check(write=False)
        for language, text in (("en", "Read {name}."), ("fr", "Lire {name}.")):
            left = json.loads((self.root / f"model/locales/{language}.json").read_bytes())
            right = json.loads((self.root / f"engines/example/locales/provider/{language}.json").read_bytes())
            self.assertEqual(left["_meta"], {})
            self.assertNotIn("common.read", left)
            self.assertIn("model.explicit", left)
            self.assertEqual((right["common.read"], right["_meta"]["source_hashes"]), (text, {"common.read": "fingerprint"}))
        self.assertEqual([path.read_bytes() for path in bundles], published)

    def test_namespace_owns_new_keys_without_map_edits(self):
        self.english["common.write"] = "Write {name}."
        self.write_english()
        self.assertIn("4 keys, 2 owners. Byte-for-byte round trip verified for 1 locale", self.check())

    def test_unowned_key_reports_where_to_add_its_rule(self):
        self.english["other.new"] = "New."
        self.write_english()
        with self.assertRaisesRegex(ValueError, r"unowned English keys: other\.new\nAdd .*catalog-owners\.toml"):
            self.check()

    def test_doubly_owned_exact_key_is_rejected(self):
        self.map_path.write_text(self.rules + 'keys = ["model.explicit"]\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"model\.explicit.*two ownership rules"):
            self.check()

    def test_prefix_and_exact_rule_cannot_overlap(self):
        self.map_path.write_text(self.rules + 'keys = ["common.read"]\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"common\.read.*exact rule.*prefix rule"):
            self.check()

    def test_nested_prefix_cannot_shadow_even_without_current_keys(self):
        self.map_path.write_text(self.rules + """
[owners."feature.example"]
fragment = "feature/locales"
prefixes = ["common.future."]
""", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"overlapping ownership prefixes .*common\.future"):
            self.check()

    def test_projection_preserves_locale_metadata_and_historical_fingerprints(self):
        ownership = catalog_ownership.Ownership.read(self.map_path)
        owners = ownership.resolve(self.english, self.map_path)
        metadata, fragments = catalog_ownership.project(self.english, owners, ownership.fragments)
        self.assertEqual(metadata["source_hashes"], {"removed.key": "old"})
        self.assertEqual(fragments["model/locales"].fingerprints, {"common.read": "fingerprint"})
        self.assertEqual(fragments["engines/example/locales/provider"].messages,
                         {"provider.example.denied": "Échec de la lecture."})
        catalog_ownership.verify_round_trip(self.english_path, self.english_path.read_bytes(), metadata, fragments)

    def test_fragment_that_does_not_round_trip_is_rejected(self):
        ownership = catalog_ownership.Ownership.read(self.map_path)
        owners = ownership.resolve(self.english, self.map_path)
        metadata, fragments = catalog_ownership.project(self.english, owners, ownership.fragments)
        fragments["model/locales"].fingerprints.clear()
        with self.assertRaisesRegex(ValueError, r"en\.json: catalog fragments do not round-trip byte for byte"):
            catalog_ownership.verify_round_trip(self.english_path, self.english_path.read_bytes(), metadata, fragments)

    def test_round_trip_compares_bytes_even_when_json_is_equal(self):
        self.english_path.write_text(json.dumps(self.english), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"en\.json: catalog fragments do not round-trip byte for byte"):
            self.check(write=False)

    def test_provider_owned_browser_key_is_reported(self):
        self.browser.write_text("common.read\nprovider.example.denied\n", encoding="utf-8")
        output = self.check()
        self.assertIn("2 keys checked, 1 outside portable ownership", output)
        self.assertIn("provider.example.denied -> engine.example.provider (engines/example/locales/provider)", output)
        self.browser.write_text("common.read\n", encoding="utf-8")
        self.assertIn("1 keys checked, 0 outside portable ownership", self.check())

    def test_browser_owner_growth_fails_even_when_total_does_not_grow(self):
        self.map_path.write_text(self.rules + """
[owners."feature.example"]
fragment = "feature/locales"
browser_limit = 1
prefixes = ["feature.example."]
""", encoding="utf-8")
        self.english.update({"feature.example.about": "About", "provider.example.unavailable": "Unavailable"})
        self.write_english()
        self.browser.write_text("common.read\nfeature.example.about\nprovider.example.denied\n", encoding="utf-8")
        self.assertIn("2 outside portable ownership", self.check())
        self.browser.write_text("common.read\nprovider.example.denied\nprovider.example.unavailable\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"engine\.example\.provider: 2 \(limit 1\)"):
            self.check()

    def test_browser_owner_without_a_recorded_limit_cannot_add_a_key(self):
        self.map_path.write_text(self.rules.replace("browser_limit = 1\n", ""), encoding="utf-8")
        self.browser.write_text("common.read\nprovider.example.denied\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"engine\.example\.provider: 1 \(limit 0\)"):
            self.check()

    def test_moving_a_browser_key_allows_only_a_lower_owner_limit(self):
        self.browser.write_text("common.read\nprovider.example.denied\n")
        self.assertIn("1 outside portable ownership", self.check())
        self.map_path.write_text(self.rules
                                 .replace('keys = ["model.explicit"]', 'keys = ["model.explicit", "provider.example.denied"]')
                                 .replace('browser_limit = 1\nprefixes = ["provider.example."]',
                                          'keys = ["provider.example.future"]'))
        self.english["provider.example.future"] = "New provider wording."
        self.write_english()
        self.assertIn("0 outside portable ownership", self.check(write=False))
        self.browser.write_text("common.read\nprovider.example.denied\nprovider.example.future\n")
        with self.assertRaisesRegex(ValueError, r"engine\.example\.provider: 1 \(limit 0\)"):
            self.check(write=False)

    def test_declared_browser_files_cover_every_selected_fragment(self):
        ownership = catalog_ownership.Ownership.read(self.map_path)
        owners = ownership.resolve(self.english, self.map_path)
        index = catalog_ownership.bundle_index(
            ownership, ["common.read", "provider.example.denied"], owners, ["en"]
        )
        self.assertEqual(catalog_ownership.browser_inputs(index), {
            "index": catalog_ownership.INPUT_INDEX,
            "metadata": "metadata/en.json",
            "model": "model/locales/en.json",
            "engine.example.provider": "engines/example/locales/provider/en.json",
        })


class MaterializedCatalogs(unittest.TestCase):
    def test_published_bundles_recombine_from_disk_in_all_nine_locales(self):
        ownership = catalog_ownership.Ownership.read(catalog.OWNERSHIP)
        languages = ("en", "de", "es", "fr", "ja", "ko", "pt-BR", "ru", "zh-Hans")
        self.assertEqual({path.stem for path in catalog.LOCALES.glob("*.json")}, set(languages))
        for language in languages:
            with self.subTest(language=language):
                path = catalog.LOCALES / f"{language}.json"
                metadata, fragments = catalog_ownership.read_projection(catalog.ROOT, ownership, language)
                self.assertEqual(len(fragments), len(ownership.fragments))
                catalog_ownership.verify_round_trip(path, path.read_bytes(), metadata, fragments)


if __name__ == "__main__":
    unittest.main()
