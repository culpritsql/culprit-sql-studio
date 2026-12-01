from contextlib import nullcontext
from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dev.browser.browser_release import candidate_digest, published_baseline, registry_identity, resolve_next_version, resolve_staged_release
from dev.browser.check_browser_surface import check_surface


class BrowserReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.candidate, self.released = (self.root / name for name in ("candidate", "released"))
        self.manifest = {"name": "sample", "type": "module", "version": "0.6.13",
                         "exports": {".": {"types": "./pkg/index.d.ts", "import": "./pkg/index.js"}}}
        for directory in (self.candidate, self.released):
            (directory / "pkg/models").mkdir(parents=True)
            (directory / "package.json").write_text(json.dumps(self.manifest))
            (directory / "pkg/index.js").write_text("export const parse = () => 1;")
            (directory / "pkg/index.d.ts").write_text("export function parse(): number;")
            (directory / "pkg/models/Plan.d.ts").write_text("export type Plan = number;")
            (directory / "pkg/styles.css").write_text("body {}")
            (directory / "README.md").write_text("# Viewer")
            (directory / "LICENSE").write_text("MIT")
        self.baseline = {"tag": "v0.6.13", "commit": "a" * 40}
        self.receipt = {**self.baseline, "candidate_sha256": candidate_digest(self.candidate)}
        (self.root / "packages").mkdir()
        self.floors = self.root / "packages/browser-version-floors.json"
        self.floors.write_text(json.dumps({"sample": "0.6.0"}))

    def resolve(self, receipt):
        with patch("dev.browser.browser_release.published_baseline", return_value=self.baseline), \
             patch("dev.browser.browser_release.released_package", return_value=nullcontext(self.released)):
            return resolve_staged_release(self.candidate, self.root, receipt, root=self.root)

    def test_patch_and_floor_are_monotonic_for_each_current_release(self):
        for patch_number in (39, 13):
            version = f"0.6.{patch_number}"
            self.assertEqual(resolve_next_version("0.6.0", version, pkg_changed=True), (f"0.6.{patch_number + 1}", True))
            self.assertEqual(resolve_next_version("0.7.0", version, pkg_changed=True), ("0.7.0", True))
            self.assertEqual(resolve_next_version("0.7.0", version, pkg_changed=False), (version, False))

    def test_minor_required_for_each_kind_of_surface_change(self):
        self.assertFalse(check_surface(self.candidate, self.released, "0.6.0", "v0.6.13"))
        for name, content in [("index.js", "export const decode = () => 1;"),
                              ("models/Plan.d.ts", "export type Plan = string;"),
                              ("index.d.ts", "export function parse(input: string): number;")]:
            path = self.candidate / "pkg" / name
            original = path.read_text()
            path.write_text(content)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "minor floor"):
                check_surface(self.candidate, self.released, "0.6.14", "v0.6.13")
            self.assertTrue(check_surface(self.candidate, self.released, "0.7.0", "v0.6.13"))
            path.write_text(original)

    def test_viewer_stylesheet_export_alone_requires_minor_and_releases(self):
        self.manifest["exports"]["./styles.css"] = "./pkg/styles.css"
        (self.candidate / "package.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "minor floor"):
            check_surface(self.candidate, self.released, "0.6.0", "v0.6.13")
        self.floors.write_text(json.dumps({"sample": "0.7.0"}))
        self.assertTrue(check_surface(self.candidate, self.released, "0.7.0", "v0.6.13"))
        result = self.resolve({**self.baseline, "candidate_sha256": candidate_digest(self.candidate)})
        self.assertTrue(result["should_tag"])
        self.assertEqual(result["version"], "0.7.0")

    def test_changed_candidate_or_moved_tag_refused_before_writing_manifest(self):
        manifest_path = self.candidate / "package.json"
        for path, data in [(self.candidate / "pkg/index.d.ts", "export {};"),
                           (manifest_path, json.dumps({**self.manifest, "peerDependencies": {"react": "^19"}})),
                           (self.candidate / "LICENSE", "different")]:
            before = path.read_text()
            path.write_text(data)
            manifest_before = manifest_path.read_bytes()
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, "receipt disagrees"):
                self.resolve(self.receipt)
            self.assertEqual(manifest_path.read_bytes(), manifest_before)
            path.write_text(before)
        for receipt in ({**self.receipt, "commit": "b" * 40}, {"tag": "v0.6.13"}, None):
            with self.assertRaisesRegex(RuntimeError, "receipt disagrees"):
                self.resolve(receipt)

    def test_only_version_and_build_metadata_churn_keeps_verified_candidate_and_skips_tag(self):
        (self.candidate / "pkg/build-report.json").write_text('{"host":"another runner"}')
        (self.candidate / "package.json").write_text(json.dumps({**self.manifest, "version": "0.0.0-build"}))
        self.assertEqual(candidate_digest(self.candidate), self.receipt["candidate_sha256"])
        self.assertFalse(self.resolve(self.receipt)["should_tag"])


class PublishedBaselineTests(unittest.TestCase):
    def test_highest_stable_registry_version_precedes_comparison_with_tag(self):
        name = "@culpritsql/plans"
        release = {"name": name, "version": "0.6.39", "gitHead": "a" * 40}
        metadata = {"name": name, "dist-tags": {"latest": "0.6.8"}, "versions": {
            "0.6.8": {}, "0.6.39": release, "0.6.39-beta.1": {}}}
        with patch("dev.browser.browser_release.urlopen", return_value=BytesIO(json.dumps(metadata).encode())) as request:
            self.assertEqual(registry_identity(name), ("0.6.39", "a" * 40))
        request.assert_called_once_with("https://registry.npmjs.org/%40culpritsql%2Fplans", timeout=30)
        for change in ({"gitHead": None}, {"name": "other"}, {"version": "0.6.40"}):
            metadata["versions"]["0.6.39"] = {**release, **change}
            with patch("dev.browser.browser_release.urlopen", return_value=BytesIO(json.dumps(metadata).encode())), \
                 self.assertRaisesRegex(RuntimeError, "Check registry access"):
                registry_identity(name)
        with patch("dev.browser.browser_release.urlopen", side_effect=OSError("offline")), self.assertRaisesRegex(RuntimeError, "offline"):
            registry_identity(name)

    def test_newer_registry_prerelease_blocks_the_older_stable_line(self):
        name = "@culpritsql/plans"
        versions = {"0.6.39": {"name": name, "version": "0.6.39", "gitHead": "a" * 40},
                    "0.7.0-rc.2": {}, "0.7.0-rc.10": {}, "0.7.0-beta": {}}
        for latest in ("0.6.39", "0.7.0-rc.10"):
            metadata = {"name": name, "versions": versions, "dist-tags": {"latest": latest}}
            with self.subTest(latest=latest), patch("dev.browser.browser_release.urlopen", return_value=BytesIO(json.dumps(metadata).encode())), \
                 self.assertRaisesRegex(RuntimeError, r"prerelease 0.7.0-rc.10.*stable 0.6.39.*Decide"):
                registry_identity(name)
        del versions["0.6.39"]
        with patch("dev.browser.browser_release.urlopen", return_value=BytesIO(json.dumps(metadata).encode())), \
             self.assertRaisesRegex(RuntimeError, "no published stable"):
            registry_identity(name)

    def test_deleted_unpublished_and_moved_stable_tags_fail_closed(self):
        for tag, commit, accepts in [("v0.6.39", "a" * 40, True), ("v0.6.38", "a" * 40, False),
                                     ("v0.6.40", "a" * 40, False), ("v0.6.39", "b" * 40, False), ("", "", False)]:
            tags = "\n".join([tag, "v0.7.0-beta.1"])
            with self.subTest(tag=tag, commit=commit), \
                 patch("dev.browser.browser_release.registry_identity", return_value=("0.6.39", "a" * 40)), \
                 patch("dev.browser.browser_release.subprocess.check_output", return_value=tags), \
                 patch("dev.browser.browser_release.subprocess.run") as peel:
                peel.return_value.returncode = 0
                peel.return_value.stdout = commit
                if accepts:
                    self.assertEqual(published_baseline(Path("destination"), "sample"), {"tag": tag, "commit": commit})
                else:
                    with self.assertRaisesRegex(RuntimeError, "disagrees with npm.*Check destination tags"):
                        published_baseline(Path("destination"), "sample")
