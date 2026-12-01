import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

from dev.browser.browser_candidates import PACKAGES, pack_candidates
from dev.browser.browser_release import candidate_digest
from dev.browser import consumers as CONSUMERS

class CandidateHandoffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.stage = self.work / "plans"
        self.output = self.work / "archives"
        (self.stage / "pkg").mkdir(parents=True)
        (self.stage / "package.json").write_text(json.dumps({
            "name": "@culpritsql/plans", "version": "0.0.0-monorepo", "files": ["pkg"], "exports": "./pkg/index.js"
        }))
        for file in ("README.md", "LICENSE", "pkg/index.d.ts", "pkg/index.js"):
            (self.stage / file).write_text(file)
        self.receipts = {"plans": {"candidate_sha256": candidate_digest(self.stage)}}
        no_restage = Mock(side_effect=AssertionError("verified candidate was staged a second time"))
        self.enterContext(patch.dict(PACKAGES, {"plans": no_restage}, clear=True))
        self.enterContext(patch.dict("os.environ", {"npm_config_cache": str(self.work / "cache")}))

    def test_packs_surface_checked_stage_and_refuses_changed_declaration(self):
        digests = pack_candidates(self.work, self.output, self.receipts)
        archive = self.output / "plans.tgz"
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digests["plans"])
        with tarfile.open(archive) as tar:
            self.assertEqual(tar.extractfile("package/pkg/index.d.ts").read(), b"pkg/index.d.ts")
        (self.stage / "pkg/index.d.ts").write_text("different declaration")
        with self.assertRaisesRegex(ValueError, "packed payload disagrees with verified stage"):
            pack_candidates(self.work, self.output, self.receipts)

    def test_replaced_archive_is_refused_before_consumer_install(self):
        digests = pack_candidates(self.work, self.output, self.receipts)
        archive = self.output / "plans.tgz"
        with archive.open("ab") as out:
            out.write(b"changed after pack")
        archives = {"@culpritsql/plans": (archive, digests["plans"])}
        with patch.object(CONSUMERS, "run") as run, self.assertRaisesRegex(ValueError, "differs from its verified SHA-256"):
            CONSUMERS.install_candidates(self.work / "consumer", {"@culpritsql/plans": "*"}, archives, self.work / "handoff")
        run.assert_not_called()
