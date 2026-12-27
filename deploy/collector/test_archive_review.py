"""Offline recovery retirement tests. The only simulated removal is from a private in-memory fixture."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

import archive_review as review


NOW = review.instant("2020-12-01T10:00:00Z")
MODIFIED = "2020-10-01T10:00:00Z"


def item(kind, key, payload):
    return {"store": kind, "path": key, "bytes": len(payload), "modified": MODIFIED,
            "version": hashlib.sha256(payload).hexdigest()}


class RetirementTests(unittest.TestCase):
    def setUp(self):
        self.header = {"environment": "garden", "listed_at": "2020-12-01T09:00:00Z",
                       "complete": {"archive": True, "pvc": True}}
        self.retired = {"state": "retired", "retired_at": "2020-11-01T09:00:00Z",
                        "archive": "bucket/garden/spring/", "pvc": "claim/generations/spring/"}
        self.active = {"state": "active", "archive": "bucket/garden/summer/", "pvc": "claim/generations/summer/"}
        self.policy = {"environment": "garden", "retention_days": 30, "capacity_bytes": {"archive": 1000, "pvc": 100},
                       "generations": {"spring": self.retired, "summer": self.active}}
        self.rows = [
            item("archive", "bucket/garden/spring/recovery.json", b"root"),
            item("archive", "bucket/garden/summer/recovery.json", b"new"),
            item("pvc", "claim/generations/spring/state/journal.sqlite3", b"queue"),
            item("pvc", "claim/generations/summer/state/journal.sqlite3", b"live"),
        ]
        self.evidence = {
            "checked_at": "2020-12-01T08:00:00Z", "valid_until": "2020-12-01T11:00:00Z",
            "writer_stopped": True, "retained_case_reopened": True, "pending_captures": 0,
            "undelivered_ranges": 0, "pending_diagnoses": 0, "quarantined": 0,
            "recovery_references": 0, "investigation_references": 0, "plan_references": 0,
            "inventory": self.outcome()["inventory"],
        }
        self.retired["review"] = self.evidence

    def result(self, **args):
        return review.review(self.policy, map(json.dumps, [self.header, *self.rows]), NOW, **args)

    def outcome(self):
        return self.result()["generations"]["spring"]

    def test_exact_age_boundary_and_capacity_alert_do_not_override_an_active_writer(self):
        self.policy["capacity_bytes"] = {"archive": 7, "pvc": 10}
        result = self.result()
        self.assertEqual(result["storage"]["archive"]["bytes"], 7)
        self.assertTrue(result["storage"]["archive"]["at_capacity"])
        self.assertEqual(result["storage"]["pvc"]["bytes"], 9)
        self.assertFalse(result["storage"]["pvc"]["at_capacity"])
        self.assertTrue(self.outcome()["eligible"])
        for state in ("active", None, "unknown"):
            self.retired["state"] = state
            self.assertFalse(self.outcome()["eligible"])
            self.assertNotIn("members", self.result(members="spring"))

    def test_every_gate_must_be_confirmed_and_counters_must_be_numbers(self):
        for name in tuple(self.evidence):
            with self.subTest(gate=name):
                saved = self.evidence.pop(name)
                self.assertFalse(self.outcome()["eligible"])
                self.evidence[name] = saved
        for name in review.ZERO_COUNTS:
            for value in (1, -1, False, "0"):
                with self.subTest(gate=name, value=value):
                    self.evidence[name] = value
                    self.assertIn(f"{name} unknown or nonzero", self.outcome()["holds"])
            self.evidence[name] = 0
        self.evidence.update(writer_stopped=False, retained_case_reopened=False)
        self.assertEqual(len(self.outcome()["holds"]), 2)

    def test_recent_write_restarts_retention_even_after_reviewed_totals_match(self):
        self.rows[0]["modified"] = "2020-11-01T09:00:01Z"
        self.evidence["inventory"] = self.outcome()["inventory"]
        self.assertEqual(self.outcome()["holds"], ["retention period has not elapsed"])

    def test_reusing_evidence_in_another_environment_or_generation_fails_closed(self):
        self.header["environment"] = self.policy["environment"] = "other"
        self.assertFalse(self.outcome()["eligible"])
        self.header["environment"] = self.policy["environment"] = "garden"
        self.policy["generations"]["renamed"] = self.policy["generations"].pop("spring")
        self.assertFalse(self.result()["generations"]["renamed"]["eligible"])

    def test_expired_evidence_and_reviews_newer_than_the_inventory_are_held(self):
        self.evidence["valid_until"] = NOW.isoformat().replace("+00:00", "Z")
        self.assertFalse(self.outcome()["eligible"])
        self.evidence.update(valid_until="2021-01-01T00:00:00Z", checked_at="2020-12-01T10:00:00Z")
        self.assertFalse(self.outcome()["eligible"])

    def test_same_size_replacement_and_changed_totals_hold_both_storage_locations(self):
        for change in ({"version": "replaced"}, {"bytes": 9}, {"path": "bucket/garden/spring/other"}):
            self.rows[0] = item("archive", "bucket/garden/spring/recovery.json", b"root") | change
            self.assertIn("archive inventory missing or changed", self.outcome()["holds"])
            self.assertNotIn("members", self.result(members="spring"))

    def test_no_inference_from_missing_or_incomplete_listings(self):
        self.header["complete"]["pvc"] = False
        self.rows.pop(2)
        self.rows.insert(0, item("archive", "bucket/garden/extra/object", b"unassigned"))
        result = self.result()
        self.assertEqual(result["storage"]["archive"]["unassigned_items"], 1)
        self.assertTrue({"incomplete pvc listing", "unassigned archive items", "no pvc inventory"}
                        <= set(self.outcome()["holds"]))

    def test_missing_evidence_and_unobserved_inventory_never_grant_eligibility(self):
        for name in ("retired_at", "review"):
            previous = self.retired.pop(name)
            self.assertFalse(self.outcome()["eligible"])
            self.retired[name] = previous
        self.header.pop("complete")
        self.assertFalse(self.outcome()["eligible"])

    def test_newer_modification_missing_version_and_negative_size_invalidate_listing(self):
        for update in ({"modified": "2021-01-01T00:00:00Z"}, {"version": ""}, {"bytes": -1}):
            self.rows[0] = item("archive", "bucket/garden/spring/recovery.json", b"root") | update
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.result()

    def test_refuse_ambiguous_scope_or_input_instead_of_guessing(self):
        for bad in ("bucket/garden/spring/", "bucket/garden/spring/sub/", "bucket/../bad/", "/", "//bad/", "root"):
            with self.subTest(root=bad), self.assertRaises(ValueError):
                self.active["archive"] = bad
                self.result()
        self.active["archive"] = "bucket/garden/summer/"
        self.rows.insert(1, self.rows[0])
        with self.assertRaises(ValueError):
            self.result()
        with self.assertRaises(ValueError):
            review.read_object('{"state":"active","state":"retired"}')

    def test_review_is_paged_and_no_generation_can_leak_into_another_page(self):
        self.rows[:0] = [item("archive", f"bucket/garden/spring/pages/{i:08}", b"x")
                         for i in range(review.MAX_MEMBERS)]
        self.evidence["inventory"] = self.outcome()["inventory"]
        start = self.result(members="spring")
        self.assertEqual(len(start["members"]), review.MAX_MEMBERS)
        end = self.result(members="spring", after=start["next_after_line"])
        self.assertNotIn("next_after_line", end)
        self.assertEqual([m["store"] for m in end["members"]], ["archive", "pvc"])
        names = [m["path"] for m in start["members"] + end["members"]]
        self.assertEqual(names, [entry["path"] for entry in self.rows if "/spring/" in entry["path"]])

    def test_a_retained_case_reopens_its_shared_plan_after_simulated_retirement(self):
        # The operator needs to protect a complete generation, even when only a plan still has a reader.
        pack = "bucket/garden/summer/plan-bodies/scope/a.zlib"
        plan = b'"<ShowPlanXML/>"'
        files = {row["path"]: b"" for row in self.rows}
        files[pack] = zlib.compress(plan)
        self.rows.insert(1, item("archive", pack, files[pack]))
        for interval in (1, 2):
            name = f"bucket/garden/summer/plan-pages/scope/{interval}.json"
            files[name] = json.dumps({"interval": interval, "body": pack}).encode()
            self.rows.insert(interval + 1, item("archive", name, files[name]))
        self.evidence["plan_references"] = 1
        self.assertNotIn("members", self.result(members="spring"))
        self.evidence["plan_references"] = 0
        for record in self.result(members="spring")["members"]:
            files.pop(record["path"])
        for interval in (1, 2):
            page = json.loads(files[f"bucket/garden/summer/plan-pages/scope/{interval}.json"])
            self.assertEqual(page["interval"], interval)
            self.assertEqual(zlib.decompress(files[page["body"]]), plan)
        self.assertIn("claim/generations/summer/state/journal.sqlite3", files)

    def test_cli_is_read_only_and_fails_closed_for_the_wrong_environment(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            policy = folder / "policy.json"
            listing = folder / "inventory.jsonl"
            listing.write_text("\n".join(map(json.dumps, [self.header, *self.rows])))
            policy.write_text(json.dumps(self.policy))
            before = {p.name: p.read_bytes() for p in folder.iterdir()}
            cmd = [sys.executable, "-B", review.__file__, policy, listing]
            result = subprocess.run(cmd, check=True, capture_output=True, text=True)
            self.assertEqual(json.loads(result.stdout)["generations"]["summer"]["holds"], ["active"])
            self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, before)
            policy.write_text(json.dumps(self.policy | {"environment": "elsewhere"}))
            failed = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(failed.stdout)
