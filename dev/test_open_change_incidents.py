"""What the check of an open change accepts, with the smallest files that a collector could have left."""

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

from open_change_incidents import judge

CHANGING, WAITING = "64", ["66", "67"]
HEAD = {"key": {"session": {"id": CHANGING}}, "statement": {"state": "unavailable", "reason": "missing"},
        "code": {"content": {"kind": "batch", "text": {"state": "available", "text": "ALTER PROCEDURE dbo.PlaceOrder …"}}},
        "held": {"mode": {"native": "Sch-M", "changes_object": True}},
        "lock": {"kind": "last-request-changes-object"}}
WAITER = {"key": {"session": {"id": "67"}}, "statement": {"state": "available", "text": "EXEC …"},
          "waited_for": {"name": "dbo.PlaceOrder", "kind": "procedure"}}


def version(revision, analysis, *, session="66", at="06", issue=None):
    report = {"observation": {"capture": {"observation_id": "answer"}}} if analysis == "analyzed" else None
    return {"analyzed_at": f"2020-01-01T06:02:{at}.188216+00:00", "episode": {
        "id": session, "revision": str(revision), "analysis": analysis, "issue": issue, "report": report,
        "first_seen_at": "2020-01-01T06:02:00.323717600Z", "signal": {"key": {"session": {"id": session}}}}}


class OpenChange(unittest.TestCase):
    def judged(self, written, answers=(HEAD, WAITER), blocking=None, left_out=1):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as said:
            captures = Path(folder, "outbox/captures")
            for name, records in (("one", written[:1]), ("two", written[1:])):
                (captures / name).mkdir(parents=True)
                bodies = [{"record": {"data": {"body": {"kind": "diagnostic-revision", "data": body}}}} for body in records]
                (captures / name / "operations.ndjson").write_text("".join(json.dumps(body) + "\n" for body in bodies))
            (captures / "answer").mkdir()
            result = {"chain": {"answers": answers, "left_out": left_out}}
            (captures / "answer/manifest.json").write_text(json.dumps(
                {"description": {"observation": {"data": {"header": {"data": {"result": result}}}}}}))
            status = {"state": "incomplete", "reason": blocking} if blocking else {"state": "complete"}
            Path(folder, "events").write_text(json.dumps({"schedule": "mssql.blocking", "status": status}) + "\n")
            wrong = judge(Path(folder), CHANGING, WAITING)
        return said.getvalue().strip(), wrong

    def test_one_incident_with_a_quick_answer_is_right_beside_the_incident_of_another_session(self):
        others = version(1, "deferred", session="94")
        said, wrong = self.judged([version(1, "deferred"), version(2, "analyzed", at="09"), version(3, "analyzed", at="59"), others])
        self.assertEqual((said, wrong), ("2 waiting sessions: 1 incidents about the change, 1 about others", []))

    def test_each_waiting_session_with_an_incident_of_its_own_is_wrong(self):
        self.assertEqual(self.judged([version(1, "analyzed"), version(1, "analyzed", session="67")])[1], ["one change opened 2 incidents"])
        self.assertEqual(self.judged([version(1, "analyzed", session="94")])[1], ["one change opened 0 incidents"])

    def test_a_follow_up_that_is_lost_is_wrong_even_if_the_collector_goes_on(self):
        lost = version(2, "deferred", issue={"kind": "source-unavailable", "stopped": "storage-failed"})
        _, wrong = self.judged([version(1, "deferred", issue={"kind": "queued"}), lost], blocking="storage-failed")
        self.assertEqual(wrong, ["the incident has no answer after 2 versions, only queued, storage-failed",
                                 "mssql.blocking ended with storage-failed"])

    def test_the_first_answer_counts_and_not_a_later_one(self):
        _, wrong = self.judged([version(1, "analyzed", at="11"), version(2, "analyzed", at="59")])
        self.assertEqual(wrong, ["the first answer came after 10.9 s, and 10 s are allowed"])

    def test_the_answer_names_who_changes_what(self):
        def showing(text):
            return {**HEAD, "code": {"content": {"kind": "batch", "text": {"state": "available", "text": text}}}}

        def without(answer, *path):
            answer = copy.deepcopy(answer)
            inner = answer
            for name in path[:-1]:
                inner = inner[name]
            del inner[path[-1]]
            return answer

        for answers, problem in (
                ((WAITER,), "session 64, which holds the change"),
                ((without(HEAD, "code"), WAITER), "shows 'nothing' and not 'ALTER PROCEDURE dbo.PlaceOrder'"),
                ((showing("ALTER PROCEDURE …"), WAITER), "shows 'ALTER PROCEDURE …' and not"),
                ((showing("ALTER PROCEDURE dbo.PlaceOrder @order int AS SELECT 4711"), WAITER), "shows a value"),
                ((without(HEAD, "held"), WAITER), "changes an object"),
                ((without(HEAD, "held", "mode", "changes_object"), WAITER), "changes an object"),
                ((without(HEAD, "lock"), WAITER), "says None about the batch"),
                ((HEAD, without(WAITER, "waited_for")), "name the procedure")):
            with self.subTest(problem):
                [wrong] = self.judged([version(1, "analyzed")], answers)[1]
                self.assertIn(problem, wrong)


    def test_every_session_is_named_or_counted(self):
        [wrong] = self.judged([version(1, "analyzed")], left_out=0)[1]
        self.assertEqual(wrong, "the first answer names 2 sessions and counts 0 more, but 3 take part")


if __name__ == "__main__":
    unittest.main()
