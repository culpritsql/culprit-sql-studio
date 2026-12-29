"""SQL Server readiness and container ownership, without a database or Docker."""

from contextlib import redirect_stdout
import io
import os
import unittest
from unittest.mock import patch

import measure_investigations as costs


class MeasurementServer(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"CULPRIT_COST_SA_PASSWORD": "unused"}))
        self.docker = self.enterContext(patch.object(costs.subprocess, "run"))
        self.docker.return_value.stdout = "127.0.0.1:14337\n"
        self.sql = self.enterContext(patch.object(costs.Server, "sql"))
        self.pause = self.enterContext(patch.object(costs.time, "sleep"))

    def removed(self):
        return [call.args[0][-1] for call in self.docker.call_args_list if call.args[0][:2] == ["docker", "rm"]]

    def test_setup_waits_for_database_recovery_and_agent_startup(self):
        self.sql.side_effect = ["", "clock speed 1.000\n", None, None, ""]
        with costs.Server(None, costs.IMAGE) as server:
            self.assertEqual(self.removed(), [])
            readiness = self.sql.call_args.args[0]
            self.assertIn("sys.databases", readiness)
            self.assertIn("Agent XPs", readiness)
            self.assertIn("value_in_use", readiness)
            self.assertEqual(self.pause.call_count, 2)
        self.assertEqual(self.removed(), [server.name])

    def test_a_server_whose_clock_runs_too_fast_starts_again_before_anything_is_measured(self):
        self.sql.side_effect = ["", "clock speed 2.284\n", "", "clock speed 2.281\n", None, "", "clock speed 1.001\n", ""]
        with redirect_stdout(io.StringIO()), costs.Server(None, costs.IMAGE) as server:
            restarts = [call.args[0] for call in self.docker.call_args_list if call.args[0][1] == "restart"]
            self.assertEqual(restarts, [["docker", "restart", server.name]])

    def test_timeout_removes_only_the_container_started_by_the_measurement(self):
        self.sql.return_value = None
        for attached in ("existing", None):
            database = costs.Server(attached, costs.IMAGE)
            deadline = costs.STARTUP_TIMEOUT_SECONDS + 1
            with patch.object(costs.time, "monotonic", side_effect=[0, deadline]), self.assertRaises(TimeoutError):
                with database:
                    self.fail("entered a server that never became ready")
            self.assertEqual(self.removed(), [] if attached else [database.name])

    def test_a_successful_measurement_leaves_an_existing_container_running(self):
        self.sql.return_value = ""
        with costs.Server("existing", costs.IMAGE):
            self.assertEqual(self.removed(), [])
        self.assertEqual(self.removed(), [])
