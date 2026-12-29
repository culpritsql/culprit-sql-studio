import subprocess
import unittest
from unittest import mock

import packages_alone


class PackagesAlone(unittest.TestCase):
    def test_a_package_fails_with_or_without_its_tests_and_stops_no_other(self):
        def cargo(command, **_):
            name = command[command.index("-p") + 1]
            return mock.Mock(returncode=name == "broken" or name == "broken-tests" and "--all-targets" in command, stdout="")

        with mock.patch.object(subprocess, "run", cargo), mock.patch("builtins.print"):
            self.assertEqual(packages_alone.check(0, ["broken", "fine", "broken-tests"]), ["broken", "broken-tests"])


if __name__ == "__main__":
    unittest.main()
