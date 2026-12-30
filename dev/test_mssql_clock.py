import contextlib
import io
from pathlib import Path
import subprocess
import sys
import unittest

import mssql_clock


def starts(*speeds):
    """Starts a server that measures these speeds one after the other: how often it started, and what was said."""
    left, begun, said = list(speeds), [], io.StringIO()
    try:
        with contextlib.redirect_stdout(said):
            mssql_clock.start_until_right(lambda: begun.append("start"), lambda: begun.append("restart"), lambda: left.pop(0))
    except RuntimeError as error:
        said.write(str(error))
    return len(speeds) - len(left), begun, said.getvalue()


class StartUntilRight(unittest.TestCase):
    def test_a_right_clock_is_measured_once(self):
        # What right servers measured on GitHub's machines.
        for speed in (0.9938, 1.0, 1.0058):
            measured, begun, said = starts(speed, 9.0)
            self.assertEqual((measured, begun), (1, ["start"]))
            self.assertEqual(said, f"  Its clock runs right after 1 start, at {speed:.3f} times the right speed\n")

    def test_a_wrong_clock_starts_again_until_it_is_right_and_every_speed_is_said(self):
        measured, begun, said = starts(1.03, 1.032, 3.96, 3.95, 1.001, 9.0)
        self.assertEqual((measured, begun), (5, ["start", "restart", "restart"]))
        self.assertIn("after 3 starts, at 1.030, then 3.950, then 1.001 times the right speed", said)

    def test_one_spoiled_measurement_does_not_end_a_right_server(self):
        self.assertEqual(starts(1.0121, 1.0031, 9.0)[:2], (2, ["start"]))

    def test_a_clock_that_is_too_slow_is_wrong_as_well(self):
        self.assertEqual(starts(0.9, 0.9, 1.0)[1], ["start", "restart"])

    def test_a_server_that_never_gets_a_right_clock_says_so_with_every_speed(self):
        wrong = [1.1 + step / 10 for step in range(mssql_clock.STARTS)]
        measured, begun, said = starts(*(speed for speed in wrong for _ in range(2)), 1.0)
        self.assertEqual((measured, len(begun)), (2 * mssql_clock.STARTS, mssql_clock.STARTS))
        self.assertIn(", ".join(f"{speed:.3f}" for speed in wrong), said)
        self.assertIn("a known fault of SQL Server in containers, not of a test", said)

    def test_no_other_server_starts_before_this_one_has_a_right_clock(self):
        free, speeds = [], [2.0, 2.0, 1.0]

        def measure():
            another = subprocess.run([sys.executable, "-B", "-c", "import fcntl, sys; fcntl.flock(open(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)",
                                      mssql_clock.__file__], capture_output=True)
            free.append(another.returncode == 0)
            return speeds.pop(0)

        with contextlib.redirect_stdout(io.StringIO()):
            mssql_clock.start_until_right(lambda: None, lambda: None, measure)
        speeds.append(1.0)
        measure()
        self.assertEqual(free, [False, False, False, True], "and the next one may start after that")


class Speed(unittest.TestCase):
    def test_it_is_read_from_the_output_of_sqlcmd(self):
        self.assertEqual(mssql_clock.speed("\n" + "-" * 60 + "\nclock speed 1.0003120000000" + " " * 30 + "\n"), 1.000312)

    def test_no_answer_is_an_error_and_never_a_right_clock(self):
        for output in ("", "clock speed ", "clock speed NULL", "Msg 18401, Login failed for user 'sa'"):
            with self.assertRaisesRegex(RuntimeError, "didn't say how fast its clock runs"):
                mssql_clock.speed(output)


class EveryStart(unittest.TestCase):
    def test_every_script_that_starts_a_sql_server_measures_its_clock(self):
        scripts = {path.name: path.read_text(encoding="utf-8") for path in Path(__file__).parent.glob("*.py") if not path.name.startswith("test_")}
        starting = {name for name, text in scripts.items() if '"MSSQL_SA_PASSWORD": ' in text}
        self.assertLessEqual({"smoke-providers.py", "measure_investigations.py"}, starting)
        self.assertEqual([name for name in starting if "mssql_clock.start_until_right(" not in scripts[name]], [])


if __name__ == "__main__":
    unittest.main()
