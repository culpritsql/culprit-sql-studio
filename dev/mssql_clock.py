"""Starts one SQL Server at a time, and again until its clock runs right.

A SQL Server in a container can start with a counter of milliseconds that runs too fast. Of 130 servers on GitHub's
machines 33 did, at 1.03 to 3.96 times the right speed, and each kept its speed until it ended. Its time of day stays
right, but LOCK_TIMEOUT, WAITFOR and every elapsed time follow the counter, so a test of them fails without a fault of ours.

It seems to happen while the machine computes something else: none of 120 servers that started alone was wrong, but 12 of 400
that started four at a time. The tests of other groups go on meanwhile, so the clock is still measured after each start.
"""
from contextlib import contextmanager
import fcntl
import re

# How far the speed may be off. Over one second it was measured to within half a percent in 999 of 1,000 cases.
LIMIT = 0.01
# If a quarter is wrong as in the live jobs, one server in 65,000 is wrong this often. With five starts it would be one in 1,000.
STARTS = 8

# The server can pause between looking at one clock and at the other. So the closest of twenty looks counts.
LOOK = """SET @look = 0; SET @closest = 1000000000;
WHILE @look < 20 BEGIN
 SET @before = SYSUTCDATETIME(); SELECT @ticks = ms_ticks FROM sys.dm_os_sys_info; SET @after = SYSUTCDATETIME();
 IF DATEDIFF_BIG(MICROSECOND, @before, @after) < @closest
  SELECT @closest = DATEDIFF_BIG(MICROSECOND, @before, @after), @{time} = @before, @{counter} = @ticks;
 SET @look += 1;
END;
"""
SPEED = ("""SET NOCOUNT ON;
DECLARE @before datetime2(7), @after datetime2(7), @ticks bigint, @look int, @closest bigint,
 @first_time datetime2(7), @last_time datetime2(7), @first_ticks bigint, @last_ticks bigint;
""" + LOOK.format(time="first_time", counter="first_ticks") + """WHILE DATEDIFF_BIG(MILLISECOND, @first_time, SYSUTCDATETIME()) < 1000 WAITFOR DELAY '00:00:00.050';
""" + LOOK.format(time="last_time", counter="last_ticks")
         + "SELECT CONVERT(varchar(60), CONCAT('clock speed ', (@last_ticks - @first_ticks) * 1000.0 / DATEDIFF_BIG(MICROSECOND, @first_time, @last_time)));")


def speed(output):
    """What `SPEED` answered: 1 for a right clock, 2 for one that runs twice as fast."""
    found = re.findall(r"^clock speed (\d+\.\d+)\s*$", output, re.MULTILINE)
    if len(found) != 1:
        raise RuntimeError(f"SQL Server didn't say how fast its clock runs: {output!r}")
    return float(found[0])


@contextmanager
def nobody_else_starts():
    """The groups of a run are processes, and the system gives this lock back when one of them ends."""
    with open(__file__, encoding="utf-8") as own:
        fcntl.flock(own, fcntl.LOCK_EX)
        yield


def off(speed):
    return abs(speed - 1)


def start_until_right(start, restart, measure):
    """`measure` waits for the server's first answer and returns its speed."""
    speeds = []
    with nobody_else_starts():
        start()
        while True:
            speed = measure()
            if off(speed) > LIMIT:
                # A busy machine can spoil one measurement, but not make a wrong clock look right.
                speed = min(speed, measure(), key=off)
            speeds.append(f"{speed:.3f}")
            if off(speed) <= LIMIT:
                break
            if len(speeds) == STARTS:
                raise RuntimeError(f"the clock of this SQL Server was wrong after each of {STARTS} starts, at {', '.join(speeds)} "
                                   "times the right speed. That is a known fault of SQL Server in containers, not of a test")
            restart()
    print(f"  Its clock runs right after {len(speeds)} start{'s' * (len(speeds) > 1)}, at {', then '.join(speeds)} times the right speed", flush=True)
