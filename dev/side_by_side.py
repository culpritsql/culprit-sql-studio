"""Runs the parts of a live job at the same time, as many as fit into the memory of the machine."""
from contextlib import contextmanager
from multiprocessing import connection, get_context
import os
import shutil
import signal
import sys
import tempfile
import threading
import time
import traceback
from typing import Callable, NamedTuple

# In GB. A runner of GitHub has 16, and the test programs need some of it as well.
MEMORY = 14
REPORT_SECONDS = 60


class Group(NamedTuple):
    name: str
    memory: int  # GB that its containers may use together.
    run: Callable[[], None]
    ready: Callable[[], bool] = lambda: True  # Until then the others go first, and it takes no lane.


class Running:
    """A group in a process of its own. Its output waits in a file until the group has ended."""

    def __init__(self, group, stopped):
        self.group = group
        self.started = time.monotonic()
        self.output = tempfile.TemporaryFile()
        self.process = get_context("fork").Process(target=self.main, args=(stopped,))
        self.process.start()

    def main(self, stopped):
        # The terminal and `timeout` signal a whole group of processes. Only the parent answers, and tells each group once.
        os.setsid()
        os.dup2(self.output.fileno(), 1)
        os.dup2(self.output.fileno(), 2)
        # By lines, or an error would stand before those that led to it.
        sys.stdout = open(1, "w", buffering=1, encoding="utf-8", closefd=False)
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, signal.default_int_handler)
        try:
            if stopped:
                raise KeyboardInterrupt
            self.group.run()
        except KeyboardInterrupt:
            sys.exit("Interrupted")

    def seconds(self):
        return round(time.monotonic() - self.started)

    def printed(self, last=None):
        """`pread` leaves the position alone, which the group shares while it writes."""
        size = os.fstat(self.output.fileno()).st_size
        start = max(0, size - last) if last else 0
        return os.pread(self.output.fileno(), size - start, start).decode(errors="replace")

    def progress(self):
        lines = self.printed(last=2000).split("\n")
        return f"{self.group.name}, {self.seconds()} seconds: {next((line.strip() for line in reversed(lines) if line.strip()), '')}"


@contextmanager
def recorded_signals():
    stopped = []
    if threading.current_thread() is not threading.main_thread():
        # Python gives every signal to the main thread, so none arrives here.
        yield stopped
        return
    before = {number: signal.signal(number, lambda number, _: stopped.append(number)) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield stopped
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


@contextmanager
def uninterrupted():
    """A signal that arrives meanwhile counts as soon as this is done: a container is gone, or a command that just started
    has somebody who stops it. Inside another `uninterrupted` it waits until that one is done too."""
    with recorded_signals() as stopped:
        yield
    for number in stopped:
        if not callable(signal.getsignal(number)):
            raise KeyboardInterrupt
        signal.raise_signal(number)


def one_after_another(groups):
    failed = []
    for group in groups:
        try:
            group.run()
        except Exception:
            traceback.print_exc(file=sys.stdout)
            failed.append(group.name)
    return failed


def side_by_side(groups, lanes, *, memory=MEMORY):
    """Runs every group and returns the names of those that failed. A failed group doesn't stop the others.

    With one lane they run in this process and print while they work. With more lanes the output of a group appears as a whole
    when it has ended. They start in the given order as soon as they are ready, so the longest should come first. A signal
    stops all of them, and each one still removes its containers."""
    if lanes == 1:
        return one_after_another(groups)
    waiting, running, results, failed = list(groups), [], [], []
    report = time.monotonic() + REPORT_SECONDS
    with recorded_signals() as stopped:
        told = False
        while running or waiting and not stopped:
            for group in list(waiting):
                used = sum(each.group.memory for each in running)
                # A group that needs more than all of it runs alone.
                fits = len(running) < lanes and (not running or used + group.memory <= memory)
                if not stopped and fits and group.ready():
                    waiting.remove(group)
                    running.append(Running(group, stopped))
            if stopped and not told:
                told = True
                for each in running:
                    os.kill(each.process.pid, signal.SIGINT)
            ended = connection.wait([each.process.sentinel for each in running], timeout=1)
            for each in [each for each in running if each.process.sentinel in ended]:
                running.remove(each)
                each.process.join()
                passed = each.process.exitcode == 0
                results.append(f"{each.group.name}: {'passed' if passed else 'FAILED'} after {each.seconds()} seconds")
                failed += [] if passed else [each.group.name]
                print(f"\n===== {results[-1]} =====\n{each.printed()}", end="", flush=True)
                each.output.close()
            if running and time.monotonic() >= report:
                report += REPORT_SECONDS
                free = shutil.disk_usage("/").free // 10**9
                print("\n  ".join([f"\nStill running, with {free} GB free on the disk:", *(each.progress() for each in running)]), flush=True)
    if stopped:
        raise KeyboardInterrupt
    print("\n".join(["", *results]), flush=True)
    return failed
