#!/usr/bin/env python3
"""Native analytical correctness in an owned loopback ClickHouse fixture. No cloud or production access."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from queue import Empty, SimpleQueue
import subprocess
import time
import urllib.error
import urllib.request
from telemetry_fixture import command, container_name, remove, run_test, test_binary

IMAGE = "clickhouse/clickhouse-server@sha256:d426d2f612e1e189c90f9a3f8dcd85a03c6851273833817a296bb327e63aa7a7"
# The longest first, so that the servers end at about the same time.
TESTS = (
    "adapter_conformance::clickhouse::functional::functional_contract_and_canonical_sets",
    "adapter_conformance::clickhouse::functional::arrivals::an_alert_tells_once_what_arrived_whenever_it_happened",
    "adapter_conformance::clickhouse::functional::query_store::a_long_window_counts_one_read_per_interval_and_prints_its_cost",
    "adapter_conformance::clickhouse::functional::several_analyses::every_list_leaves_out_what_another_analysis_of_the_read_overrules",
    "adapter_conformance::clickhouse::functional::query_store::the_guides_example_prints_the_total_with_what_it_leaves_out",
    "adapter_conformance::clickhouse::functional::query_store::the_views_count_the_same_read_of_an_interval_as_the_reader",
    "adapter_conformance::clickhouse::functional::open_incidents::the_status_counts_what_goes_on_and_names_what_it_leaves_out",
    "adapter_conformance::clickhouse::functional::evidence::typed_evidence_reads_keep_nanoseconds_unknowns_scope_and_native_counter_epochs",
    "adapter_conformance::clickhouse::functional::query_store::history_that_no_published_analysis_covers_is_counted_once_per_interval",
    "adapter_conformance::clickhouse::functional::source_rhythm::only_a_source_that_is_late_by_its_own_rhythm_raises_the_alarm",
    "adapter_conformance::clickhouse::functional::contradictions::two_copies_that_differ_in_any_column_show_neither",
    "adapter_conformance::clickhouse::functional::waits::authenticated_wait_meanings_preserve_empty_unknown_and_missing_native_evidence",
)


def wait_for_engine(port):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 120
    while True:
        try:
            request = urllib.request.Request(f"http://127.0.0.1:{port}/", method="POST", data=b"SELECT version()",
                                            headers={"X-ClickHouse-User": "culprit_fixture",
                                                     "X-ClickHouse-Key": "owned-fixture-password"})
            with opener.open(request, timeout=3) as response:
                if response.status == 200 and response.read(256).strip() == b"26.8.36.3":
                    return
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("The owned ClickHouse fixture did not become ready")
        time.sleep(0.5)


@contextmanager
def fixture(name="clickhouse"):
    container = command(["docker", "run", "--detach", "--rm", *container_name(name), "--label", "dev.culprit.clickhouse",
                         "--memory", "3g", "--cpus", "2", "--publish", "127.0.0.1::8123",
                         # The tables sync each insert to the disk, and nobody needs the files after the tests.
                         "--tmpfs", "/var/lib/clickhouse:rw,mode=1777,size=1g",
                         "--env", "CLICKHOUSE_DB=culprit_fixture", "--env", "CLICKHOUSE_USER=culprit_fixture",
                         "--env", "CLICKHOUSE_PASSWORD=owned-fixture-password",
                         "--env", "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1", IMAGE],
                        timeout=600, text=True, stdout=subprocess.PIPE).stdout.strip()
    try:
        mapping = command(["docker", "port", container, "8123/tcp"], text=True, stdout=subprocess.PIPE).stdout.strip()
        if not mapping.startswith("127.0.0.1:"):
            raise RuntimeError("The owned ClickHouse fixture must bind loopback only")
        port = int(mapping.rsplit(":", 1)[1])
        wait_for_engine(port)
        yield {"CULPRIT_TEST_CLICKHOUSE_PORT": str(port)}
    except Exception:
        command(["docker", "logs", container], timeout=10)
        raise
    finally:
        remove(container)


def check(binary, name, waiting):
    """Runs tests on one server until none waits any more."""
    with fixture(name) as environment:
        while True:
            try:
                test = waiting.get_nowait()
            except Empty:
                return
            print(f"Running {test}", flush=True)
            started = time.monotonic()
            run_test(binary, test, environment)
            print(f"{test} took {time.monotonic() - started:.0f} s", flush=True)


def main(*, parallel=False):
    binary = test_binary("culprit-workspace", integration="all", features=("adapter-conformance",))
    waiting = SimpleQueue()
    for test in TESTS:
        waiting.put(test)
    if not parallel:
        check(binary, "clickhouse", waiting)
        return

    # Tests reset the schema, so each server runs one at a time. One build serves all. Most tests ask one question after
    # the other, so a server is busy with about one processor.
    with ThreadPoolExecutor(max_workers=3) as workers:
        servers = [workers.submit(check, binary, f"clickhouse-{name}", waiting) for name in ("one", "two", "three")]
        for server in servers:
            server.result()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parallel", action="store_true", help="Run the tests on three isolated servers")
    main(parallel=parser.parse_args().parallel)
