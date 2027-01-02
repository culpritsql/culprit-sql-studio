#!/usr/bin/env python3
"""Run real provider checks in owned, loopback-only, disposable databases."""

import argparse
from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import re
import resource
import runpy
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, replace

from replication_fixtures import MySqlReplication, PostgresReplication, PostgresReadableRecovery
from mssql_replication_fixture import AG_EVERY_READ_TEST, AG_REPLICATION_TEST, AG_SECONDARY_TEST, AG_WORKLOAD_TEST, SQL_SERVER_AG_IMAGE, SqlServerReplication
from mysql_replication_fixture import MySqlMovingReplication
from mysql_group_replication_fixture import NEGATIVE_SELECTION as NO_GROUP_REPLICATION_TEST, MySqlGroupReplication
from mariadb_galera_fixture import MariaDbGalera
from postgres_activity_cost import measure_activity_cost
from postgres_subscription_fixture import seed_subscription_failure
import mssql_clock
import postgres_log_rotation
from restart_on_request import restarts_on_request
from side_by_side import Group, side_by_side, uninterrupted
from telemetry_fixture import BUILD_BUDGET, test_programs


ROOT = Path(__file__).resolve().parent.parent
OWNER_LABEL = "dev.culprit.smoke"
MSSQL_SHORT_HOST_OWNER_LENGTH = 14
STARTUP_BUDGET = 240
COMMAND_BUDGET = 120
CONNECT_BUDGET = 3
READY_POLL = 0.5
TEST_BUDGET = 600
HEARTBEAT = 30
TIMEOUT_OUTPUT_BYTES = 64 * 1024  # Per stream, after secret redaction; completed output remains unchanged.
TIMEOUT_OUTPUT_TRUNCATED = "\n[partial subprocess output truncated]\n"


@dataclass(frozen=True)
class Fixture:
    name: str
    image: str
    engine: str
    port: int
    database: str
    user: str
    memory: str = "1g"
    platform: str | None = None
    options: tuple[str, ...] = ()


NEWEST_POSTGRES = "postgres:19.0"
FIXTURES = (
    Fixture("postgres", NEWEST_POSTGRES, "postgres", 5432, "culprit_smoke", "postgres",
            options=("-c", "wal_level=logical", "-c", "max_prepared_transactions=16", "-c", "autovacuum=on")),
    Fixture("mysql", "mysql:8.4", "mysql", 3306, "culprit_smoke", "root", "2g"),
    # Oracle has ended MySQL 8.0, but Amazon still maintains Aurora MySQL 3, which reports 8.0.
    Fixture("mysql-8.0", "mysql:8.0", "mysql", 3306, "culprit_smoke", "root", "2g"),
    *(Fixture(f"mariadb-{version}", f"mariadb:{version}", "mysql", 3306, "culprit_smoke", "root")
      for version in ("10.6", "10.11", "11.8", "12.3")),
    Fixture("mysql-9.7", "mysql:9.7", "mysql", 3306, "culprit_smoke", "root", "2g"),
    Fixture("mssql", "mcr.microsoft.com/mssql/server:2022-latest", "mssql", 1433,
            "culprit_smoke", "sa", "4g", "linux/amd64"),
    # These digests name the image for both x64 and arm64.
    Fixture("timescale", "timescale/timescaledb@sha256:b56a3f51991df1f79d0c1a0841cad5c5fa8058fdd6a3ee6886394a6d4c174538",
            "postgres", 5432, "culprit_timescale", "postgres"),
    Fixture("yugabyte", "yugabytedb/yugabyte@sha256:b6dba322c7340e1a87affd9b4715fa938354b6ab81b0b0833b07f6b5d085e274",
            "yugabyte", 5433, "culprit_yugabyte", "yugabyte", "2g"),
    # The oldest release that its maker still maintains. It doesn't name its own node and has no views of the whole cluster.
    Fixture("yugabyte-2025.2", "yugabytedb/yugabyte@sha256:197b807e08b59bed2137a050477d0b995fbec45330659d9f0e3ee40ab4c12c34",
            "yugabyte", 5433, "culprit_yugabyte", "yugabyte", "2g"),
)

REPLICATION_FIXTURES = (
    Fixture("mysql-replication", "mysql:8.4", "mysql", 3306, "culprit_smoke", "root", "2g"),
    Fixture("mysql-no-performance-schema", "mysql:8.4", "mysql", 3306, "culprit_smoke", "root", "2g",
            options=("--performance-schema=OFF",)),
    Fixture("mariadb-replication", "mariadb:11.8", "mysql", 3306, "culprit_smoke", "root"),
    Fixture("mariadb-no-performance-schema", "mariadb:11.8", "mysql", 3306, "culprit_smoke", "root",
            options=("--performance-schema=OFF",)),
)
# Servers that keep every name in lower case. That can only be chosen before the first start.
LOWER_CASE_FIXTURES = tuple(Fixture(f"{server}-lower-case-names", image, "mysql", 3306, "culprit_smoke", "root", memory,
                                    options=("--lower-case-table-names=1",))
                            for server, image, memory in (("mysql", "mysql:8.4", "2g"), ("mariadb", "mariadb:10.11", "1g")))
POSTGRES_REPLICATION_IMAGES = {"postgres-replication": NEWEST_POSTGRES, "postgres-16-replication": "postgres:16"}
# One server of every release that the statements are written for (`RELEASES` in PostgreSQL's recipes).
POSTGRES_RELEASE_IMAGES = {**{f"postgres-{release}": f"postgres:{release}" for release in range(14, 18)},
                           "postgres-18": "postgres:18.6", "postgres-19": NEWEST_POSTGRES}
POSTGRES_RECOVERY_TESTS = "source_host::tests::monitoring::native_tests::readable_secondary::"
# One release gets the whole case of a standby whose recovery waits. The oldest and the newest release that the question goes
# to are only asked once.
POSTGRES_RECOVERY = {"postgres-readable-secondary": (POSTGRES_RELEASE_IMAGES["postgres-18"], POSTGRES_RECOVERY_TESTS),
                     **{f"{release}-readable-secondary": (POSTGRES_RELEASE_IMAGES[release],
                                                          POSTGRES_RECOVERY_TESTS + "real_physical_standby_endpoint_")
                        for release in ("postgres-15", "postgres-19")}}
# The releases of SQL Server beside 2022, which every other live test uses. Each gets every read and every command about a
# plan once, and what a feature shows that a server has to have in use.
MSSQL_RELEASE_IMAGES = {f"mssql-{release}": f"mcr.microsoft.com/mssql/server:{release}-latest" for release in (2017, 2019, 2025)}
MARIADB_GALERA_IMAGE = "mariadb:11.8-ubi"
MYSQL_CATALOG_DATABASE = "CatalogCaseProof"
MSSQL_EMPTY_CATALOG_TEST = ("indexes::native_tests::configuration_scale::"
                            "owned_index_and_heap_partition_projection_records_small_and_medium_catalog_work")
MSSQL_DATABASE_COUNTER_TESTS = (
    "native_captures::state::owned_selected_database_performance_counters_use_the_real_factory_and_sealed_original_outbox",
    "native_captures::state::a_login_that_only_monitors_reads_the_counters_of_its_database_and_learns_which_right_it_lacks",
)
MSSQL_MONITORING_LOGIN_TEST = ("native_captures::monitoring_login::"
                               "a_login_that_only_monitors_reads_tuning_and_compilations_like_an_administrator")
MSSQL_QUERY_HISTORY_TEST = ("native_captures::history::"
                            "owned_boxed_history_keeps_native_acquisition_separate_from_data_identity_and_replays_canonically")
MSSQL_SCALAR_GRANT_TEST = ("relational_inputs::scalar_grant::"
                           "original_scalar_grant_queue_and_unchanged_work_survive_holder_release_and_retained_recovery")
MSSQL_FULL_TEXT_TESTS = (
    "native_captures::full_text::owned_full_text_enabled_and_disabled_rows_match_scan_and_stream_without_starting_a_population",
    "native_captures::full_text::owned_full_text_runtime_population_retains_original_after_stop_with_supervisor_owned_background",
)
MSSQL_SQL2016_TEST = ("tables::native_tests::temporal::"
                     "owned_sql2016_temporal_retention_columns_remain_unsupported_without_erasing_native_roles")
MSSQL_STOP_MEASUREMENT = "read::native_tests::stops::a_stopped_read_says_how_it_ended"
PROVIDER_ROSTER, WORKSPACE = "culprit-provider-roster", "culprit-workspace"
LOG_READER = "culprit-native-collector"
ENGINES = ("postgres", "mysql", "mssql", "yugabyte")
# These modules of Workspace are in its integration tests. Every other live test is in a library.
INTEGRATION_MODULES = ("live_providers::", "services::")
YUGABYTE_SINGLE_MODULES = ("real_server::native_tests::", "real_server::database_tests::")
# In this order: the last one starts a fourth server, and the cluster isn't the same after that.
YUGABYTE_CLUSTER_MODULES = ("real_server::cluster_tests::", "real_server::new_server_tests::")
# Their images have no release in the name, so each server is asked for it.
YUGABYTE_RELEASES = {"yugabyte": "2026.1", "yugabyte-2025.2": "2025.2"}
YUGABYTE_CLUSTERS = {"yugabyte-cluster": "yugabyte", "yugabyte-2025.2-cluster": "yugabyte-2025.2"}
YUGABYTE_MONITORING_TESTS = "source_host::tests::monitoring::yugabyte_native_tests::"
# Restarts the server. It runs last, because Docker gives the restarted container another port.
RESTART_TEST = "restarted_server_has_ended_a_cut_read"
OPTIONAL_NATIVE_MODULES = {
    "culprit-postgres-provider": (RESTART_TEST,),
    "culprit-mysql-provider": (RESTART_TEST,),
    "culprit-yugabyte-provider": (RESTART_TEST,),
    PROVIDER_ROSTER: (
        "telemetry::native_tests::replication::",
        "telemetry::native_tests::jobs::",
        "telemetry::native_tests::maintenance_waits::",
        "telemetry::native_tests::metadata_queue::",
        "telemetry::native_tests::scripted_rows::",
        "telemetry::native_tests::short_blocker::",
        "telemetry::native_tests::subscription::",
        "telemetry::native_tests::cleanup::",
        "telemetry::native_tests::standby_errors::",
        "telemetry::transaction_metadata::native_tests::",
    ),
    "culprit-mssql-provider": (
        MSSQL_EMPTY_CATALOG_TEST, MSSQL_SQL2016_TEST, MSSQL_STOP_MEASUREMENT,
    ),
}
# Each scripted server plays one of these releases (`SCRIPTED_RELEASES` in the test), so this compares it with a real one.
POSTGRES_SCRIPTED_RELEASES = ("postgres-16", "postgres-18")
POSTGRES_LOG_TESTS = "server_log::native_tests::"
POSTGRES_SCRIPTED_TEST = "telemetry::native_tests::scripted_rows::a_server_of_the_scripted_version_"
# These need PostgreSQL 18 or later, which the plain fixture is.
POSTGRES_NEWEST_TESTS = (
    "telemetry::native_tests::maintenance_waits::",
    "telemetry::native_tests::metadata_queue::",
    "telemetry::transaction_metadata::native_tests::",
    "telemetry::settings_profile::native_tests::",
    "telemetry::statement_profile::native_tests::",
    "scan::recorded::",
    "scan::settings::",
    "scan::blocking::native_tests::",
)
# Two of these wait for the next poll, which comes after a minute. So each of the two has a server of its own.
POSTGRES_INCIDENT_TESTS = (
    "checks_synthesis::explanations::context_tests::native_commit_pipeline::",
    "checks_synthesis::explanations::context_tests::native_transaction_metadata::",
    "source_host::tests::monitoring::native_tests::normal_builtin_pg_",
)
POSTGRES_COUNTED_WORK_TESTS = (
    "source_host::tests::monitoring::native_tests::counted_work::",
    "source_host::tests::monitoring::native_tests::row_wait::",
    "source_host::tests::monitoring::native_tests::settings::",
)
POSTGRES_HYPOTHETICAL_INDEX_TESTS = "wire::tests::live_postgres_hypothetical_"
POSTGRES_RELEASE_TEST = "source_host::tests::monitoring::native_tests::releases::"
POSTGRES_OUTPUT_CONSUMER_TEST = ("checks_synthesis::explanations::context_tests::native_output_blocking::"
                                 "owned_client_write_retains_a_relation_lock_and_exact_collateral_victim_through_canonical_gold_and_retirement")

# PostgreSQL's and SQL Server's tests leave what they observed in this directory.
RECEIPT_DIRECTORIES = {"postgres": "CULPRIT_NATIVE_SAFETY_RECEIPT_DIR", "mssql": "CULPRIT_NATIVE_COST_RECEIPT_DIR"}
# The worker fixture holds over 150 simultaneous TDS clients and one monitor socket per connection.
MSSQL_WORKER_FILE_LIMIT = 1024
MSSQL_WORKER_STARVATION_TEST = (
    "checks_synthesis::explanations::context_tests::native_worker_starvation::"
    "owned_mssql_worker_starvation_burst_and_controlled_census_reach_canonical_gold_with_quiescent_settlement"
)
MSSQL_REFUSED_CONNECTION = "refused_connection::"
MSSQL_REFUSED_CONNECTION_TEST = (
    MSSQL_REFUSED_CONNECTION + "owned_refused_loopback_preserves_real_admission_and_retires_only_the_sealed_empty_original"
)
MSSQL_RELATIONAL_INPUT_TESTS = "relational_inputs::"
MSSQL_NATIVE_CAPTURES = "native_captures::"
MSSQL_EXPLANATION_TESTS = tuple(f"checks_synthesis::explanations::context_tests::native_{name}::"
                                for name in ("mssql_late_text", "mssql_output_retention", "parallel_operator",
                                             "serial_tvp"))
MSSQL_UNSETTLED_TEST = "unsettled::real_server::"
MSSQL_SCAN_FULL_TEST = "scan::full_scan::"
MSSQL_SCAN_STORAGE_TEST = (
    "scan::operations::"
    "owned_storage_acquisition_and_operational_source_compose_valid_storage_read"
)
MSSQL_STRICT_WRITER = (MSSQL_NATIVE_CAPTURES + "writers::"
                       "local_native_writer_plans_keep_targeted_writes_separate_from_readers_and_other_resources")
MSSQL_MARS_CENSUS = MSSQL_NATIVE_CAPTURES + "mars_census::"
MSSQL_EVERY_READ_TESTS = MSSQL_NATIVE_CAPTURES + "every_read::"
MSSQL_PLAN_COMMAND_TEST = ("query_store::native_tests::plan_commands::"
                           "every_command_about_a_plan_or_a_hint_does_what_it_says_as_it_is_written")
# Culprit goes through the event files by what each version does with them.
MSSQL_EVENT_FILES_TEST = "deadlocks::native_tests::flooded_files::"
MSSQL_CATALOG_TESTS = MSSQL_NATIVE_CAPTURES + "catalog::"
MSSQL_DATABASE_ID_TEST = "query_store::native_tests::database_ids::"
MSSQL_INDEX_ASKERS_TEST = "query_store::native_tests::index_askers::"
MSSQL_INCIDENT_TEST = "source_host::tests::startup::every_release::"
# Each release builds its own plans, so each can need a page of tempdb where another doesn't.
MSSQL_WITHOUT_TEMPDB_TESTS = MSSQL_NATIVE_CAPTURES + "without_tempdb::"
MSSQL_SHORTAGE_TESTS = MSSQL_NATIVE_CAPTURES + "shortages::"
MSSQL_TABLE_MEMORY_TEST = MSSQL_NATIVE_CAPTURES + "table_memory::"
# The collector is the first one, before the others leave failures and deadlocks for it to read. The last two change their
# database for good: one gives Query Store an interval of one minute, and one adds files for tables in memory.
MSSQL_RELEASE_TESTS = ((WORKSPACE, MSSQL_INCIDENT_TEST),
                       *((PROVIDER_ROSTER, tests) for tests in (MSSQL_EVERY_READ_TESTS, MSSQL_WITHOUT_TEMPDB_TESTS, MSSQL_SHORTAGE_TESTS)),
                       ("culprit-mssql-provider", MSSQL_PLAN_COMMAND_TEST), ("culprit-mssql-provider", MSSQL_EVENT_FILES_TEST),
                       (PROVIDER_ROSTER, MSSQL_CATALOG_TESTS), ("culprit-mssql-provider", MSSQL_DATABASE_ID_TEST),
                       ("culprit-mssql-provider", MSSQL_INDEX_ASKERS_TEST),
                       (PROVIDER_ROSTER, MSSQL_DATABASE_COUNTER_TESTS[0]), (PROVIDER_ROSTER, MSSQL_QUERY_HISTORY_TEST),
                       (PROVIDER_ROSTER, MSSQL_TABLE_MEMORY_TEST))
MSSQL_AGENT_TESTS = MSSQL_NATIVE_CAPTURES + "jobs::"
MSSQL_CDC_TESTS = MSSQL_NATIVE_CAPTURES + "cdc::"
# Needs the settings of dev/measure_investigations.py, which runs it on a server of its own.
MSSQL_INVESTIGATION_COST_TEST = (MSSQL_NATIVE_CAPTURES + "investigation_cost::"
                                 "every_declared_read_is_sent_through_its_installed_source")
MYSQL_OPERATIONAL_TESTS = "real_server::operational::"
# These get every read once, and the provider's own tests. The collector's other tests run on the releases before them.
NEWEST_MYSQL_FIXTURES = ("mysql-9.7", "mariadb-12.3")


@dataclass(frozen=True)
class MySqlAcceptancePolicy:
    name: str
    selection: str
    seed_current_statements: bool
    startup_options: tuple[str, ...] = ()
    expected_slow_query_log: str | None = None

    def accepts(self, crate, selection):
        return crate == "culprit-workspace" and selection.startswith(self.selection)


MYSQL_AUTOMATIC_BLOCKING = MySqlAcceptancePolicy(
    "automatic-blocking",
    "source_host::tests::monitoring::mysql_native_tests::normal_builtin_mysql_enrollment_",
    seed_current_statements=True,
)
MYSQL_AUTOMATIC_ROW_LOCK = MySqlAcceptancePolicy(
    "automatic-row-lock",
    "source_host::tests::monitoring::mysql_native_tests::normal_builtin_mysql_row_lock_",
    seed_current_statements=True,
)
MYSQL_ROW_OWNERS = MySqlAcceptancePolicy(
    "row-owners",
    "source_host::tests::monitoring::mysql_native_tests::row_owners::normal_builtin_mysql_row_owner_",
    seed_current_statements=True,
)
MYSQL_AUTOMATIC_RECOVERY = MySqlAcceptancePolicy(
    "automatic-recovery",
    "source_host::tests::monitoring::mysql_native_tests::normal_builtin_mysql_incident_resolves_",
    seed_current_statements=True,
)
MYSQL_METADATA_CONTEXT = MySqlAcceptancePolicy(
    "metadata-context",
    "checks_synthesis::explanations::context_tests::mysql_metadata_context::native::"
    "owned_metadata_ticket_context_retains_three_native_actors_canonical_eof_and_candidate_only_gold_with_ended_refusal",
    seed_current_statements=False,
    # Explicit startup prerequisites on this disposable fixture. Native code observes them without changing them.
    startup_options=(
        "--performance-schema-consumer-global-instrumentation=ON",
        "--performance-schema-consumer-thread-instrumentation=ON",
        "--performance-schema-consumer-events-statements-current=ON",
        "--performance-schema-instrument=wait/lock/metadata/sql/mdl=ON",
    ),
)
MYSQL_SETTINGS = MySqlAcceptancePolicy(
    "settings",
    "source_host::tests::monitoring::mysql_native_tests::settings::normal_builtin_mysql_settings_",
    seed_current_statements=False,
    startup_options=("--slow-query-log=OFF", "--long-query-time=0.2", "--log-output=FILE"),
    expected_slow_query_log="OFF",
)
MYSQL_SETTINGS_HEALTHY = MySqlAcceptancePolicy(
    "settings-healthy",
    MYSQL_SETTINGS.selection,
    seed_current_statements=False,
    startup_options=("--slow-query-log=ON", "--long-query-time=0.2", "--log-output=FILE"),
    expected_slow_query_log="ON",
)
MYSQL_ACCEPTANCE_CASES = {
    "mysql-automatic-blocking": ("mysql", MYSQL_AUTOMATIC_BLOCKING),
    "mariadb-automatic-blocking": ("mariadb-11.8", MYSQL_AUTOMATIC_BLOCKING),
    "mysql-automatic-row-lock": ("mysql", MYSQL_AUTOMATIC_ROW_LOCK),
    "mariadb-automatic-row-lock": ("mariadb-11.8", MYSQL_AUTOMATIC_ROW_LOCK),
    "mysql-row-owners": ("mysql", MYSQL_ROW_OWNERS),
    "mariadb-row-owners": ("mariadb-11.8", MYSQL_ROW_OWNERS),
    "mysql-automatic-recovery": ("mysql", MYSQL_AUTOMATIC_RECOVERY),
    "mariadb-automatic-recovery": ("mariadb-11.8", MYSQL_AUTOMATIC_RECOVERY),
    "mysql-metadata-context": ("mysql", MYSQL_METADATA_CONTEXT),
    "mariadb-metadata-context": ("mariadb-11.8", MYSQL_METADATA_CONTEXT),
    "mysql-settings": ("mysql", MYSQL_SETTINGS),
    "mariadb-settings": ("mariadb-11.8", MYSQL_SETTINGS),
    "mysql-settings-healthy": ("mysql", MYSQL_SETTINGS_HEALTHY),
    "mariadb-settings-healthy": ("mariadb-11.8", MYSQL_SETTINGS_HEALTHY),
}


class Commands:
    def __init__(self, passwords):
        self.passwords = passwords

    def sanitized(self, text):
        for password in self.passwords:
            text = text.replace(password, "[redacted]")
        return text

    @staticmethod
    def output_text(output):
        return output.decode(errors="replace") if isinstance(output, bytes) else (output or "")

    def timeout_output(self, output):
        sanitized = self.sanitized(self.output_text(output))
        encoded = sanitized.encode("utf-8")
        if len(encoded) <= TIMEOUT_OUTPUT_BYTES:
            return sanitized
        prefix = encoded[:TIMEOUT_OUTPUT_BYTES - len(TIMEOUT_OUTPUT_TRUNCATED.encode("utf-8"))]
        return prefix.decode("utf-8", errors="ignore") + TIMEOUT_OUTPUT_TRUNCATED

    @staticmethod
    def stop(process):
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            process.wait()
            return
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()

    def run(self, args, *, input=None, env=None, timeout=COMMAND_BUDGET, check=True, echo=False,
            separate_stderr=False, cwd=ROOT):
        process = None
        pending_input = input
        output = diagnostics = ""
        timed_out = False
        try:
            # The command can work before Popen returns. An interrupt in between would leave it running.
            with uninterrupted():
                process = subprocess.Popen(args, cwd=cwd, env={**os.environ, **(env or {})},
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE if separate_stderr else subprocess.STDOUT,
                                           text=True, start_new_session=True)
            started = time.monotonic()
            while True:
                remaining = timeout - (time.monotonic() - started)
                if remaining <= 0:
                    timed_out = True
                    break
                try:
                    output, diagnostics = process.communicate(pending_input, timeout=min(HEARTBEAT, remaining))
                    break
                except subprocess.TimeoutExpired as progress:
                    pending_input = None
                    # communicate's timeout snapshots are cumulative; appending would duplicate earlier native phases.
                    output, diagnostics = progress.output, progress.stderr
                    elapsed = time.monotonic() - started
                    if elapsed < timeout:
                        partial = self.sanitized(self.output_text(output))
                        tests = re.findall(r"^test ([A-Za-z0-9_:]+) \.\.\.", partial, re.MULTILINE)
                        current = f"; {tests[-1]}" if tests else ""
                        print(self.sanitized(f"  {args[0]} is still running ({int(elapsed)}s{current})"), flush=True)
        finally:
            if process is not None:
                self.stop(process)
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()
        if timed_out:
            error = TimeoutError(self.sanitized(f"{args[0]} exceeded its {timeout}s budget"))
            error.stdout, error.stderr = self.timeout_output(output), self.timeout_output(diagnostics)
            for text, stream in ((error.stdout, sys.stdout), (error.stderr, sys.stderr)):
                if text:
                    print(text, file=stream, end="" if text.endswith("\n") else "\n", flush=True)
            raise error
        output = self.sanitized(output)
        diagnostics = self.sanitized(diagnostics or "")
        if diagnostics:
            if process.returncode:
                output += diagnostics
            else:
                print(diagnostics, file=sys.stderr, end="" if diagnostics.endswith("\n") else "\n", flush=True)
        if echo or (check and process.returncode):
            print(output, end="" if output.endswith("\n") else "\n", flush=True)
        if check and process.returncode:
            raise RuntimeError(f"{args[0]} exited with status {process.returncode}")
        return process.returncode, output


@contextmanager
def worker_fixture_file_limit():
    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    soft, hard = original
    available = MSSQL_WORKER_FILE_LIMIT if hard == resource.RLIM_INFINITY else min(hard, MSSQL_WORKER_FILE_LIMIT)
    if soft == resource.RLIM_INFINITY or soft >= available:
        yield
        return
    resource.setrlimit(resource.RLIMIT_NOFILE, (available, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, original)


# The filters whose tests failed on this server. The others still run, so that one run of a job shows everything that is wrong.
FAILED_TESTS = []
# The compiled test programs by crate and target. main() compiles them before it starts a server.
PROGRAMS = {}


def build_arguments(engines, crates=(), *, logs=False):
    """What `cargo test` compiles for these engines. Cargo compiles the shared crates again for every other choice of packages
    and features, so there is one command for everything. `crates` are the only ones that somebody wants to test. The program
    that reads log files is large, so only the fixture with `logs` gets it."""
    features = {WORKSPACE: ["store-adx", "recovery-azure", *(f"{engine}-native-tests" for engine in engines if engine in ENGINES)],
                PROVIDER_ROSTER: [], **{f"culprit-{engine}-provider": [] for engine in engines}}
    if "postgres" in engines:
        features["culprit-postgres-provider"] = ["native-test-support"]
    if logs or LOG_READER in crates:
        features[LOG_READER] = ["analytical-delivery"]
    chosen = list(dict.fromkeys(crates or features))
    named = [f"{crate}/{feature}" for crate in chosen for feature in features.get(crate, ())]
    return [*(word for crate in chosen for word in ("-p", crate)), "--lib", *(["--test", "all"] if WORKSPACE in chosen else []),
            *(["--features", ",".join(named)] if named else [])]


def run_tests(commands, crate, selection, environment, *, skip=(), engine=None):
    """Starts a compiled test program where `cargo test` would start it, and says whether every test passed."""
    if crate == PROVIDER_ROSTER and not selection.startswith("bindings::"):
        # The engines share names of modules. A broad filter must only run on its own database.
        if not engine:
            raise ValueError("Provider tests need the fixture's engine")
        selection = f"bindings::{engine}::{selection}"
    print(f"  Testing {crate} {selection}", flush=True)
    program = PROGRAMS[crate, "all" if crate == WORKSPACE and selection.startswith(INTEGRATION_MODULES) else "lib"]
    # What a test prints is for the log of the job, also if it passes.
    options = ["--ignored", "--show-output", "--test-threads=1"] + [argument for part in skip for argument in ("--skip", part)]
    worker_fixture = crate == WORKSPACE and selection in MSSQL_WORKER_STARVATION_TEST
    with worker_fixture_file_limit() if worker_fixture else nullcontext():
        code, output = commands.run([program.path, selection, *options], env=environment, timeout=TEST_BUDGET, check=False,
                                    echo=True, cwd=program.folder)
    if code:
        FAILED_TESTS.append(f"{crate} {selection}")
        return False
    counts = re.findall(r"test result: ok\. (\d+) passed", output)
    if not counts or sum(map(int, counts)) == 0:
        raise RuntimeError(f"{crate} {selection} did not execute any live tests")
    return True


@contextmanager
def receipts(fixture, chosen):
    """A directory for what the tests of this server write down. It's gone after them, unless somebody named one to keep.
    Each server has its own in that one: several run in one job, they write the same names, and no test writes over a file.
    `chosen` is the environment of a test that already has a directory."""
    variable = RECEIPT_DIRECTORIES.get(fixture.engine)
    if variable is None or variable in chosen:
        yield {}
        return
    if variable in os.environ:
        directory = Path(os.environ[variable]) / fixture.name
        directory.mkdir(mode=0o700, exist_ok=True)
        yield {variable: str(directory)}
        return
    with tempfile.TemporaryDirectory(prefix=f"culprit-{fixture.engine}-receipts-") as directory:
        yield {variable: directory}


# YugabyteDB syncs one file after another when it first starts, and gives up after 188 s. While other jobs use the disk it
# can need longer than that. With its files in memory it was ready after 14 s. PostgreSQL syncs everything when it drops a
# database, and then the tests gave up after 3 s. MySQL writes 290 MB before it first answers, which took 12 to 38 s on a
# busy disk and 4 to 8 s in memory. The sizes are limits and reserve nothing, but
# YugabyteDB refused to write to a file system of 2 GB.
FILES_IN_MEMORY = {"yugabyte": ["--tmpfs", "/home/yugabyte/var:rw,mode=1777,size=4g"],
                   "mysql": ["--tmpfs", "/var/lib/mysql:rw,mode=1777,size=1g"]}
# Older releases of PostgreSQL keep them in another folder.
POSTGRES_FILES_IN_MEMORY = ["--tmpfs", "/var/lib/postgresql:rw,mode=1777,size=1g"]


def memory_for_files(fixture):
    return POSTGRES_FILES_IN_MEMORY if fixture.name == "postgres" else FILES_IN_MEMORY.get(fixture.engine, [])


class Database:
    def __init__(self, fixture, *, launch_configuration=None, files_on_disk=False):
        self.fixture = fixture
        self.owner = secrets.token_hex(12)
        self.name = f"culprit-smoke-{fixture.name}-{self.owner}"
        self.hostname = f"culprit-smoke-{fixture.engine}-{self.owner}"
        if fixture.engine == "mssql":
            # SQL Server on Linux supports physical hostnames of at most fifteen characters. The full
            # nonce remains in the native database name and Docker label, not a truncated member claim.
            self.hostname = "m" + self.owner[:MSSQL_SHORT_HOST_OWNER_LENGTH]
            self.fixture = replace(fixture, database=f"{fixture.database}_{self.owner}")
        self.password = f"Smoke!{secrets.token_hex(16)}Aa9"
        self.limited_password = f"Reader!{secrets.token_hex(16)}Aa9"
        self.commands = Commands([self.password, self.limited_password])
        self.port = None
        self.options = list(fixture.options)
        if fixture.name == "postgres":
            # One test cancels sessions, so it asks the server itself whose it is.
            self.options += ["-c", f"culprit.fixture_nonce={self.owner}"]
        # MariaDB makes its ID from the network card, and Docker gives a restarted container another one.
        card = ":".join(["02", *re.findall("..", self.owner[:10])])
        self.container_options = ["--mac-address", card] if fixture.name.startswith("mariadb") else []
        self.files_in_memory = bool(memory_for_files(fixture)) and not files_on_disk
        if self.files_in_memory:
            self.container_options += memory_for_files(fixture)
        self.launch_configuration = launch_configuration
        self.has_hypopg = False

    def __enter__(self):
        try:
            self.start()
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exception):
        self.close()

    def published_ports(self):
        return (self.fixture.port,)

    def start(self):
        fixture = self.fixture
        print(f"Starting {fixture.name} in {self.name}", flush=True)
        found, _ = self.commands.run(["docker", "image", "inspect", fixture.image, "--format", "{{.Id}}"], check=False)
        if found:
            self.commands.run(["docker", "pull", fixture.image], timeout=600, echo=True)
        args = ["docker", "create", "--pull=never", "--name", self.name,
                "--hostname", self.hostname,
                "--label", f"{OWNER_LABEL}={self.owner}",
                "--cpus", "3" if fixture.engine == "yugabyte" else "2", "--memory", fixture.memory]
        for port in self.published_ports():
            args += ["-p", f"127.0.0.1::{port}"]
        if fixture.platform:
            args += ["--platform", fixture.platform]
        args += self.container_options
        environment, command = self.configuration()
        for name in environment:
            args += ["-e", name]
        self.commands.run([*args, fixture.image, *command, *self.options], env=environment)
        self.begin(lambda: self.commands.run(["docker", "start", self.name]))
        self.wait_until_ready()

    def begin(self, how):
        if self.fixture.engine == "mssql":
            mssql_clock.start_until_right(how, self.restart_container, self.clock_speed)
        else:
            how()

    def find_port(self):
        _, port = self.commands.run(["docker", "port", self.name, str(self.fixture.port)])
        self.port = port.strip().removeprefix("127.0.0.1:")
        if not self.port.isdigit():
            raise RuntimeError("Docker did not publish exactly one loopback port")
        return self.port

    def wait_until_ready(self):
        self.wait_for(self.readiness_query())
        print(f"  {self.fixture.name} ready at 127.0.0.1:{self.port}", flush=True)

    def clock_speed(self):
        # As soon as the server answers, so that a wrong one doesn't settle first.
        self.wait_for("SELECT 1;")
        return mssql_clock.speed(self.sql(mssql_clock.SPEED, database=self.admin_database())[1])

    def wait_for(self, query):
        self.find_port()
        deadline = time.monotonic() + STARTUP_BUDGET
        while time.monotonic() < deadline:
            self.require_running()
            try:
                status, _ = self.sql(query, database=self.admin_database(), check=False, timeout=5)
            except TimeoutError:
                status = 1
            if status == 0:
                return
            time.sleep(READY_POLL)
        self.commands.run(["docker", "logs", "--tail", "60", self.name], check=False, echo=True)
        raise TimeoutError(f"{self.fixture.name} did not become ready")

    def require_running(self, during="startup"):
        template = '{{index .Config.Labels "' + OWNER_LABEL + '"}}\t{{.State.Status}}\t{{.State.ExitCode}}'
        status, result = self.commands.run(
            ["docker", "inspect", "--format", template, self.name], check=False, timeout=5,
        )
        fields = result.strip().split("\t")
        if status or len(fields) != 3 or fields[0] != self.owner:
            raise RuntimeError(f"the exact owned fixture disappeared during {during}")
        _, state, exit_code = fields
        if state != "running":
            self.commands.run(["docker", "logs", "--tail", "60", self.name], check=False, echo=True)
            raise RuntimeError(f"{self.fixture.name} stopped during {during} ({state}, exit {exit_code})")

    def readiness_query(self):
        if self.fixture.engine == "mssql":
            # `master` accepts `SELECT 1` ~5s after container start, before background startup tasks finish ~8-10s
            # post-boot and flush plan caches (`CACHESTORE_OBJCP` / `CACHESTORE_SQLCP`) and initialize Query Store
            # background workers. Wait until all databases are ONLINE and post-boot stabilization settles.
            return """IF EXISTS (SELECT 1 FROM sys.databases WHERE state <> 0)
 OR DATEDIFF(millisecond, (SELECT sqlserver_start_time FROM sys.dm_os_sys_info), SYSDATETIME()) < 15000
 THROW 51000, N'Owned SQL Server fixture is still in startup stabilization.', 1;
SELECT 1;"""
        return "SELECT 1;"

    def restart(self):
        self.begin(self.restart_container)
        self.wait_until_ready()

    def begin_restart(self):
        """The server may still be starting when this returns the port. A collector finds it like that too."""
        if self.fixture.engine == "mssql":
            raise RuntimeError("no test restarts a SQL Server this way, because nobody would measure its new clock")
        self.restart_container()
        return self.find_port()

    def restart_container(self):
        if self.files_in_memory:
            raise RuntimeError("a restart would empty this server, because its files are in memory")
        if not self.owns_container():
            raise RuntimeError("the owned fixture disappeared before restart")
        self.commands.run(["docker", "restart", self.name])

    def configuration(self):
        if self.launch_configuration is not None:
            return self.launch_configuration
        fixture = self.fixture
        if fixture.engine == "postgres":
            preload = "timescaledb,pg_stat_statements" if fixture.name == "timescale" else "pg_stat_statements"
            # The image of TimescaleDB chooses the number of sessions by the memory of the container. A test with a crowd
            # of sessions needs PostgreSQL's own default on every server.
            command = ["-c", f"shared_preload_libraries={preload}", "-c", "track_io_timing=on",
                       "-c", "max_connections=100"]
            if fixture.name in ("postgres-subscription-errors", "postgres-vacuum-horizon"):
                command += ["-c", "wal_level=logical"]
            if fixture.name in ("timescale", "postgres", "postgres-subscription-errors", "postgres-vacuum-horizon"):
                command += ["-c", f"cluster_name=culprit_owned_{self.owner}"]
            return ({"POSTGRES_PASSWORD": self.password, "POSTGRES_DB": fixture.database}, command)
        if fixture.engine == "mysql":
            explicit_options = {option.partition("=")[0] for option in self.options}
            defaults = [option for option in ("--performance-schema=ON", "--server-id=1")
                        if option.partition("=")[0] not in explicit_options]
            # InnoDB tells the time in the server's own zone, so one product runs ahead of UTC and the other behind it.
            zone = "BEHIND8" if fixture.name.startswith("mariadb") else "AHEAD-9"
            return ({"MYSQL_ROOT_PASSWORD": self.password, "MYSQL_ROOT_HOST": "%", "MYSQL_DATABASE": fixture.database,
                     "TZ": zone}, defaults)
        if fixture.engine == "mssql":
            return ({"ACCEPT_EULA": "Y", "MSSQL_PID": "Developer", "MSSQL_SA_PASSWORD": self.password}, [])
        return ({}, ["bin/yugabyted", "start", "--background=false", "--callhome=false", "--ui=false",
                     # The memory of a node of the cluster. The whole server used less than 1.1 GB.
                     # Bound native backfill speed so progress tests observe work, even on fast CI hosts.
                     "--tserver_flags=memory_limit_hard_bytes=1073741824,backfill_index_rate_rows_per_sec=1000",
                     "--master_flags=memory_limit_hard_bytes=268435456"])

    def admin_database(self):
        return {"postgres": "postgres", "yugabyte": "yugabyte", "mysql": "mysql", "mssql": "master"}[self.fixture.engine]

    def sql(self, sql, *, database=None, check=True, timeout=COMMAND_BUDGET, tuples=False,
            messages_to_stderr=False):
        fixture = self.fixture
        if messages_to_stderr and fixture.engine != "mssql":
            raise ValueError("SQL message routing requires the owned SQL Server fixture")
        database = database or fixture.database
        env = {}
        args = ["docker", "exec", "-i"]
        if fixture.engine in ("postgres", "yugabyte"):
            binary = "psql" if fixture.engine == "postgres" else "bin/ysqlsh"
            if fixture.engine == "postgres":
                env = {"PGPASSWORD": self.password, "PGCONNECT_TIMEOUT": str(CONNECT_BUDGET)}
                args += ["-e", "PGPASSWORD", "-e", "PGCONNECT_TIMEOUT"]
            host = self.hostname if fixture.engine == "yugabyte" else "127.0.0.1"
            args += [self.name, binary, "-X", "-v", "ON_ERROR_STOP=1", "-U", fixture.user,
                     "-d", database, "-h", host]
            if tuples:
                args += ["-A", "-t"]
        elif fixture.engine == "mysql":
            env = {"MYSQL_PWD": self.password}
            binary = "mariadb" if fixture.name.startswith("mariadb") else "mysql"
            args += ["-e", "MYSQL_PWD", self.name, binary, "--protocol=TCP", "-h", "127.0.0.1",
                     f"--connect-timeout={CONNECT_BUDGET}", "-u", fixture.user, database]
            if tuples:
                args += ["--batch", "--skip-column-names"]
        else:
            env = {"SQLCMDPASSWORD": self.password}
            tools = "mssql-tools" if fixture.name == "mssql-2017" else "mssql-tools18"
            args += ["-e", "SQLCMDPASSWORD", self.name, f"/opt/{tools}/bin/sqlcmd",
                     "-C", "-S", "localhost", "-U", fixture.user, "-d", database, "-b", "-l", str(CONNECT_BUDGET)]
            if messages_to_stderr:
                args += ["-r1"]
        return self.commands.run(args, input=sql, env=env, check=check, timeout=timeout, separate_stderr=True)

    def prepare_database(self):
        fixture = self.fixture
        if fixture.engine == "yugabyte":
            require_yugabyte_release(fixture, self.sql("SELECT version();", database=self.admin_database())[1])
        if fixture.engine in ("yugabyte", "mssql"):
            self.sql(f"CREATE DATABASE {fixture.database};", database=self.admin_database())
        if fixture.engine == "mssql":
            self.sql(f"ALTER DATABASE {fixture.database} SET QUERY_STORE=ON (OPERATION_MODE=READ_WRITE, QUERY_CAPTURE_MODE=ALL);")

    def seed(self):
        self.prepare_database()
        fixture = self.fixture
        if folder := "yugabyte" if fixture.engine == "yugabyte" else "timescale" if fixture.name == "timescale" else None:
            self.sql((ROOT / "dev" / folder / "seed.sql").read_text())
            self.sql((ROOT / "dev" / folder / "workload.sql").read_text())
        elif fixture.engine == "postgres":
            self.sql("CREATE EXTENSION pg_stat_statements;")
            if self.has_hypopg:
                self.prepare_hypopg()
        schema = "dbo" if fixture.engine == "mssql" else (fixture.database if fixture.engine == "mysql" else "public")
        table = f"{schema}.smoke_rows"
        if fixture.engine == "mysql" and "--performance-schema=OFF" not in self.options:
            self.prepare_mysql_current_statements()
        values = ",".join(f"({i},{i * 3})" for i in range(1, 101))
        self.sql(f"CREATE TABLE {table} (id int PRIMARY KEY, value int NOT NULL); INSERT INTO {table} VALUES {values};")
        if fixture.engine == "mysql":
            self.prepare_mysql_catalog()
        self.create_reader(table)
        self.sql("\n".join(f"SELECT sum(value) FROM {table} WHERE id > {i};" for i in range(20)))
        if fixture.engine == "mssql":
            self.sql("EXEC sys.sp_query_store_flush_db;")
        if fixture.name == "timescale":
            self.prepare_timescale_jobs()

    def prepare_mysql_catalog(self):
        self.sql(f"CREATE DATABASE `{MYSQL_CATALOG_DATABASE}`;")
        self.sql((ROOT / "dev" / "mysql" / "catalog-native.sql").read_text(), database=MYSQL_CATALOG_DATABASE)
        _, mode = self.sql("SELECT @@lower_case_table_names;", tuples=True)
        if mode.strip() == "0":
            # The quoted table has an actual statistics key distinct from the native leaf's key.
            is_mariadb = self.fixture.name.startswith("mariadb")
            opposite = "PartCatalog#p#EaSt#sp#Hot-Part" if is_mariadb else "PartCatalog#P#east#SP#hot-part"
            self.sql(f"CREATE TABLE `{opposite}` (id INT PRIMARY KEY) "
                     "ENGINE=InnoDB STATS_PERSISTENT=1 STATS_AUTO_RECALC=0; "
                     f"INSERT INTO `{opposite}` VALUES (1); ANALYZE TABLE `{opposite}`;",
                     database=MYSQL_CATALOG_DATABASE)

    def prepare_mysql_current_statements(self):
        # Explicit setup on this owned fixture, never collector behavior. MariaDB leaves the current-statement
        # consumer off by default; provider tests separately verify that disabled instrumentation stays unknown.
        self.sql("UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME IN "
                 "('global_instrumentation','thread_instrumentation','statements_digest','events_statements_current');")

    def prepare_timescale_jobs(self):
        if self.fixture.name != "timescale" or self.fixture.engine != "postgres":
            raise RuntimeError("job setup requires the dedicated Timescale fixture")
        if not re.fullmatch(r"[0-9a-f]{24}", self.owner):
            raise RuntimeError("job setup requires this run's fixture ownership nonce")
        if not self.owns_container():
            raise RuntimeError("the owned fixture disappeared before job setup")
        # The script independently checks the native cluster marker, database, extension and fresh job schema.
        self.sql((ROOT / "dev" / "timescale" / "jobs.sql").read_text())

    def install_hypopg_before_start(self):
        """The package may bring a newer minor release of the server along. So it's there before the server first starts,
        and nothing has to restart for it. Only the owned fixture gets packages. A provider never installs extensions."""
        release = self.fixture.image.removeprefix("postgres:").partition(".")[0]
        package = f"postgresql-{release}-hypopg"
        self.has_hypopg = True
        setup = (f"dpkg -s {package} >/dev/null 2>&1 || {{ apt-get update && apt-get install -y --no-install-recommends {package}; }}"
                 ' && exec docker-entrypoint.sh "$@"')
        environment, command = self.configuration()
        self.container_options += ["--entrypoint", "bash"]
        self.launch_configuration = (environment, ["-c", setup, "bash", *command])

    def prepare_hypopg(self):
        _, version = self.sql("SHOW server_version;", database=self.admin_database())
        print(f"  PostgreSQL with its extension package:\n{version.strip()}", flush=True)
        self.sql("CREATE DATABASE culprit_hypopg;", database="postgres")

    def create_reader(self, table=None):
        engine = self.fixture.engine
        if engine in ("postgres", "yugabyte"):
            self.sql(f"CREATE ROLE smoke_reader LOGIN PASSWORD '{self.limited_password}'; "
                     f"GRANT USAGE ON SCHEMA public TO smoke_reader; GRANT SELECT ON {table} TO smoke_reader;")
        elif engine == "mysql":
            self.sql(f"CREATE USER 'smoke_reader'@'%' IDENTIFIED BY '{self.limited_password}'; "
                     f"GRANT SELECT ON {table} TO 'smoke_reader'@'%';")
        else:
            grant = f" GRANT SELECT ON {table} TO smoke_reader;" if table else ""
            self.sql(f"CREATE LOGIN smoke_reader WITH PASSWORD='{self.limited_password}'; "
                     f"CREATE USER smoke_reader FOR LOGIN smoke_reader;{grant}")

    def test_environment(self):
        fixture = self.fixture
        return {"CULPRIT_KEYCHAIN": "off", "CULPRIT_LANG": "en", "CULPRIT_SMOKE_OWNER": self.owner,
                "CULPRIT_SMOKE_ENGINE": fixture.engine, "CULPRIT_SMOKE_PORT": self.port,
                "CULPRIT_SMOKE_DATABASE": fixture.database, "CULPRIT_SMOKE_USER": fixture.user,
                "CULPRIT_SMOKE_PASSWORD": self.password, "CULPRIT_SMOKE_LIMITED_USER": "smoke_reader",
                "CULPRIT_SMOKE_LIMITED_PASSWORD": self.limited_password,
                "CULPRIT_SMOKE_SCHEMA": "dbo" if fixture.engine == "mssql" else
                    (fixture.database if fixture.engine == "mysql" else "public"),
                "CULPRIT_PREVIEW_PG_PORT": self.port, "CULPRIT_PREVIEW_PG_DATABASE": fixture.database,
                "CULPRIT_PREVIEW_PG_PASSWORD": self.password, "CULPRIT_TIMESCALE_TEST_PORT": self.port,
                "CULPRIT_HYPOPG_PG_TEST_PORT": self.port, "CULPRIT_HYPOPG_PG_TEST_PASSWORD": self.password,
                "CULPRIT_TIMESCALE_TEST_PASSWORD": self.password,
                "CULPRIT_YSQL_TEST_PORT": self.port, "CULPRIT_MYSQL_TEST_PORT": self.port,
                "CULPRIT_MYSQL_TEST_PASSWORD": self.password,
                "CULPRIT_MYSQL_CATALOG_DATABASE": MYSQL_CATALOG_DATABASE,
                "CULPRIT_PREVIEW_MSSQL_PORT": self.port, "CULPRIT_PREVIEW_MSSQL_PASSWORD": self.password,
                "CULPRIT_MSSQL_SOURCE_TEST_PORT": self.port, "CULPRIT_MSSQL_SOURCE_TEST_PASSWORD": self.password,
                "CULPRIT_NATIVE_PG_SETTINGS_EXPECTED_AUTOVACUUM": "on",
                "CULPRIT_MSSQL_REPLICATION_EXPECT_EXPANDED_AG":
                    self.configuration()[0].get("MSSQL_ENABLE_HADR", "0")}

    def test(self, crate, selection, *, environment=None):
        skips = []
        optional = OPTIONAL_NATIVE_MODULES.get(crate, ())
        if crate == PROVIDER_ROSTER and self.fixture.engine != "postgres":
            optional = ()
        if self.fixture.engine == "yugabyte" and crate == PROVIDER_ROSTER:
            skips += YUGABYTE_CLUSTER_MODULES
        if self.fixture.engine == "mssql" and crate == PROVIDER_ROSTER:
            optional += (MSSQL_SCALAR_GRANT_TEST, MSSQL_REFUSED_CONNECTION, MSSQL_QUERY_HISTORY_TEST,
                         MSSQL_AGENT_TESTS, MSSQL_CDC_TESTS, MSSQL_MARS_CENSUS, MSSQL_INVESTIGATION_COST_TEST,
                         MSSQL_STRICT_WRITER, AG_REPLICATION_TEST, AG_WORKLOAD_TEST, AG_EVERY_READ_TEST, *MSSQL_DATABASE_COUNTER_TESTS,
                         MSSQL_MONITORING_LOGIN_TEST,
                         *MSSQL_FULL_TEXT_TESTS)
        if self.fixture.engine == "mssql" and crate == WORKSPACE:
            optional += (AG_SECONDARY_TEST,)
        skips += [module for module in optional if module not in selection]
        environment = environment or {}
        with receipts(self.fixture, environment) as kept, \
                restarts_on_request(self.begin_restart) if RESTART_TEST in selection else nullcontext({}) as restarts:
            passed = run_tests(self.commands, crate, selection, self.test_environment() | kept | restarts | environment,
                               skip=skips, engine=self.fixture.engine)
        if not passed:
            # Without its server every later test fails too, and none of them says why.
            self.require_running("the tests")

    def verify(self, tests):
        for crate, selection in tests:
            self.test(crate, selection)

    def owns_container(self, *, timeout=COMMAND_BUDGET):
        status, owner = self.commands.run(["docker", "inspect", "--format",
                                          '{{index .Config.Labels "' + OWNER_LABEL + '"}}', self.name],
                                          check=False, timeout=timeout)
        if status:
            return False
        if owner.strip() != self.owner:
            raise RuntimeError("refusing to change a container without this run's ownership label")
        return True

    @uninterrupted()
    def close(self):
        # A cancelled create can succeed before its CLI returns. Verify the exact ownership label even then.
        if not self.owns_container():
            return
        self.commands.run(["docker", "unpause", self.name], check=False)
        self.commands.run(["docker", "rm", "--force", "--volumes", self.name])
        print(f"Removed owned {self.fixture.name} container and anonymous volumes", flush=True)


class PostgresOutputConsumerDatabase(Database):
    """Explicit real ClientWrite plus retained-lock acceptance on the plain disposable server."""
    def seed(self):
        # The Rust fixture owns its finite schema/workload. No unrelated catalog or HypoPG setup is required.
        self.prepare_database()

    def verify(self, selected_tests=None):
        if self.fixture.name != "postgres" or self.fixture.image != NEWEST_POSTGRES:
            raise RuntimeError("output-consumer acceptance requires the plain PostgreSQL fixture")
        tests = selected_tests or [("culprit-workspace", POSTGRES_OUTPUT_CONSUMER_TEST)]
        if tests != [("culprit-workspace", POSTGRES_OUTPUT_CONSUMER_TEST)]:
            raise RuntimeError("output-consumer fixture accepts only its explicit native library selector")
        directory = os.environ.get("CULPRIT_NATIVE_SAFETY_RECEIPT_DIR")
        if directory is None:
            directory = tempfile.mkdtemp(prefix="culprit-postgres-output-consumer-")
        if not directory:
            raise RuntimeError("native receipt directory must not be empty")
        Path(directory).mkdir(parents=True, exist_ok=True)
        print(self.commands.sanitized(f"  Native output-consumer receipts: {directory}"), flush=True)
        self.test("culprit-workspace", POSTGRES_OUTPUT_CONSUMER_TEST,
                  environment={"CULPRIT_NATIVE_SAFETY_RECEIPT_DIR": directory})


class MySqlAcceptanceDatabase(Database):
    """One supervisor for the explicit automatic and deep native library policies."""
    RECEIPT_ENV = "CULPRIT_NATIVE_SAFETY_RECEIPT_DIR"

    def __init__(self, fixture, policy):
        super().__init__(fixture)
        self.policy = policy
        self.options.extend(policy.startup_options)

    def prepare_mysql_current_statements(self):
        if self.policy.seed_current_statements:
            super().prepare_mysql_current_statements()

    def receipt_environment(self):
        directory = os.environ.get(self.RECEIPT_ENV)
        if directory is None:
            directory = tempfile.mkdtemp(prefix=f"culprit-{self.fixture.name}-{self.policy.name}-")
        if not directory:
            raise RuntimeError("native safety receipt directory must not be empty")
        root = Path(directory)
        root.mkdir(parents=True, exist_ok=True)
        path = root / f"{self.policy.name}-fixture.json"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as output:
            json.dump({"fixture": self.fixture.name, "image": self.fixture.image,
                       "selection": self.policy.selection, "startup_prerequisites": self.policy.startup_options,
                       "seed_current_statement_setup": self.policy.seed_current_statements,
                       "native_prerequisite_observation_required": True, "native_acceptance": "not-yet-run"},
                      output, indent=2)
            output.write("\n")
        print(self.commands.sanitized(f"  Native safety receipts: {directory}"), flush=True)
        environment = {self.RECEIPT_ENV: directory}
        if self.policy.expected_slow_query_log is not None:
            if self.policy.expected_slow_query_log not in ("OFF", "ON"):
                raise RuntimeError("Settings acceptance requires an explicit OFF/ON startup expectation")
            environment["CULPRIT_NATIVE_MYSQL_SETTINGS_EXPECTED_SLOW_QUERY_LOG"] = self.policy.expected_slow_query_log
        return environment

    def verify(self, selected_tests=None):
        if self.fixture.name not in ("mysql", "mariadb-11.8"):
            raise RuntimeError("native safety acceptance requires exactly MySQL8.4 or MariaDB11.8")
        tests = selected_tests or [("culprit-workspace", self.policy.selection)]
        if any(not self.policy.accepts(crate, selection) for crate, selection in tests):
            raise RuntimeError("native fixture accepts only its explicit library selector")
        environment = self.receipt_environment()
        for crate, selection in tests:
            self.test(crate, selection, environment=environment)


# Pin SQL Server 2022 CU27 (16.0.4295.3) because floating 2022-latest can outrun Microsoft's matching mssql-server-fts apt package.
MSSQL_FULL_TEXT_IMAGE = "mcr.microsoft.com/mssql/server:2022-CU27-ubuntu-22.04"
FULL_TEXT_INSTALL_BUDGET = 300
FULL_TEXT_INSTALL = r"""set -eu
server_version="$1"
test -n "$server_version"
binary_sha=$(sha256sum /opt/mssql/bin/sqlservr)
sed 's|/prod|/mssql-server-2022|' /etc/apt/sources.list.d/microsoft-prod.list > /etc/apt/sources.list.d/mssql-server-2022.list
apt_opts="-o Acquire::ForceIPv4=true -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/mssql-server-2022.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
apt-get $apt_opts update
tmpdir=$(mktemp -d)
chmod 0755 "$tmpdir"
trap 'rm -rf "$tmpdir"' EXIT
cd "$tmpdir"
apt-get $apt_opts download "mssql-server-fts=${server_version}-*"
deb=$(ls mssql-server-fts_*.deb)
pkg_version=$(dpkg-deb -f "$deb" Version)
case "$pkg_version" in
  "${server_version}-"*) ;;
  *) echo "unexpected FTS package version: $pkg_version (expected ${server_version}-*)" >&2; exit 1 ;;
esac
dpkg-deb -x "$deb" /
chmod 0644 /opt/mssql/lib/sqlservr.fts.sfp
test -s /opt/mssql/lib/sqlservr.fts.sfp
test "$(sha256sum /opt/mssql/bin/sqlservr)" = "$binary_sha"
"""


class EmptyCatalogDatabase(Database):
    def seed(self):
        # Exact native ownership and Query Store preparation are shared; no smoke table/workload exists here.
        self.prepare_database()


class QueryHistoryDatabase(EmptyCatalogDatabase):
    """Nothing has run in it, and there's a login that may read no table."""
    def seed(self):
        super().seed()
        self.create_reader()


class ScalarGrantDatabase(EmptyCatalogDatabase):
    def __init__(self, fixture):
        # Give the dedicated container 4 GiB (~3.28 GiB SQLOS target memory) so `SCALAR_QUEUE_POOL_MEMORY`'s dedicated
        # 25% `MIN_MEMORY_PERCENT = MAX_MEMORY_PERCENT = 25` pool (`~641 MiB * 3 = 1.88 GiB <= 2.00 GiB`) retains an
        # unshared floor for `dbo.scalar_probe`'s `CACHESTORE_OBJCP` entry even across multi-second semaphore waits.
        super().__init__(replace(fixture, memory="4g"))

    def seed(self):
        super().seed()
        # Warm system catalog metadata in `master` before the Rust fixture creates its own derived database.
        self.sql("SELECT COUNT_BIG(*) FROM sys.all_columns c JOIN sys.all_objects o ON o.object_id=c.object_id; "
                 "SELECT COUNT_BIG(*) FROM sys.dm_exec_query_memory_grants mg "
                 "LEFT JOIN sys.dm_exec_query_resource_semaphores rs ON rs.pool_id=mg.pool_id;",
                 database="master")


class FullTextDatabase(Database):
    def __init__(self, fixture):
        super().__init__(replace(fixture, image=MSSQL_FULL_TEXT_IMAGE))

    def start(self):
        super().start()
        if not self.owns_container():
            raise RuntimeError("the exact owned SQL fixture disappeared before its optional FTS installation")
        # This is an explicit disposable fixture prerequisite, never a provider operation. Match the installed
        # server build so native FTS support cannot silently replace the tested engine binary.
        _, raw_version = self.sql(
            "/* culprit fixture */ SET NOCOUNT ON; SELECT CONVERT(varchar(64), SERVERPROPERTY('ProductVersion'));",
            database="master",
            timeout=5,
        )
        versions = [line.strip() for line in raw_version.splitlines() if re.fullmatch(r"\d+(?:\.\d+){2,3}", line.strip())]
        if len(versions) != 1:
            raise RuntimeError(f"could not determine exact native SQL Server version: {raw_version!r}")
        server_version = versions[0]
        self.commands.run(
            ["docker", "exec", "--user", "0", "-i", self.name, "sh", "-ec", FULL_TEXT_INSTALL, "fts-install", server_version],
            timeout=FULL_TEXT_INSTALL_BUDGET,
        )
        self.restart()
        self.sql(f"/* culprit fixture */ IF CONVERT(varchar(64),SERVERPROPERTY('ProductVersion'))<>N'{server_version}' "
                 "OR FULLTEXTSERVICEPROPERTY('IsFullTextInstalled') IS NULL "
                 "OR FULLTEXTSERVICEPROPERTY('IsFullTextInstalled')<>1 "
                 "THROW 51000,N'Owned FTS installation did not establish its native prerequisite.',1; SELECT 1;",
                 database="master", timeout=5)


def selected_mssql_cases(selected_tests, allowed_cases):
    tests = [tuple(test) for test in selected_tests] if selected_tests else list(allowed_cases)
    if not tests or len(set(tests)) != len(tests) or any(test not in allowed_cases for test in tests):
        raise ValueError("this dedicated owned fixture accepts only its exact native library cases")
    return tests


MSSQL_DEDICATED_CASES = {
    # These two count what a server has seen, so nothing else may have used it.
    "mssql-fresh-server": (Database, ((PROVIDER_ROSTER, MSSQL_STRICT_WRITER), (PROVIDER_ROSTER, MSSQL_REFUSED_CONNECTION_TEST))),
    # It takes all workers of its server.
    "mssql-worker-starvation": (Database, ((WORKSPACE, MSSQL_WORKER_STARVATION_TEST),)),
    "mssql-replication-profile": (Database, ((PROVIDER_ROSTER, AG_REPLICATION_TEST),)),
    "mssql-empty-catalog": (EmptyCatalogDatabase, (("culprit-mssql-provider", MSSQL_EMPTY_CATALOG_TEST),)),
    "mssql-database-counters": (Database, tuple((PROVIDER_ROSTER, case)
                                                for case in (*MSSQL_DATABASE_COUNTER_TESTS, MSSQL_MONITORING_LOGIN_TEST))),
    "mssql-query-history": (QueryHistoryDatabase, ((PROVIDER_ROSTER, MSSQL_QUERY_HISTORY_TEST),)),
    "mssql-scalar-grant": (ScalarGrantDatabase, ((PROVIDER_ROSTER, MSSQL_SCALAR_GRANT_TEST),)),
    "mssql-fulltext": (FullTextDatabase, tuple((PROVIDER_ROSTER, case) for case in MSSQL_FULL_TEXT_TESTS)),
}


class AgentDatabase(Database):
    def configuration(self):
        environment, command = super().configuration()
        environment["MSSQL_AGENT_ENABLED"] = "true"
        return environment, command

    def readiness_query(self):
        # A reported Running service can precede post-boot stabilization and Agent's own initialized database session.
        return """IF EXISTS (SELECT 1 FROM sys.databases WHERE state <> 0)
 OR DATEDIFF(millisecond, (SELECT sqlserver_start_time FROM sys.dm_os_sys_info), SYSDATETIME()) < 15000
 OR NOT EXISTS (
 SELECT 1 FROM sys.dm_exec_sessions WHERE program_name=N'SQLAgent - Generic Refresher'
) THROW 51000, N'Owned Agent fixture is not ready.', 1;
SELECT 1;"""


class HadrDatabase(Database):
    def configuration(self):
        environment, command = super().configuration()
        environment["MSSQL_ENABLE_HADR"] = "1"
        return environment, command


def fixture_ssh_program(name):
    # Use the platform system search path, independent of the developer's PATH and home.
    program = shutil.which(name, path=os.defpath)
    if program is None or not Path(program).is_absolute():
        raise RuntimeError(f"the SSH fixture requires a system {name} executable")
    return program


class SshDatabase(Database):
    def __init__(self):
        super().__init__(Fixture("ssh", NEWEST_POSTGRES, "postgres", 5432, "ssh_fixture", "postgres"))
        self.directory = tempfile.TemporaryDirectory(prefix="culprit-ssh-")
        self.files = Path(self.directory.name)
        self.ssh = fixture_ssh_program("ssh")
        self.ssh_keygen = fixture_ssh_program("ssh-keygen")
        self.database_password = "fixture-only-password"
        self.commands.passwords.append(self.database_password)

    def published_ports(self):
        return (self.fixture.port, 22)

    def certificates(self):
        def path(name):
            return str(self.files / name)

        self.commands.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
                           "-keyout", path("ca.key"), "-out", path("ca.pem"), "-days", "1",
                           "-subj", "/CN=Culprit disposable fixture CA", "-addext", "basicConstraints=critical,CA:TRUE"])
        self.commands.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                           "-keyout", path("server.key"), "-out", path("server.csr"), "-subj", "/CN=localhost"])
        (self.files / "server.ext").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
        self.commands.run(["openssl", "x509", "-req", "-in", path("server.csr"), "-CA", path("ca.pem"),
                           "-CAkey", path("ca.key"), "-CAcreateserial", "-days", "1", "-sha256",
                           "-extfile", path("server.ext"), "-out", path("server.crt")])

    def install_file(self, destination, content, owner="root", mode="600"):
        self.commands.run(["docker", "exec", "-i", self.name, "install", "-m", mode, "-o", owner,
                           "-g", owner, "/dev/stdin", destination], input=content)

    def seed(self):
        self.certificates()
        self.commands.run(["docker", "exec", self.name, "mkdir", "-p", "/tmp/culprit-ssl"])
        self.install_file("/tmp/culprit-ssl/server.key", (self.files / "server.key").read_text(), owner="postgres")
        self.install_file("/tmp/culprit-ssl/server.crt", (self.files / "server.crt").read_text(), owner="postgres")
        self.sql("ALTER SYSTEM SET ssl_cert_file='/tmp/culprit-ssl/server.crt';\n"
                 "ALTER SYSTEM SET ssl_key_file='/tmp/culprit-ssl/server.key';\n"
                 "ALTER SYSTEM SET ssl=on; SELECT pg_reload_conf();\n"
                 f"CREATE ROLE ssh_fixture LOGIN PASSWORD '{self.database_password}';")
        self.start_bastion()

    def start_bastion(self):
        status, _ = self.commands.run(["docker", "exec", self.name, "test", "-x", "/usr/sbin/sshd"], check=False)
        if status:
            self.commands.run(["docker", "exec", self.name, "apt-get", "update"], timeout=300)
            self.commands.run(["docker", "exec", self.name, "apt-get", "install", "-y", "--no-install-recommends",
                               "openssh-server"], timeout=300)
        self.commands.run([self.ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(self.files / "client")])
        self.commands.run(["docker", "exec", self.name, "useradd", "--create-home", "--shell", "/bin/sh", "smoke_tunnel"])
        self.commands.run(["docker", "exec", "-i", self.name, "chpasswd"], input=f"smoke_tunnel:{self.password}\n")
        self.commands.run(["docker", "exec", self.name, "install", "-d", "-m", "700", "-o", "smoke_tunnel",
                           "-g", "smoke_tunnel", "/home/smoke_tunnel/.ssh"])
        self.install_file("/home/smoke_tunnel/.ssh/authorized_keys", (self.files / "client.pub").read_text(), owner="smoke_tunnel")
        self.commands.run(["docker", "exec", self.name, "ssh-keygen", "-A"])
        self.commands.run(["docker", "exec", self.name, "mkdir", "-p", "/run/sshd"])
        self.install_file("/tmp/culprit-sshd.conf", """Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile .ssh/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers smoke_tunnel
AllowTcpForwarding local
PermitOpen localhost:5432 127.0.0.1:5432
UsePAM no
PidFile /run/culprit-sshd.pid
""")
        self.commands.run(["docker", "exec", self.name, "/usr/sbin/sshd", "-f", "/tmp/culprit-sshd.conf",
                           "-E", "/tmp/culprit-sshd.log"])
        _, endpoint = self.commands.run(["docker", "port", self.name, "22"])
        port = endpoint.strip().removeprefix("127.0.0.1:")
        if not port.isdigit():
            raise RuntimeError("the SSH fixture must publish exactly one loopback port")
        _, host_key = self.commands.run(["docker", "exec", self.name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"])
        self.configure_client(port, host_key)

    def configure_client(self, port, host_key):
        (self.files / "known_hosts").write_text(f"[127.0.0.1]:{port} {host_key.strip()}\n")
        (self.files / "config").write_text(f"""Host fixture-bastion
    HostName 127.0.0.1
    Port {port}
    User smoke_tunnel
    IdentityFile "{self.files / 'client'}"
    UserKnownHostsFile "{self.files / 'known_hosts'}"
    StrictHostKeyChecking yes
    IdentitiesOnly yes
    IdentityAgent none
    BatchMode yes
    HostKeyAlgorithms ssh-ed25519
""")
        self.commands.run([self.ssh, "-F", str(self.files / "config"), "fixture-bastion", "true"])

    def verify(self, selected_tests=None):
        environment = {"CULPRIT_KEYCHAIN": "off", "CULPRIT_LANG": "en",
                       "CULPRIT_SSH_LIVE_CONFIG": str(self.files / "config"),
                       "CULPRIT_SSH_LIVE_EXECUTABLE": self.ssh,
                       "CULPRIT_SSH_LIVE_CA": str(self.files / "ca.pem"),
                       "CULPRIT_SSH_LIVE_PG_PORT": str(self.fixture.port)}
        tests = selected_tests or [("culprit-workspace", "ssh::tests::real_openssh_")]
        for crate, selection in tests:
            run_tests(self.commands, crate, selection, environment)

    def close(self):
        try:
            super().close()
        finally:
            self.directory.cleanup()


def require_yugabyte_release(fixture, version):
    if f"-YB-{YUGABYTE_RELEASES[fixture.name]}." not in version:
        raise RuntimeError(f"{fixture.name} is another release than its name says: {version.strip()}")


class YugabyteCluster:
    def __init__(self, release="yugabyte"):
        self.fixture = fixture_named(release)
        self.owner = secrets.token_hex(12)
        self.project = f"culprit-smoke-cluster-{self.owner}"
        self.directory = tempfile.TemporaryDirectory(prefix=self.project + "-")
        self.config = Path(self.directory.name) / "compose.json"
        self.commands = Commands([])
        self.environment = {"CULPRIT_KEYCHAIN": "off", "CULPRIT_LANG": "en",
                            "CULPRIT_YSQL_CLUSTER_TEST": "1", "CULPRIT_YSQL_CLUSTER_PROJECT": self.project,
                            "CULPRIT_YSQL_CLUSTER_OWNER": self.owner}

    def compose(self, *args):
        return ["docker", "compose", "--project-name", self.project, "--file", str(self.config), *args]

    def __enter__(self):
        try:
            self.start()
            return self
        except BaseException as error:
            if self.config.exists():
                self.commands.run(self.compose("logs", "--no-color", "--tail", "80"), check=False, echo=True)
                # Whoever interrupts it wants it gone.
                if isinstance(error, Exception):
                    self.tell()
            self.close()
            raise

    def __exit__(self, *exception):
        self.close()

    def tell(self):
        """Why it isn't ready. The containers print only that they have started. The servers write the rest to files, which go
        away with them, and only a session shows what a statement still waits for."""
        waits = "SELECT pid,state,wait_event_type,wait_event,now()-query_start AS runs,left(query,80) AS query FROM pg_stat_activity"
        logs = 'for log in var/data/yb-data/*/logs/{yb-*.INFO,postgresql-*.log}; do echo "== $log"; tail -n 60 "$log"; done'
        for index in (1, 2, 3):
            for asks in (["bin/ysqlsh", "-h", f"culprit-yb-cluster-{index}", "-U", "yugabyte", "-d", "yugabyte", "-X", "-c", waits],
                         ["bash", "-c", logs]):
                try:
                    self.commands.run(self.compose("exec", "-T", f"yb{index}", *asks), check=False, echo=True, timeout=10)
                except TimeoutError as silent:
                    print(f"yb{index}: {silent}", flush=True)

    def start(self):
        print(f"Starting owned three-node cluster {self.project}", flush=True)
        release = {"YUGABYTE_IMAGE": self.fixture.image}
        if self.fixture.name != "yugabyte":
            release["YUGABYTE_GLOBAL_VIEW_FLAGS"] = ""
        _, source = self.commands.run(["docker", "compose", "-f", "dev/yugabyte/cluster.compose.yml",
                                       "config", "--format", "json"], env=release)
        config = json.loads(source)
        config["name"] = self.project
        for service in config["services"].values():
            service.setdefault("labels", {})[OWNER_LABEL] = self.owner
            for port in service["ports"]:
                port["published"] = "0"
                port["host_ip"] = "127.0.0.1"
        # Compose's resolved default-network name contains the source project's name: give this run its own network.
        config["networks"]["default"]["name"] = self.project + "-network"
        config["networks"]["default"].setdefault("labels", {})[OWNER_LABEL] = self.owner
        self.config.write_text(json.dumps(config))
        self.commands.run(self.compose("up", "--detach", "--wait", "--wait-timeout", str(STARTUP_BUDGET)),
                          timeout=STARTUP_BUDGET + 60, echo=True)
        for index in range(1, 4):
            self.environment[f"CULPRIT_YSQL_CLUSTER_PORT_{index}"] = self.port(f"yb{index}", 5433)
        self.environment["CULPRIT_YSQL_CLUSTER_PORT_POOL"] = self.port("yb3", 5434)
        self.environment["CULPRIT_YSQL_CLUSTER_PORT_BESIDE"] = self.port("yb1", 5435)
        require_yugabyte_release(self.fixture, self.sql("SELECT version();", database="yugabyte")[1])
        self.sql("CREATE DATABASE culprit_cluster;", database="yugabyte")
        self.sql((ROOT / "dev/yugabyte/cluster-seed.sql").read_text())

    def port(self, service, port):
        _, published = self.commands.run(self.compose("port", service, str(port)))
        value = published.strip().removeprefix("127.0.0.1:")
        if not value.isdigit():
            raise RuntimeError("the cluster must publish exactly one loopback endpoint per port")
        return value

    def sql(self, sql, *, database="culprit_cluster"):
        return self.commands.run(self.compose("exec", "-T", "yb1", "bin/ysqlsh", "-h", "culprit-yb-cluster-1",
                                              "-X", "-v", "ON_ERROR_STOP=1", "-U", "yugabyte", "-d", database), input=sql)

    def verify(self, selected_tests=None):
        for crate, selection in selected_tests or [(PROVIDER_ROSTER, module) for module in YUGABYTE_CLUSTER_MODULES]:
            run_tests(self.commands, crate, selection, self.environment, skip=YUGABYTE_SINGLE_MODULES, engine="yugabyte")

    @uninterrupted()
    def close(self):
        try:
            if not self.config.exists():
                return
            _, containers = self.commands.run(["docker", "ps", "--all", "--quiet", "--filter",
                                                f"label=com.docker.compose.project={self.project}"])
            for container in containers.split():
                _, owner = self.commands.run(["docker", "inspect", "--format",
                                              '{{index .Config.Labels "' + OWNER_LABEL + '"}}', container])
                if owner.strip() != self.owner:
                    raise RuntimeError("refusing to remove a cluster container without this run's ownership label")
                self.commands.run(["docker", "unpause", container], check=False)
            self.commands.run(self.compose("down", "--volumes", "--remove-orphans"), echo=True)
            print(f"Removed owned cluster {self.project}", flush=True)
        finally:
            self.directory.cleanup()


def interrupted(*_):
    # `timeout` signals twice. The second one must not disturb the cleanup that the first one began.
    signal.signal(signal.SIGTERM, lambda *_: None)
    raise KeyboardInterrupt


def provider_of(fixture):
    return f"culprit-{fixture.engine}-provider"


def parts(fixture):
    """All tests of a fixture. Each part gets a server of its own, so that the parts can run at the same time."""
    provider = provider_of(fixture)
    restart = (provider, RESTART_TEST)
    live = [(WORKSPACE, "live_providers::live_registered_provider"), (WORKSPACE, "live_providers::live_measured_plan_")]
    if fixture.engine != "mssql":
        live.append((WORKSPACE, "live_providers::native_telemetry_"))
    if fixture.engine == "postgres":
        reads = [*live, (provider, "read::native_tests::"), (PROVIDER_ROSTER, "telemetry::native_tests::"),
                 (PROVIDER_ROSTER, "scan::memory::live_"), (PROVIDER_ROSTER, "scan::cleanup::live_"),
                 (provider, "wire::tests::live_table_preview"), (provider, "interactive_tests::wire::live::"),
                 (provider, "interactive_tests::live::")]
        if fixture.name == "timescale":
            return {"all tests": [*reads, (PROVIDER_ROSTER, "scan::timescale::live_"),
                                  (PROVIDER_ROSTER, "telemetry::native_tests::jobs::compatibility::"),
                                  (PROVIDER_ROSTER, "telemetry::native_tests::jobs::limits::"),
                                  (PROVIDER_ROSTER, "telemetry::native_tests::scripted_rows::timescaledb_"), restart]}
        reads += [(provider, POSTGRES_HYPOTHETICAL_INDEX_TESTS),
                  (PROVIDER_ROSTER, "telemetry::native_tests::jobs::absent::"),
                  *((PROVIDER_ROSTER, selection) for selection in POSTGRES_NEWEST_TESTS)]
        return {"incidents": [(WORKSPACE, selection) for selection in POSTGRES_INCIDENT_TESTS],
                "counted work": [(WORKSPACE, selection) for selection in POSTGRES_COUNTED_WORK_TESTS],
                "reads": reads, "restart": [restart]}
    if fixture.engine == "mysql":
        own = [(provider, "telemetry::native_tests::"), (provider, "read::native_tests::"),
               (provider, "preview::tests::live_"), (provider, "interactive_tests::live::"), restart]
        if fixture.name in NEWEST_MYSQL_FIXTURES:
            return {"every read": [(PROVIDER_ROSTER, MYSQL_OPERATIONAL_TESTS)], "provider": own}
        collector = [*live, (PROVIDER_ROSTER, MYSQL_OPERATIONAL_TESTS), (PROVIDER_ROSTER, "real_server::scheduled_events::")]
        if fixture.name in ("mysql", "mysql-8.0", "mariadb-11.8"):
            collector.append((PROVIDER_ROSTER, "real_server::settings::"))
        if fixture.name in ("mysql", "mysql-8.0"):
            collector.append((PROVIDER_ROSTER, NO_GROUP_REPLICATION_TEST))
        return {"collector": collector, "provider": own}
    if fixture.engine == "mssql":
        # `native_tests::` includes the tests of scheduler fields, telemetry, the protocol and cancellation. It takes the
        # longest, so most of the provider's other tests run after those of the collector. No test runs twice.
        return {"incidents and statements": [
                    (WORKSPACE, MSSQL_INCIDENT_TEST), *live,
                    *((WORKSPACE, selection) for selection in (*MSSQL_EXPLANATION_TESTS, MSSQL_UNSETTLED_TEST))],
                "provider": [(provider, "native_tests::"), (provider, "query_store::reader::native_")],
                "collector": [
                    *((PROVIDER_ROSTER, selection) for selection in (
                        MSSQL_RELATIONAL_INPUT_TESTS, MSSQL_NATIVE_CAPTURES, MSSQL_SCAN_FULL_TEST, MSSQL_SCAN_STORAGE_TEST)),
                    (provider, "statement::tests::live_"), (provider, "interactive_tests::live::"),
                    (provider, "telemetry::streamed::tests::page_cost::"), (provider, "read::admission_prerequisites::")]}
    return {"collector": [*live, *((PROVIDER_ROSTER, module) for module in YUGABYTE_SINGLE_MODULES),
                          (WORKSPACE, "services::live_native_"), (WORKSPACE, YUGABYTE_MONITORING_TESTS)],
            "provider": [(provider, "wire_tests::live_ysql_"), (provider, "interactive_tests::wire::live::"), restart]}


def servers(fixture, chosen):
    """Every server that this fixture needs, as (name of the part, server, its tests). `chosen` replaces all tests of the fixture."""
    needed = parts(fixture)
    if chosen:
        # A restart loses files that are in memory. So its test gets a server with its files on disk.
        restarts = [test for test in chosen if RESTART_TEST in test[1] and memory_for_files(fixture)]
        needed = {"chosen tests": [test for test in chosen if test not in restarts], "restart": restarts}
    for part, tests in needed.items():
        if tests:
            server = Database(fixture, files_on_disk=any(RESTART_TEST in selection for _, selection in tests))
            # Only one test needs the package. Somebody who names tests can mean it with any filter.
            if fixture.name == "postgres" and (part == "chosen tests" or (provider_of(fixture), POSTGRES_HYPOTHETICAL_INDEX_TESTS) in tests):
                server.install_hypopg_before_start()
            yield part, server, tests


def fixture_named(source, /, **changes):
    return replace(next(fixture for fixture in FIXTURES if fixture.name == source), **changes)


def seeded(server, tests):
    with server as database:
        database.seed()
        database.verify(tests)


def verified(topology, tests):
    with topology as database:
        database.verify(tests)


def pair(names, source):
    """The two servers of a replication. `source` is the fixture that both are made from."""
    return [Database(replace(source, name=name)) for name in names]


def postgres_pair(kind, name, image, tests, **options):
    source = Fixture(name, image, "postgres", 5432, "culprit_replication", "postgres")
    verified(kind(*pair((f"{name}-primary", f"{name}-standby"), source), OWNER_LABEL, **options), tests)


def postgres_release(name, image, tests):
    # Only the start of a server can turn the collector of its log on. The tests of the log choose everything else.
    options = ("-c", "logging_collector=on", "-c", "log_rotation_age=0", "-c", "log_rotation_size=0")
    with Database(Fixture(name, image, "postgres", 5432, "culprit_smoke", "postgres", options=options)) as database:
        database.sql("CREATE EXTENSION pg_stat_statements;")
        scripted = [(PROVIDER_ROSTER, POSTGRES_SCRIPTED_TEST)] if name in POSTGRES_SCRIPTED_RELEASES else []
        # PostgreSQL 14 has no JSON log.
        log = [("culprit-postgres-provider", POSTGRES_LOG_TESTS)] if name != "postgres-14" else []
        database.verify(tests or [(WORKSPACE, POSTGRES_RELEASE_TEST), *scripted, *log])


def postgres_structured_logs(tests):
    fixture = fixture_named("postgres", options=postgres_log_rotation.OPTIONS)
    with tempfile.TemporaryDirectory() as directory:
        # `docker cp` can't read files that are in memory.
        with Database(fixture, files_on_disk=True) as database:
            postgres_log_rotation.capture(database, Path(directory))
        for crate, selection in tests or [(LOG_READER, postgres_log_rotation.TEST)]:
            run_tests(database.commands, crate, selection, {"CULPRIT_POSTGRES_ROTATED_LOGS": directory}, engine=fixture.engine)


def postgres_short_blocker(tests):
    options = ("-c", "logging_collector=on", "-c", "log_destination=jsonlog")
    with Database(fixture_named("postgres", options=options)) as database:
        database.verify(tests or [(PROVIDER_ROSTER, "telemetry::native_tests::short_blocker::")])


def postgres_activity_cost(_):
    # What a poll costs is measured on a server that writes to a disk, like a real one.
    with Database(fixture_named("postgres"), files_on_disk=True) as database:
        database.commands.run(["cargo", "build", "--locked", "-p", "culprit-cli"], timeout=BUILD_BUDGET)
        measure_activity_cost(database, ROOT / "target/debug/culprit")


def postgres_vacuum_horizon(tests):
    with Database(fixture_named("postgres", name="postgres-vacuum-horizon")) as database:
        # Advance real XIDs on an otherwise idle disposable node while the logical slot protects its catalog.
        database.sql("""
SELECT pg_create_logical_replication_slot('held_catalog', 'pgoutput');
SET synchronous_commit = off;
DO $$ BEGIN FOR i IN 1..1000000 LOOP PERFORM pg_current_xact_id(); COMMIT; END LOOP; END $$;
""", timeout=180)
        database.verify(tests or [(PROVIDER_ROSTER, "telemetry::native_tests::cleanup::native_vacuum_horizon")])


def postgres_subscription_errors(tests):
    with Database(fixture_named("postgres", name="postgres-subscription-errors")) as database:
        seed_subscription_failure(database)
        database.verify(tests or [(PROVIDER_ROSTER, "telemetry::native_tests::subscription::native_subscription_error_intervals")])


def clickhouse_source(_):
    """Its own script runs the server and names the tests."""
    script = runpy.run_path(str(ROOT / "dev/smoke-clickhouse-source.py"))
    script["verify"](script["IMAGE"], PROGRAMS[PROVIDER_ROSTER, "lib"].path, PROGRAMS["culprit-clickhouse-provider", "lib"].path, None)


def gigabytes(fixture):
    return int(fixture.memory.removesuffix("g"))


def images(name):
    """The images that a named fixture starts."""
    if name == "clickhouse-source":
        return [runpy.run_path(str(ROOT / "dev/smoke-clickhouse-source.py"))["IMAGE"]]
    others = {**POSTGRES_RELEASE_IMAGES, **POSTGRES_REPLICATION_IMAGES, **MSSQL_RELEASE_IMAGES, "mariadb-galera": MARIADB_GALERA_IMAGE,
              "mssql-fulltext": MSSQL_FULL_TEXT_IMAGE, "mssql-replication": SQL_SERVER_AG_IMAGE,
              **{name: image for name, (image, _) in POSTGRES_RECOVERY.items()},
              **{name: fixture_named(release).image for name, release in YUGABYTE_CLUSTERS.items()}}
    if name in others:
        return [others[name]]
    if name in MYSQL_ACCEPTANCE_CASES:
        name = MYSQL_ACCEPTANCE_CASES[name][0]
    known = {fixture.name: fixture for fixture in (*FIXTURES, *REPLICATION_FIXTURES, *LOWER_CASE_FIXTURES)}
    engine = SPECIAL_FIXTURES[name][0] or "postgres" if name in SPECIAL_FIXTURES else None
    return [(known.get(name) or fixture_named(engine)).image]


class Images:
    """Gets the missing images of these fixtures in their order, two at a time. All at once, the first server would wait as
    long as the last one."""

    def __init__(self, names):
        self.began = time.monotonic()
        self.waiting = list(dict.fromkeys(image for name in names for image in images(name)))
        self.pulls = {}

    def here(self, wanted):
        """Whether servers of these images can start. After a pull that failed they can too: they try it again and say why."""
        for image, process in list(self.pulls.items()):
            if process.poll() is not None:
                del self.pulls[image]
                print(f"{image}: {'missing' if process.returncode else 'here'} after {round(time.monotonic() - self.began)} seconds", flush=True)
        while self.waiting and len(self.pulls) < 2:
            image = self.waiting.pop(0)
            if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
                self.pulls[image] = subprocess.Popen(["docker", "pull", "--quiet", image], stdout=subprocess.DEVNULL)
        return not {*wanted} & {*self.waiting, *self.pulls}


def pull(names):
    arriving = Images(names)
    wanted = list(arriving.waiting)
    while not arriving.here(wanted):
        time.sleep(0.2)


# What runs beside the plain fixtures: the engine whose tests it needs, the GB of all its servers, and how to run the chosen tests.
SPECIAL_FIXTURES = {
    **{name: ("postgres", 1, lambda tests, name=name, image=image: postgres_release(name, image, tests))
       for name, image in POSTGRES_RELEASE_IMAGES.items()},
    **{name: ("postgres", 2, lambda tests, image=image: postgres_pair(PostgresReplication, "pg-repl", image, tests))
       for name, image in POSTGRES_REPLICATION_IMAGES.items()},
    **{name: ("postgres", 2, lambda tests, image=image, own=own: postgres_pair(
        PostgresReadableRecovery, "pg-recovery", image, tests or [(WORKSPACE, own)]))
       for name, (image, own) in POSTGRES_RECOVERY.items()},
    # It needs the cancelled queries and nothing that happens before that, so its standby cancels them early.
    "postgres-standby-errors": ("postgres", 2, lambda tests: postgres_pair(
        PostgresReadableRecovery, "pg-errors", NEWEST_POSTGRES,
        tests or [(PROVIDER_ROSTER, "telemetry::native_tests::standby_errors::")], delay=5)),
    "postgres-output-consumer": ("postgres", 1, lambda tests: seeded(PostgresOutputConsumerDatabase(fixture_named("postgres")), tests)),
    "postgres-structured-logs": ("postgres", 1, postgres_structured_logs),
    "postgres-short-blocker": ("postgres", 1, postgres_short_blocker),
    "postgres-activity-cost": (None, 1, postgres_activity_cost),
    "postgres-vacuum-horizon": ("postgres", 1, postgres_vacuum_horizon),
    "postgres-subscription-errors": ("postgres", 1, postgres_subscription_errors),
    "ssh": ("postgres", 1, lambda tests: seeded(SshDatabase(), tests)),
    "clickhouse-source": ("clickhouse", 2, clickhouse_source),
    **{name: ("mysql", gigabytes(fixture_named(source)), lambda tests, source=source, policy=policy: seeded(
        MySqlAcceptanceDatabase(fixture_named(source), policy), tests))
       for name, (source, policy) in MYSQL_ACCEPTANCE_CASES.items()},
    **{fixture.name: ("mysql", gigabytes(fixture), lambda tests, fixture=fixture: verified(MySqlReplication(Database(fixture)), tests))
       for fixture in REPLICATION_FIXTURES},
    **{fixture.name: ("mysql", gigabytes(fixture), lambda tests, fixture=fixture: seeded(
        Database(fixture), tests or [("culprit-mysql-provider", "telemetry::lower_case_names::")]))
       for fixture in LOWER_CASE_FIXTURES},
    "mariadb-galera": ("mysql", 1, lambda tests: verified(
        MariaDbGalera(Database(fixture_named("mariadb-11.8", name="mariadb-galera", image=MARIADB_GALERA_IMAGE))), tests)),
    "mysql-moving-replication": ("mysql", 4, lambda tests: verified(
        MySqlMovingReplication(*pair(("mysql-source", "mysql-replica"), fixture_named("mysql")), OWNER_LABEL), tests)),
    "mysql-group-replication": ("mysql", 2, lambda tests: verified(
        MySqlGroupReplication(Database(fixture_named("mysql", name="mysql-group-replication"))), tests)),
    **{name: ("mssql", 4, lambda tests, name=name, kind=kind: seeded(kind(fixture_named("mssql", name=name)), tests))
       for name, (kind, _) in MSSQL_DEDICATED_CASES.items()},
    **{name: ("mssql", 4, lambda tests, name=name, image=image: seeded(
        Database(fixture_named("mssql", name=name, image=image)), tests or list(MSSQL_RELEASE_TESTS)))
       for name, image in MSSQL_RELEASE_IMAGES.items()},
    "mssql-agent": ("mssql", 4, lambda tests: seeded(AgentDatabase(fixture_named("mssql", name="mssql-agent")),
                                                     tests or [(PROVIDER_ROSTER, MSSQL_AGENT_TESTS), (PROVIDER_ROSTER, MSSQL_CDC_TESTS)])),
    "mssql-hadr": ("mssql", 4, lambda tests: seeded(HadrDatabase(fixture_named("mssql", name="mssql-hadr")),
                                                    tests or [(PROVIDER_ROSTER, AG_REPLICATION_TEST)])),
    "mssql-replication": ("mssql", 8, lambda tests: verified(
        SqlServerReplication(*pair(("mssql-ag-primary", "mssql-ag-secondary"), fixture_named("mssql")), OWNER_LABEL), tests)),
    **{name: ("yugabyte", 6, lambda tests, release=release: verified(YugabyteCluster(release), tests))
       for name, release in YUGABYTE_CLUSTERS.items()},
}


def failing_at_the_end(run):
    """A failed test doesn't keep the other tests of its server from running."""
    def group():
        FAILED_TESTS.clear()
        run()
        if FAILED_TESTS:
            raise RuntimeError("Failed:\n  " + "\n  ".join(FAILED_TESTS))
    return group


def groups(name, tests):
    """What one named fixture runs, each server as a group that can run beside the others."""
    if name in MSSQL_DEDICATED_CASES:
        tests = selected_mssql_cases(tests, MSSQL_DEDICATED_CASES[name][1])
    if name in SPECIAL_FIXTURES:
        _, memory, run = SPECIAL_FIXTURES[name]
        return [Group(name, memory, failing_at_the_end(lambda: run(tests)))]
    fixture = fixture_named(name)
    return [Group(f"{name}, {part}", gigabytes(fixture), failing_at_the_end(lambda server=server, chosen=chosen: seeded(server, chosen)))
            for part, server, chosen in servers(fixture, tests)]


def main():
    plain = [fixture.name for fixture in FIXTURES]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", nargs="+", choices=[*plain, *SPECIAL_FIXTURES, "all"])
    parser.add_argument("--test", nargs=2, action="append", metavar=("CRATE", "FILTER"),
                        help="run only this live test selection; repeat for multiple commands in the same fixture")
    parser.add_argument("--parallel", type=int, default=1, metavar="SERVERS",
                        help="run up to so many servers at once, and print what each one did when it has ended")
    parser.add_argument("--pull", action="store_true", help="only get the images of these fixtures, and start nothing")
    args = parser.parse_args()
    if args.test and {"postgres-activity-cost", "clickhouse-source"} & set(args.fixtures):
        parser.error("--test doesn't go with postgres-activity-cost or clickhouse-source: they choose what they run")
    names = dict.fromkeys(args.fixtures)
    if "all" in names:
        names = dict.fromkeys([*plain, *YUGABYTE_CLUSTERS, "ssh", *(name for name in names if name != "all")])
    if args.pull:
        return pull(names)
    arriving = Images(names)
    chosen = [group._replace(ready=lambda wanted=images(name): arriving.here(wanted)) for name in names for group in groups(name, args.test)]
    signal.signal(signal.SIGTERM, interrupted)
    engines = dict.fromkeys(SPECIAL_FIXTURES[name][0] if name in SPECIAL_FIXTURES else fixture_named(name).engine for name in names)
    if engines.keys() != {None}:
        PROGRAMS.update(test_programs(build_arguments([engine for engine in engines if engine], [crate for crate, _ in args.test or ()],
                                                      logs=not args.test and "postgres-structured-logs" in names)))
    if failed := side_by_side(chosen, args.parallel):
        raise RuntimeError("Failed: " + "; ".join(failed))
    print(f"Verified {len(chosen)} disposable provider fixtures", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, KeyboardInterrupt, subprocess.SubprocessError) as error:
        print(str(error) or "Provider smoke run interrupted", file=sys.stderr)
        sys.exit(1)
