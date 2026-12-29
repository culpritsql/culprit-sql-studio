"""Supply two native PostgreSQL rotations and the identity of the instance that wrote them."""
import json
import time
from pathlib import Path

OPTIONS = ("-c", "logging_collector=on", "-c", "log_destination=jsonlog,csvlog",
           "-c", "log_filename=culprit-%Y%m%d-%H%M%S.log", "-c", "log_rotation_age=0",
           "-c", "log_rotation_size=0")
TEST = "collector_service::file_feeds::tests::real_postgres_rotation_preserves_each_native_sqlstate_once_per_format"


def capture(database, directory):
    def scalar(sql):
        return database.sql(sql, tuples=True)[1].strip()

    def files():
        return {fmt: scalar(f"SELECT pg_current_logfile('{fmt}log')") for fmt in ("json", "csv")}

    def emit(sqlstate):
        code, _ = database.sql("DO $$ BEGIN RAISE EXCEPTION USING "
                               f"ERRCODE='{sqlstate}', MESSAGE='rotation fixture', DETAIL=E'first\\nsecond é'; END $$",
                               check=False)
        if code == 0:
            raise RuntimeError("The controlled PostgreSQL error did not fire")

    def rotated(before):
        # PostgreSQL formats this fixture's filenames to seconds.
        time.sleep(1.1)
        if scalar("SELECT pg_rotate_logfile()") != "t":
            raise RuntimeError("PostgreSQL declined the log rotation")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            after = files()
            if all(after[fmt] and before[fmt] != after[fmt] for fmt in before):
                return after
            time.sleep(0.1)
        raise RuntimeError("PostgreSQL did not publish the next log segment")

    cluster = scalar("SELECT system_identifier FROM pg_control_system()")
    epoch = scalar("SELECT to_char(pg_postmaster_start_time() AT TIME ZONE 'UTC', "
                   """'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')""")
    source = {"epoch": epoch, "resource": {"engine": "postgres", "kind": "instance",
              "namespace": {"id": cluster, "qualifiers": {}},
              "native": {"id": database.hostname, "qualifiers": {}}}}
    (directory / "source.json").write_text(json.dumps(source), encoding="utf-8")
    data_dir = scalar("SHOW data_directory")
    # The log of the start can hold a connection that the server refused because it wasn't ready.
    first = rotated(files())
    emit("53200")
    second = rotated(first)
    emit("40001")

    # The fixture role can read its own files. Wait for the logger to flush the second record before copying.
    deadline = time.monotonic() + 15
    for fmt, name in second.items():
        while time.monotonic() < deadline:
            if "40001" in scalar(f"SELECT pg_read_file('{name}')"):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(f"The {fmt} logger did not flush the second test event")
        for label, path in (("first", first[fmt]), ("second", name)):
            database.commands.run(["docker", "cp", f"{database.name}:{Path(data_dir) / path}",
                                   str(directory / f"{label}.{fmt}")])
