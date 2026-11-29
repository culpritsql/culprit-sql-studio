"""An owned publisher and subscriber in different databases of the disposable PostgreSQL server."""
import json
import time


def seed_subscription_failure(database):
    database.sql(f"CREATE ROLE smoke_reader LOGIN PASSWORD '{database.limited_password}'")
    database.sql("REVOKE EXECUTE ON FUNCTION pg_catalog.pg_control_system() FROM PUBLIC")
    database.sql("CREATE DATABASE publisher", database="postgres")
    database.sql("CREATE TABLE replicated_orders (id integer PRIMARY KEY); "
                 "CREATE PUBLICATION orders_pub FOR TABLE replicated_orders", database="publisher")
    # A subscription cannot wait for its own slot creation on the same PostgreSQL instance.
    database.sql("SELECT * FROM pg_create_logical_replication_slot('orders_slot','pgoutput')", database="publisher")
    database.sql("CREATE TABLE replicated_orders (id integer PRIMARY KEY); INSERT INTO replicated_orders VALUES (7)")
    database.sql("CREATE SUBSCRIPTION orders_sub CONNECTION 'host=/var/run/postgresql dbname=publisher user=postgres' "
                 "PUBLICATION orders_pub WITH (slot_name=orders_slot, create_slot=false, enabled=false, copy_data=false)")
    database.sql("SELECT pg_stat_reset_subscription_stats(oid) FROM pg_subscription WHERE subname='orders_sub'")
    prepare_initial_copy(database)
    database.sql("ALTER SUBSCRIPTION orders_sub ENABLE")
    database.sql("INSERT INTO replicated_orders VALUES (7)", database="publisher")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        _, output = database.sql("SELECT row_to_json(s) FROM pg_stat_subscription_stats s WHERE subname='orders_sub'",
                                 tuples=True)
        counters = json.loads(output.strip())
        if counters["apply_error_count"] > 0 and counters["confl_insert_exists"] > 0:
            database.sql("ALTER SUBSCRIPTION orders_sub DISABLE")
            return
        time.sleep(0.2)
    raise RuntimeError("The subscriber did not record the duplicate primary key")

def prepare_initial_copy(database):
    """An existing target row conflicts with the initial table copy while streaming apply stays idle."""
    database.sql("CREATE TABLE copied_orders (id integer PRIMARY KEY); INSERT INTO copied_orders VALUES (17); "
                 "CREATE PUBLICATION copy_pub FOR TABLE copied_orders", database="publisher")
    database.sql("SELECT * FROM pg_create_logical_replication_slot('copy_slot','pgoutput')", database="publisher")
    database.sql("CREATE TABLE copied_orders (id integer PRIMARY KEY); INSERT INTO copied_orders VALUES (17)")
    database.sql("CREATE SUBSCRIPTION copy_sub CONNECTION 'host=/var/run/postgresql dbname=publisher user=postgres' "
                 "PUBLICATION copy_pub WITH (slot_name=copy_slot, create_slot=false, enabled=false, copy_data=true)")
    database.sql("SELECT pg_stat_reset_subscription_stats(oid) FROM pg_subscription WHERE subname='copy_sub'")
