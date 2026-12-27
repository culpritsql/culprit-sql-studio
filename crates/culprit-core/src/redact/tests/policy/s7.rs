//! Rule S7 failing-first corpus: cut clauses at paren depth 0 and external relation functions at any depth.

use super::{all_engines, assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

#[test]
fn s7_cut_clauses_and_external_relation_functions() {
    // SQL Server shows the hints that it documents, with their small numbers. Any other text or number stays hidden.
    let mssql = culprit_portable_roster::engine_ids::MSSQL;
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM t OPTION (MAXDOP 4, FAST 4242, USE HINT('secret'))", &["secret"]),
        "SELECT * FROM t OPTION (MAXDOP 4, FAST 4242, USE HINT('?'))"
    );
    // Round 38 #8: OPTION(...) never keeps numbers on any engine or after *, CALL, EXEC, (1), or across `;`. On SQL
    // Server this holds for a number that is too long for a hint.
    for engine in all_engines() {
        let number = if engine == mssql { "98765" } else { "4242" };
        for sql in [
            format!("SELECT * OPTION(FAST {number})"),
            format!("CALL option(fast {number})"),
            format!("EXEC option(maxdop {number})"),
            format!("SELECT (1) option(fast {number})"),
            "SELECT * FROM t OPTION (MAXDOP 1; SELECT fast 54321".into(),
        ] {
            assert_sql_clean(&engine, &sql, &[number, "54321"]);
        }
        // Function call `format(...)` and qualified `.settings`/`.options` must NOT false-cut!
        assert_eq!(
            redact_sql_for_grammar(
                "SELECT format(created_at, 'yyyy-MM-dd'), t.settings, t.options FROM t",
                grammar_of(&engine)
            ),
            "SELECT format(created_at, '?'), t.settings, t.options FROM t",
            "{engine:?}"
        );
    }

    for fn_call in [
        "SELECT * FROM OPENQUERY(prod_finance_srv, 'SELECT 1')",
        "SELECT * FROM (SELECT * FROM OPENROWSET('SQLNCLI', 'Server=prod', 'SELECT 1')) q",
        "SELECT * FROM OPENDATASOURCE('MSOLEDBSQL', 'Data Source=prod').db.dbo.t",
        "SELECT * FROM OPENXML(@doc, '/root/secret')",
    ] {
        assert_sql_clean(&mssql, fn_call, &["prod_finance_srv", "prod", "SQLNCLI", "MSOLEDBSQL", "secret"]);
    }

    // ClickHouse SETTINGS, FORMAT, ON CLUSTER, ENGINE, and external table functions.
    let ch = culprit_portable_roster::engine_ids::CLICKHOUSE;
    assert_eq!(
        assert_sql_clean(
            &ch,
            "SELECT * FROM t SETTINGS max_threads = 8, custom_secret = 'x'",
            &["max_threads", "custom_secret"]
        ),
        "SELECT * FROM t …"
    );
    assert_eq!(
        assert_sql_clean(&ch, "INSERT INTO t FORMAT TabSeparated\nSECRET_ROW", &["TabSeparated", "SECRET_ROW"]),
        "INSERT INTO t …"
    );
    assert_eq!(
        assert_sql_clean(
            &ch,
            "CREATE TABLE t ON CLUSTER prod_eu_01 (id Int64) ENGINE = Distributed(prod_cl, secret_db, orders)",
            &["prod_eu_01", "prod_cl", "secret_db"],
        ),
        "CREATE TABLE t …"
    );
    for fn_call in [
        "SELECT * FROM remote(prod_cluster, secret_db, orders)",
        "SELECT * FROM remoteSecure(prod_cluster, secret_db, orders)",
        "SELECT * FROM cluster(prod_eu_west, secret_db.orders)",
        "SELECT * FROM clusterAllReplicas(prod_eu_west, secret_db.orders)",
        "SELECT * FROM s3(prod_named_creds, format = 'Parquet')",
        "SELECT * FROM s3Cluster(prod_cl, prod_named_creds)",
        "SELECT * FROM url(prod_ep)",
        "SELECT * FROM file(prod_file)",
        "SELECT * FROM mysql(prod_mysql_conn)",
        "SELECT * FROM postgresql(prod_pg_conn)",
        "SELECT * FROM mongodb(prod_mongo_conn)",
        "SELECT * FROM redis(prod_redis_conn)",
        "SELECT * FROM sqlite(prod_sqlite_file)",
        "SELECT * FROM odbc(prod_odbc_dsn)",
        "SELECT * FROM jdbc(prod_jdbc_dsn)",
        "SELECT * FROM hdfs(prod_hdfs_uri)",
        "SELECT * FROM gcs(prod_gcs_bucket)",
        "SELECT * FROM azureBlobStorage(prod_az_conn)",
        "SELECT * FROM kafka(prod_kafka_broker)",
        "SELECT * FROM executable(prod_script)",
        "SELECT * FROM dictionary(prod_dict)",
        "SELECT * FROM deltaLake(prod_delta)",
        "SELECT * FROM iceberg(prod_iceberg)",
        "SELECT * FROM hudi(prod_hudi)",
    ] {
        assert_sql_clean(&ch, fn_call, &["prod_", "secret_db"]);
    }

    // PostgreSQL & YugabyteDB dblink*, OWNER TO, AUTHORIZATION, TABLESPACE, OPTIONS (.
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT * FROM dblink(prod_billing_srv, 'SELECT 1')", &["prod_billing_srv"]),
            "SELECT * FROM …",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, "SELECT * FROM (SELECT * FROM dblink_connect(prod_srv)) s", &["prod_srv"]),
            "SELECT * FROM (SELECT * FROM …",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, "ALTER TABLE t OWNER TO alice_admin", &["alice_admin"]),
            "ALTER TABLE t …",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, "ALTER TABLE t SET TABLESPACE prod_nvme", &["prod_nvme"]),
            "ALTER TABLE t SET …",
            "{engine:?}"
        );
    }

    // R42a-C2: ClickHouse inline raw payloads must withhold to EOF even when another cut clause precedes FORMAT
    // or when INSERT follows a WITH CTE.
    for ch_insert in [
        "INSERT INTO events SETTINGS async_insert = 1 FORMAT CSV\nrow1; SELECT leaked_col FROM leaked_tbl",
        "INSERT INTO events ON CLUSTER prod_cl FORMAT CSV\nrow1; SELECT leaked_col FROM leaked_tbl",
        "WITH c AS (SELECT 1) INSERT INTO events SETTINGS async_insert = 1 FORMAT CSV\nrow1; SELECT leaked_col FROM leaked_tbl",
        "WITH c AS (SELECT 1) INSERT INTO events FORMAT CSV\nrow1; SELECT leaked_col FROM leaked_tbl",
        "INSERT INTO FUNCTION s3(prod_secret) FORMAT CSV\nrow1; SELECT leaked_col FROM leaked_tbl",
    ] {
        assert_sql_clean(
            &ch,
            ch_insert,
            &["async_insert", "prod_cl", "prod_secret", "CSV", "row1", "leaked_col", "leaked_tbl"],
        );
    }

    // R42a-C4: SQL Server WITH (DATA_SOURCE / CREDENTIAL / FILE_FORMAT / PASSWORD = ...) cuts inside parens too.
    for (sql, forbidden) in [
        ("CREATE TABLE dbo.ext (id INT) WITH (DATA_SOURCE = prod_secret_datasource)", "prod_secret_datasource"),
        ("CREATE TABLE dbo.ext (id INT) WITH (CREDENTIAL = prod_secret_cred)", "prod_secret_cred"),
        ("CREATE TABLE dbo.ext (id INT) WITH (FILE_FORMAT = prod_secret_fmt)", "prod_secret_fmt"),
        ("CREATE TABLE dbo.ext (id INT) WITH (PASSWORD = prod_secret_pw)", "prod_secret_pw"),
    ] {
        assert_sql_clean(&mssql, sql, &[forbidden]);
    }
    // Qualified `.data_source` / `.credential` column access must still NOT cut.
    assert_eq!(
        redact_sql_for_grammar("SELECT t.data_source, t.credential FROM t", grammar_of(&mssql)),
        "SELECT t.data_source, t.credential FROM t"
    );

    // R42a-M2: MySQL ENGINE / SERVER cut clauses and ClickHouse external table-function variants.
    let mysql = culprit_portable_roster::engine_ids::MYSQL;
    assert_eq!(
        assert_sql_clean(
            &mysql,
            "CREATE TABLE t (id INT) ENGINE = FEDERATED CONNECTION = 'mysql://u:p@h/d'",
            &["FEDERATED", "mysql", "u:p"],
        ),
        "CREATE TABLE t (id INT) …"
    );
    assert_eq!(
        assert_sql_clean(&mysql, "CREATE TABLE t (id INT) SERVER = prod_federated_srv", &["prod_federated_srv"]),
        "CREATE TABLE t (id INT) …"
    );
    for ch_variant in [
        "SELECT * FROM icebergS3(prod_secret_collection)",
        "SELECT * FROM icebergAzure(prod_secret_collection)",
        "SELECT * FROM icebergLocal(prod_secret_collection)",
        "SELECT * FROM deltaLakeS3(prod_secret_collection)",
        "SELECT * FROM deltaLakeAzure(prod_secret_collection)",
        "SELECT * FROM deltaLakeLocal(prod_secret_collection)",
        "SELECT * FROM hudiS3(prod_secret_collection)",
    ] {
        assert_sql_clean(&ch, ch_variant, &["prod_secret_collection"]);
    }
}
