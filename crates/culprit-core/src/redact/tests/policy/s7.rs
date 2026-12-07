//! Rule S7 failing-first corpus: cut clauses at paren depth 0 and external relation functions at any depth.

use super::{all_engines, assert_sql_clean, grammar_of};
use crate::redact::redact_sql_for_grammar;

#[test]
fn s7_cut_clauses_and_external_relation_functions() {
    // SQL Server OPTION (...) and external functions.
    let mssql = crate::engine_ids::MSSQL;
    assert_eq!(
        assert_sql_clean(
            &mssql,
            "SELECT * FROM t OPTION (MAXDOP 4, FAST 4242, USE HINT('secret'))",
            &["MAXDOP", "4242", "secret"]
        ),
        "SELECT * FROM t …"
    );
    // Round 38 #8: OPTION(...) never keeps numbers on any engine or after *, CALL, EXEC, (1), or across `;`.
    for engine in all_engines() {
        for sql in [
            "SELECT * OPTION(FAST 4242)",
            "CALL option(fast 4242)",
            "EXEC option(maxdop 4242)",
            "SELECT (1) option(fast 4242)",
            "SELECT * FROM t OPTION (MAXDOP 1; SELECT fast 54321",
        ] {
            assert_sql_clean(&engine, sql, &["4242", "54321"]);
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
    let ch = crate::engine_ids::CLICKHOUSE;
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
    for engine in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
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
}
