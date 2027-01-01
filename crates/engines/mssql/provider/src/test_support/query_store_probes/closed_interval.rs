//! One owned-only native interval wait. No source reader configures Query Store or polls for retention.
use super::*;
use crate::{
    read::{integer, signed_integer, text},
    value::Rec,
};
use culprit_model::{ObservationBounds, TelemetryInterval};
#[cfg(feature = "native-test-support")]
use futures_util::FutureExt;
use std::time::Duration;
const MAX_INTERVAL_WAIT_MS: u64 = 60_000;
/// How much of an interval the preparation needs, from its first statement to the second run of the procedure. It takes
/// about a second, and a slow server gets more.
const PREPARATION_MS: u64 = 20_000;
/// An interval of Query Store begins with a minute of the server's clock.
#[cfg(feature = "native-test-support")]
const LEFT_OF_THE_MINUTE_SQL: &str =
    "SELECT /* culprit */ 60000-DATEDIFF_BIG(millisecond,'19700101',SYSUTCDATETIME())%60000 AS remaining_ms";
/// Several tests share a server, and their plans don't fit into one read. So Query Store forgets them first.
/// Nobody knows any more what the flush at the end is for. It has been here since the first version of this test. The
/// flush further below has a reason of its own.
const CONFIGURE: &str = concat!(
    "ALTER DATABASE /* culprit */ CURRENT SET QUERY_STORE ",
    "(OPERATION_MODE=READ_WRITE, QUERY_CAPTURE_MODE=ALL, INTERVAL_LENGTH_MINUTES=1); ",
    "ALTER DATABASE /* culprit */ CURRENT SET QUERY_STORE CLEAR; ",
    "WAITFOR /* culprit */ DELAY '00:00:00.250'; ",
    "EXEC /* culprit */ sys.sp_query_store_flush_db"
);
fn window_sql() -> String {
    format!(
        concat!(
            "SELECT TOP(2) /* culprit */ ",
            "{}",
            ",i.runtime_stats_interval_id AS id,CONVERT(varchar(40),i.start_time,127) AS starts,CONVERT(varchar(40),i.end_time,127) AS ends,",
            "DATEDIFF_BIG(millisecond,SYSDATETIMEOFFSET(),i.end_time) AS remaining_ms ",
            "FROM sys.query_store_query q CROSS APPLY(SELECT TOP(1) i.* FROM sys.query_store_runtime_stats_interval i ",
            "WHERE EXISTS(SELECT 1 FROM sys.query_store_runtime_stats r JOIN sys.query_store_plan p ON p.plan_id=r.plan_id ",
            "WHERE p.query_id=q.query_id AND r.runtime_stats_interval_id=i.runtime_stats_interval_id) ORDER BY i.end_time DESC,i.runtime_stats_interval_id DESC)i ",
            "WHERE q.query_id=@P1 OPTION(MAXDOP 1)"
        ),
        crate::query_store::catalog_sql::QUERY_IDENTITY_COLUMNS
    )
}
#[cfg(feature = "native-test-support")]
const FLUSH_CAPTURE_SQL: &str = "EXEC /* culprit */ sys.sp_query_store_flush_db";
/// Query Store has only the number of a procedure. A login without VIEW DEFINITION never gets its name.
#[cfg(feature = "native-test-support")]
pub const RECORDED_PROCEDURE: &str = "dbo.culprit_owned_history";
/// Its statement runs before a flush and again after it: Query Store then holds its count in two parts, one on disk and
/// one in memory. Another flush after the interval has closed would combine them. The collector never asks for one.
#[cfg(feature = "native-test-support")]
const PROCEDURE_BODY: &str = "SELECT id FROM dbo.culprit_owned_compile_probe WHERE id=1";
/// Before SQL Server 2022 the rows have no group of copies. The name then means the empty one around them.
#[cfg(feature = "native-test-support")]
const TOTALS_SQL: &str = r#"SELECT /* culprit */ COUNT_BIG(*) AS native_rows,SUM(r.count_executions) AS executions,
 (SELECT COUNT_BIG(*) FROM (SELECT DISTINCT c.plan_id,c.execution_type,c.replica_group_id
  FROM (SELECT CAST(NULL AS bigint) AS replica_group_id) before_2022
  CROSS APPLY (SELECT plan_id,execution_type,replica_group_id FROM sys.query_store_runtime_stats
   WHERE runtime_stats_interval_id=@P1) c) d) AS counts,
 (SELECT ISNULL(SUM(w.total_query_wait_time_ms),0) FROM sys.query_store_wait_stats w
  WHERE w.runtime_stats_interval_id=@P1) AS wait_ms
FROM sys.query_store_runtime_stats r WHERE r.runtime_stats_interval_id=@P1 OPTION(MAXDOP 1)"#;

/// What Query Store itself adds up for the interval after its end.
#[cfg(feature = "native-test-support")]
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct IntervalTotals {
    pub native_rows: i64,
    pub counts: i64,
    pub executions: i64,
    pub wait_ms: i64,
}

/// If too little is left of this minute, the preparation begins in the next one. Otherwise the second run of the procedure
/// could come into another interval than the first, and no count would have two rows.
fn wait_for_room(remaining_ms: i64) -> Result<Duration> {
    match u64::try_from(remaining_ms) {
        Ok(left @ 1..PREPARATION_MS) => Ok(Duration::from_millis(left)),
        Ok(PREPARATION_MS..=MAX_INTERVAL_WAIT_MS) => Ok(Duration::ZERO),
        _ => Err(invalid_data()),
    }
}

struct Window {
    interval: TelemetryInterval,
    wait: Duration,
}
impl Window {
    fn decode(row: &Rec, original: &NativeQueryIdentity) -> Result<Self> {
        if decode::query_identity(row)? != *original {
            return Err(CollectionStop::SourceChanged.error());
        }
        let id = integer(row, "id")?;
        let interval = TelemetryInterval {
            native_id: id.to_string(),
            from: canonical_time(&text(row, "starts")?)?,
            until: canonical_time(&text(row, "ends")?)?,
        };
        let bounds = ObservationBounds::new(&interval.from, &interval.until).ok_or_else(invalid_data)?;
        let remaining = signed_integer(row, "remaining_ms")?;
        if id <= 0 || !bounds.has_positive_duration() || remaining > MAX_INTERVAL_WAIT_MS as i64 {
            return Err(invalid_data());
        }
        // A natively closed interval needs no wait. The actual source still enforces exact closed bounds later.
        let wait = Duration::from_millis(u64::try_from(remaining.max(0)).map_err(|_| invalid_data())?);
        Ok(Self { interval, wait })
    }
}

#[cfg(feature = "native-test-support")]
pub async fn seed_closed_interval(
    fixture: &OwnedSourceFixture,
    directory: &Path,
    cancellation: &CancellationToken,
) -> Result<(NativeQueryIdentity, TelemetryInterval, IntervalTotals)> {
    let mut reader = ReadSession::new(
        fixture.pool.clone(),
        CollectionBudget {
            max_queries: 8,
            // The flushes write Query Store to the disk of the test server.
            statement_timeout_ms: SETUP_STATEMENT_TIMEOUT_MS,
            // The wait for a minute with enough room, the other preparation, the end of the interval and what comes before
            // and after them.
            total_timeout_ms: PREPARATION_MS as u32 + SETUP_TOTAL_TIMEOUT_MS + MAX_INTERVAL_WAIT_MS as u32 + 30_000,
            ..Default::default()
        },
    );
    let started = Instant::now();
    let outcome = AssertUnwindSafe(async {
        until_cancelled(cancellation, async {
            reader.query(CONFIGURE, vec![], 1).await.map_err(ReadError::into_error)?;
            let rows = reader.query(LEFT_OF_THE_MINUTE_SQL, vec![], 1).await.map_err(ReadError::into_error)?;
            let [row] = rows.as_slice() else { return Err(invalid_data()) };
            tokio::time::sleep(wait_for_room(signed_integer(row, "remaining_ms")?)?).await;
            Ok(())
        })
        .await?;
        let originals =
            seed(fixture, directory, cancellation, 1, ProbePolicy::OwnedApplication, "query-history-owned-probe")
                .await?;
        if originals.len() != 1 {
            return Err(invalid_data());
        }
        let original = originals.into_values().next().ok_or_else(invalid_data)?;
        let rows = until_cancelled(cancellation, async {
            reader
                .query(
                    &window_sql(),
                    vec![Parameter::Integer(original.query_id.parse().map_err(|_| invalid_data())?)],
                    2,
                )
                .await
                .map_err(ReadError::into_error)
        })
        .await?;
        let [row] = rows.as_slice() else { return Err(invalid_data()) };
        let window = Window::decode(row, &original)?;
        let probe = |sql: String| OwnedApplicationProbe { pool: fixture.pool.clone(), sql };
        // The driver sends a statement with a list of parameters, also with an empty one. SQL Server creates no procedure
        // in such a call (error 156), but it does in a string that the call runs.
        let procedure = probe(format!("EXEC(N'CREATE OR ALTER PROCEDURE {RECORDED_PROCEDURE} AS {PROCEDURE_BODY}')"));
        let probe = probe(format!("EXEC {RECORDED_PROCEDURE}"));
        until_cancelled(cancellation, async {
            reader.application_probe(&procedure).await.map_err(ReadError::into_error)?;
            reader.application_probe(&probe).await.map_err(ReadError::into_error)?;
            reader.query(FLUSH_CAPTURE_SQL, vec![], 1).await.map_err(ReadError::into_error)?;
            reader.application_probe(&probe).await.map_err(ReadError::into_error)
        })
        .await?;
        until_cancelled(cancellation, async {
            tokio::time::sleep(window.wait).await;
            Ok(())
        })
        .await?;
        let interval = Parameter::Integer(window.interval.native_id.parse().map_err(|_| invalid_data())?);
        let rows = until_cancelled(cancellation, async {
            reader.query(TOTALS_SQL, vec![interval], 1).await.map_err(ReadError::into_error)
        })
        .await?;
        let [row] = rows.as_slice() else { return Err(invalid_data()) };
        let totals = IntervalTotals {
            native_rows: integer(row, "native_rows")?,
            counts: integer(row, "counts")?,
            executions: integer(row, "executions")?,
            wait_ms: integer(row, "wait_ms")?,
        };
        Ok((original, window.interval, totals))
    })
    .catch_unwind()
    .await;
    let shutdown = reader.close().await;
    let written = save_cost_receipt(
        directory,
        "query-history-closed-window",
        &json!({
            "queries":reader.queries(),"read_metrics":reader.source_metrics(),"client_elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
            "shutdown":shutdown_state(shutdown),"panicked":outcome.is_err(),"cancelled":cancellation.is_cancelled(),
            "error":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).map(|error|error.code),
            "error_detail":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).and_then(|error|error.detail),
            "maximum_wait_ms":MAX_INTERVAL_WAIT_MS,"maximum_client_waits":2,"outside_source_measurement":true,
            "setup":"owned-only one-minute Query Store configuration; one look at the server's clock and one cancellable wait if its minute is nearly over; existing one-row application seed; one exact native query-incarnation/interval lookup; one procedure, and its statement before and after a flush; one cancellable wait; the totals of the closed interval; no polling",
            "production_admission":"unqualified"
        }),
    );
    let result = match outcome {
        Ok(result) => result,
        Err(panic) => {
            let _ = written;
            std::panic::resume_unwind(panic)
        }
    };
    if shutdown != SourceShutdown::Quiescent {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    match result {
        Ok(value) => {
            written?;
            Ok(value)
        }
        Err(error) => {
            let _ = written;
            Err(error)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::test_support::replace;
    use crate::value::Val;
    #[test]
    fn the_preparation_waits_for_the_next_minute_if_too_little_is_left_of_this_one() {
        for (left, waits) in [(60_000, 0), (20_000, 0), (19_999, 19_999), (1, 1)] {
            assert_eq!(wait_for_room(left).unwrap(), Duration::from_millis(waits), "{left}");
        }
        for no_minute in [60_001, 0, -1] {
            assert!(wait_for_room(no_minute).is_err(), "{no_minute}");
        }
    }

    #[test]
    fn native_interval_wait_is_finite_exact_and_never_rebinds_a_recycled_query_number() {
        let runtime_summary = culprit_mssql_knowledge::query_store::reads::fixture::summary_row();
        let mut fields = runtime_summary.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
        fields.extend([
            ("id", Val::Int(17)),
            ("starts", Val::Text("2026-11-18T12:00:00.1234567Z".into())),
            ("ends", Val::Text("2026-11-18T12:01:00.1234567Z".into())),
            ("remaining_ms", Val::Int(59_999)),
        ]);
        let row = Rec::of(&fields);
        let original = decode::query_identity(&row).unwrap();
        let window = Window::decode(&row, &original).unwrap();
        assert_eq!(window.interval.native_id, "17");
        assert_eq!(window.wait, Duration::from_millis(59_999));
        assert_eq!(window.interval.until, "2026-11-18T12:01:00.123456700Z");
        assert_eq!(
            Window::decode(&replace(&row, &[("remaining_ms", Val::Int(-1))]), &original).unwrap().wait,
            Duration::ZERO
        );
        for changes in [
            vec![("remaining_ms", Val::Int(60_001))],
            vec![("remaining_ms", Val::Null)],
            vec![("ends", Val::Text("2026-11-18T12:00:00Z".into()))],
            vec![("query_initial_compile_at", Val::Text("2026-11-18T11:00:00Z".into()))],
        ] {
            assert!(Window::decode(&replace(&row, &changes), &original).is_err());
        }
        assert!(!window_sql().contains("DISTINCT"));
        assert!(window_sql().contains("EXISTS(SELECT 1 FROM sys.query_store_runtime_stats"));
        let tagged = crate::statement_origin::monitoring_batch(CONFIGURE);
        assert!(tagged.contains("INTERVAL_LENGTH_MINUTES=1"));
        assert!(tagged.contains("WAITFOR /* culprit */ DELAY '00:00:00.250'"));
        assert!(tagged.contains(crate::statement_origin::MONITORING_QUERY_MARKER));
    }
}
