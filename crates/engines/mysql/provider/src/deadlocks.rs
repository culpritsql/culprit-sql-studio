//! What blocked sessions wait for, and the latest deadlock InnoDB remembers (`SHOW ENGINE INNODB STATUS`, which needs
//! PROCESS). InnoDB prints the locked rows' contents too; Culprit keeps only tables, indexes and lock modes.

use std::collections::HashMap;

use culprit_model::{
    Coverage, GrammarProfile, MeasurementScope, Result, plan::deadlock::DeadlockReport,
    wait_resources::ObservedWaitResource, workload::StatementOrigin,
};
pub(crate) use culprit_mysql_knowledge::lock_capture::LATEST_INNODB_STATUS_SQL as LATEST_SQL;
use culprit_mysql_knowledge::lock_capture::{
    CONVERT_TZ_UTC_SQL, CUTOFF_SQL, LAST_STATEMENTS_SQLS, METADATA_INSTRUMENT_SQL, VERSION_SQL, cutoff_seconds,
    direct_blockers, metadata_instrument_off, needs_process_privilege, only_the_latest,
};
use mysql_async::Value;

use crate::native_plan::deadlocks::{local_time, parse_at};
use crate::rows::{query, query_one, query_with};
use crate::{connect::Flavor, native::locks};

pub(crate) struct BlockingEvidence {
    pub blockers: HashMap<String, String>,
    pub locks: Vec<locks::LiveLockWait>,
    pub resources: HashMap<String, Vec<ObservedWaitResource>>,
    pub notes: Vec<String>,
}

pub(crate) async fn blocking_evidence(conn: &mut impl crate::read::QueryRead, flavor: Flavor) -> BlockingEvidence {
    let mut coverage = Coverage::default();
    let mut rows = coverage.read(&crate::sources::LIVE_LOCKS, wait_pairs(conn, flavor).await).unwrap_or_default();
    rows.extend(
        coverage
            .read(
                &crate::sources::METADATA_LOCKS,
                query(conn, locks::METADATA_LOCK_WAITS_SQL).await.and_then(locks::decode),
            )
            .unwrap_or_default(),
    );
    if let Some(Some(instrument)) =
        coverage.read(&crate::sources::METADATA_LOCKS, query_one(conn, METADATA_INSTRUMENT_SQL).await)
        && instrument.text("enabled").as_deref() != Some("YES")
    {
        coverage.note("metadata_locks", metadata_instrument_off());
    }
    let pairs = rows.iter().map(|row| (row.session.to_string(), row.blocking.to_string())).collect::<Vec<_>>();
    let locks = rows.iter().map(locks::LockPair::lock_wait).collect();
    let mut resources: HashMap<String, Vec<ObservedWaitResource>> = HashMap::new();
    for row in rows {
        if let Some(resource) = row.identified_resource {
            let identified = resources.entry(row.session.to_string()).or_default();
            if !identified.contains(&resource) {
                identified.push(resource);
            }
        }
    }
    BlockingEvidence {
        blockers: direct_blockers(&pairs),
        locks,
        resources,
        notes: coverage.finish().2.into_iter().map(|n| format!("{}: {}", n.collector, n.message)).collect(),
    }
}

/// Every (waiting, blocking) pair with what the waiter asked for, from whichever lock views this server has.
async fn wait_pairs(conn: &mut impl crate::read::QueryRead, flavor: Flavor) -> Result<Vec<locks::LockPair>> {
    let version = query_one(conn, VERSION_SQL).await?.ok_or_else(crate::native::invalid)?;
    let version = crate::native::text(&version, "version")?;
    locks::decode(query(conn, locks::row_waits(flavor, &version).sql).await?)
}

pub(crate) async fn lock_waits(
    conn: &mut impl crate::read::QueryRead,
    flavor: Flavor,
) -> Result<Vec<locks::LiveLockWait>> {
    Ok(blocking_evidence(conn, flavor).await.locks)
}

/// The most recent statement of each sleeping connection (performance_schema keeps it after it finished). MariaDB
/// turns the current-statement consumer off by default; the per-thread history, when on, has it too.
pub(crate) async fn last_statements(
    conn: &mut impl crate::read::QueryRead,
    grammar: &GrammarProfile,
) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    for sql in LAST_STATEMENTS_SQLS {
        for r in query(conn, sql).await.unwrap_or_default() {
            if let (Some(id), Some(text)) = (
                r.text("id"),
                r.text("sql_text").filter(|t| !StatementOrigin::from_sql_for_grammar(t, grammar).0.is_culprit()),
            ) {
                out.entry(id).or_insert(text);
            }
        }
    }
    out
}

pub(crate) async fn recent(conn: &mut impl crate::read::QueryRead, since_hours: f64) -> Result<DeadlockReport> {
    let seconds = cutoff_seconds(since_hours)?;
    let mut report = DeadlockReport { source: "InnoDB status".into(), since_hours, ..Default::default() };
    let status = query_one(conn, LATEST_SQL)
        .await
        .ok()
        .flatten()
        .and_then(|row| row.text("Status").or_else(|| row.text("status")))
        .filter(|status| !status.trim().is_empty());
    let Some(status) = status else {
        report.note = Some(needs_process_privilege());
        return Ok(report);
    };
    report.scope = Some(MeasurementScope::Server);
    // InnoDB prints the time in the server's own (system) time zone; the server converts it to UTC, daylight saving
    // included. When it can't, the deadlock stays undated: never guessed, and never counted in a window.
    let at = match local_time(&status) {
        Some(local) => query_with(conn, CONVERT_TZ_UTC_SQL, vec![Value::from(local)])
            .await
            .ok()
            .and_then(|rows| rows.first().and_then(|r| r.text("at"))),
        None => None,
    };
    // RFC 3339 UTC times compare as text.
    let cutoff = conn
        .read(CUTOFF_SQL, vec![Value::Int(seconds)], 1)
        .await
        .ok()
        .and_then(|mut rows| rows.pop())
        .and_then(|r| r.text("cutoff"));
    let mut found = parse_at(&status, at);
    found.retain(|d| match (d.at.as_deref(), cutoff.as_deref()) {
        (Some(at), Some(cutoff)) => at >= cutoff,
        _ => true,
    });
    let undated = found.iter().any(|d| d.at.is_none());
    report.deadlocks = found;
    report.note = Some(only_the_latest(undated));
    report.recent_only = true;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::Rec;

    #[tokio::test]
    async fn failed_or_missing_native_status_has_no_measurement_scope_or_followup_read() {
        use crate::read::test_support::Read;
        for reply in [
            Err(culprit_model::Error::invalid("native status is unavailable")),
            Ok(vec![]),
            Ok(vec![Rec::from_values(vec![("Status", Value::NULL)])]),
            Ok(vec![Rec::from_values(vec![("Status", Value::from(" "))])]),
        ] {
            let mut io = Read::with(vec![reply]);
            let report = recent(&mut io, 24.0).await.unwrap();
            assert_eq!(report.scope, None);
            assert!(report.deadlocks.is_empty());
            assert!(report.note.is_some());
            assert_eq!(io.queries.len(), 1);
            assert_eq!(io.closed, 0, "the caller retains lifecycle ownership");
        }
    }

    #[tokio::test]
    async fn successful_native_status_keeps_server_scope_even_without_a_retained_graph() {
        use crate::read::test_support::Read;
        let mut io = Read::with(vec![
            Ok(vec![Rec::from_values(vec![("Status", Value::from("INNODB MONITOR OUTPUT"))])]),
            Ok(vec![]),
        ]);
        let report = recent(&mut io, 24.0).await.unwrap();
        assert_eq!(report.scope, Some(MeasurementScope::Server));
        assert!(!report.has_database_scope());
        assert!(report.deadlocks.is_empty());
        assert!(report.recent_only);
        assert_eq!(io.queries.len(), 2);
        assert_eq!(io.closed, 0);
    }

    #[tokio::test]
    async fn non_finite_or_negative_deadlock_window_is_rejected() {
        use crate::read::test_support::Read;
        for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            let mut io = Read::with(vec![]);
            assert!(recent(&mut io, invalid).await.is_err());
            assert!(io.queries.is_empty());
        }
    }
}
