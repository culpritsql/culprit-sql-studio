//! Operational failures and allocation limits from the current database's catalogs and statistics.
use crate::read::QueryRead;
use crate::{read::query, rows::iso, sources};
use culprit_core::operations::{OperationalCounter, OperationalCounterKind as Kind};
use culprit_core::{Coverage, FileScope};
use culprit_postgres_knowledge::maintenance::FreezeAge;
use culprit_postgres_knowledge::scan::ScanOperations;

pub(super) async fn collect(client: &mut impl QueryRead, version: u32, database: &str) -> (ScanOperations, Coverage) {
    let mut coverage = Coverage::default();
    let mut operations = ScanOperations::default();
    if let Some(rows) = coverage.read_rows(
        &culprit_postgres_knowledge::PostgresRead::Freeze.source(),
        query(client, culprit_postgres_knowledge::maintenance::FREEZE_SQL).await,
    ) {
        operations.freeze_ages = rows.iter().filter_map(FreezeAge::decode).collect();
    }
    let archive = format!(
        "SELECT archived_count, failed_count, {} AS stats_reset, {} AS last_archived_time, {} AS last_failed_time
            FROM ({}) archive",
        iso("stats_reset"),
        iso("last_archived_time"),
        iso("last_failed_time"),
        culprit_postgres_knowledge::maintenance::ARCHIVER_SQL,
    );
    let archived = query(client, &archive)
        .await
        .and_then(|rows| rows.iter().map(archive_row).collect::<culprit_core::Result<Vec<_>>>());
    let archive_source = culprit_postgres_knowledge::PostgresRead::Archiver.source();
    if let Some(rows) = coverage.read_rows(&archive_source, archived) {
        for row in rows {
            if let Some(count) = row.failed_count {
                operations.counters.push(OperationalCounter {
                    kind: Kind::ArchiveFailures,
                    subject: "WAL archive (whole server)".into(),
                    scope: FileScope::Server,
                    count: count.get() as f64,
                    since: row.stats_reset.map(Into::into),
                    last_event_at: row.last_failed_time.map(Into::into),
                    before: None,
                });
            }
        }
    }
    if version >= 150_000 {
        let sql = format!("SELECT sub.subname, st.apply_error_count::float8 AS apply_errors, st.sync_error_count::float8 AS sync_errors, {} AS since
 FROM pg_stat_subscription_stats st JOIN pg_subscription sub ON sub.oid = st.subid
 WHERE sub.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())", iso("st.stats_reset"));
        if let Some(rows) = coverage.read_rows(&sources::SUBSCRIPTION_ERRORS, query(client, &sql).await) {
            for r in rows {
                for (kind, column) in
                    [(Kind::SubscriptionApplyErrors, "apply_errors"), (Kind::SubscriptionSyncErrors, "sync_errors")]
                {
                    if let Some(count) = r.number(column) {
                        operations.counters.push(OperationalCounter {
                            kind,
                            subject: r.string("subname"),
                            scope: FileScope::Database,
                            count,
                            since: r.text("since"),
                            last_event_at: None,
                            before: None,
                        });
                    }
                }
            }
        }
    } else {
        coverage.not_applicable(
            &sources::SUBSCRIPTION_ERRORS,
            culprit_core::message!("provider.postgres.coverage.subscription_errors"),
        );
    }
    let conflicts = format!("SELECT (c.confl_tablespace + c.confl_lock + c.confl_snapshot + c.confl_bufferpin + c.confl_deadlock)::float8 AS count, {} AS since
 FROM pg_stat_database_conflicts c JOIN pg_stat_database d ON d.datid = c.datid
 WHERE c.datname = current_database() AND pg_is_in_recovery()", iso("d.stats_reset"));
    if let Some(rows) = coverage.read_rows(&sources::STANDBY_CONFLICTS, query(client, &conflicts).await) {
        for r in rows {
            if let Some(count) = r.number("count") {
                operations.counters.push(OperationalCounter {
                    kind: Kind::StandbyConflicts,
                    subject: database.into(),
                    scope: FileScope::Database,
                    count,
                    since: r.text("since"),
                    last_event_at: None,
                    before: None,
                });
            }
        }
    }
    if version >= 120_000 {
        let checksum_sql = format!(
            "SELECT checksum_failures::float8 AS count, {} AS since, {} AS last_at
 FROM pg_stat_database
 WHERE datname = current_database() AND checksum_failures IS NOT NULL",
            iso("stats_reset"),
            iso("checksum_last_failure")
        );
        if let Ok(rows) = query(client, &checksum_sql).await {
            for r in rows {
                if let Some(count) = r.number("count").filter(|c| *c > 0.0) {
                    operations.counters.push(OperationalCounter {
                        kind: Kind::ChecksumFailures,
                        subject: database.into(),
                        scope: FileScope::Database,
                        count,
                        since: r.text("since"),
                        last_event_at: r.text("last_at"),
                        before: None,
                    });
                }
            }
        }
    }
    if version >= 100_000 {
        let result = query(client, &crate::native::sequences::query(None)).await.and_then(|rows| {
            rows.into_iter().map(crate::native::sequences::decode).collect::<culprit_core::Result<Vec<_>>>()
        });
        if let Some(rows) = coverage.read_rows(&sources::SEQUENCE_CAPACITY, result) {
            operations.sequences.extend(rows.into_iter().filter_map(crate::native::sequences::project));
        }
    } else {
        coverage.not_applicable(
            &sources::SEQUENCE_CAPACITY,
            culprit_core::message!("provider.postgres.coverage.sequences"),
        );
    }
    (operations, coverage)
}

fn archive_row(
    row: &crate::rows::Row,
) -> culprit_core::Result<culprit_postgres_knowledge::maintenance::ArchiveCounters> {
    use culprit_model::{Counter, UtcInstant};
    use culprit_pgwire_host::helpers::invalid;
    let value = |alias| row.value(alias).ok_or_else(invalid);
    let at = |alias| value(alias)?.map(UtcInstant::parse).transpose();
    Ok(culprit_postgres_knowledge::maintenance::ArchiveCounters {
        archived_count: value("archived_count")?.map(Counter::parse).transpose()?,
        failed_count: value("failed_count")?.map(Counter::parse).transpose()?,
        stats_reset: at("stats_reset")?,
        last_archived_time: at("last_archived_time")?,
        last_failed_time: at("last_failed_time")?,
    })
}
