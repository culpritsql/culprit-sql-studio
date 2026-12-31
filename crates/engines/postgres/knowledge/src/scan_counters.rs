//! Native operation counters retain the database scope and clocks of their own sources.
use crate::{family::iso_micros as iso, maintenance::ArchiveCounters, replication_errors::sync_errors_sql};
use culprit_model::{
    Counter, Result, UtcInstant,
    resources::{FileScope, OperationalCounter, OperationalCounterKind as Kind},
};
use culprit_protocol::{CollectionStop, NativeRow};

pub fn archive_query() -> String {
    format!(
        "SELECT archived_count, failed_count, {} AS stats_reset, {} AS last_archived_time, {} AS last_failed_time
            FROM ({}) archive",
        iso("stats_reset"),
        iso("last_archived_time"),
        iso("last_failed_time"),
        crate::maintenance::ARCHIVER_SQL,
    )
}
pub fn subscription_query(version: u32) -> Option<String> {
    (version >= 150_000).then(|| {
        format!(
            "SELECT sub.subname, st.apply_error_count::float8 AS apply_errors, {}::float8 AS sync_errors, {} AS since
 FROM pg_stat_subscription_stats st JOIN pg_subscription sub ON sub.oid = st.subid
 WHERE sub.subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())",
            sync_errors_sql(version, "st"),
            iso("st.stats_reset")
        )
    })
}
pub fn standby_conflicts_query() -> String {
    format!("SELECT (c.confl_tablespace + c.confl_lock + c.confl_snapshot + c.confl_bufferpin + c.confl_deadlock)::float8 AS count, {} AS since
 FROM pg_stat_database_conflicts c JOIN pg_stat_database d ON d.datid = c.datid
 WHERE c.datname = current_database() AND pg_is_in_recovery()", iso("d.stats_reset"))
}
pub fn checksum_query(version: u32) -> Option<String> {
    (version >= 120_000).then(|| {
        format!(
            "SELECT checksum_failures::text AS count, {} AS since, {} AS last_at
 FROM pg_stat_database
 WHERE datname = current_database() AND checksum_failures IS NOT NULL",
            iso("stats_reset"),
            iso("checksum_last_failure")
        )
    })
}

fn column<'a>(row: &'a impl NativeRow, alias: &str) -> Result<Option<&'a str>> {
    row.value(alias).ok_or_else(|| CollectionStop::InvalidPage.error())
}

fn timestamp(row: &impl NativeRow, alias: &str) -> Result<Option<UtcInstant>> {
    column(row, alias)?.map(UtcInstant::parse).transpose()
}

pub fn archive_row(row: &impl NativeRow) -> Result<ArchiveCounters> {
    Ok(ArchiveCounters {
        archived_count: column(row, "archived_count")?.map(Counter::parse).transpose()?,
        failed_count: column(row, "failed_count")?.map(Counter::parse).transpose()?,
        stats_reset: timestamp(row, "stats_reset")?,
        last_archived_time: timestamp(row, "last_archived_time")?,
        last_failed_time: timestamp(row, "last_failed_time")?,
    })
}

pub fn archive_failures(row: ArchiveCounters) -> Option<OperationalCounter> {
    Some(OperationalCounter {
        kind: Kind::ArchiveFailures,
        subject: "WAL archive (whole server)".into(),
        scope: FileScope::Server,
        count: row.failed_count?.get() as f64,
        since: row.stats_reset.map(Into::into),
        last_event_at: row.last_failed_time.map(Into::into),
        before: None,
    })
}

fn number(row: &impl NativeRow, alias: &str) -> Option<f64> {
    row.value(alias).flatten()?.trim().parse::<f64>().ok().filter(|value| value.is_finite())
}

fn database_counter(
    since: Option<&str>,
    kind: Kind,
    subject: &str,
    count: f64,
    last_event_at: Option<&str>,
) -> OperationalCounter {
    OperationalCounter {
        kind,
        subject: subject.into(),
        scope: FileScope::Database,
        count,
        since: since.map(str::to_owned),
        last_event_at: last_event_at.map(str::to_owned),
        before: None,
    }
}

pub fn subscription_failures(row: &impl NativeRow) -> impl Iterator<Item = OperationalCounter> {
    [(Kind::SubscriptionApplyErrors, "apply_errors"), (Kind::SubscriptionSyncErrors, "sync_errors")]
        .into_iter()
        .filter_map(|(kind, alias)| {
            Some(database_counter(
                row.value("since").flatten(),
                kind,
                row.value("subname").flatten().unwrap_or_default(),
                number(row, alias)?,
                None,
            ))
        })
}

pub fn standby_conflicts(row: &impl NativeRow, database: &str) -> Option<OperationalCounter> {
    Some(database_counter(row.value("since").flatten(), Kind::StandbyConflicts, database, number(row, "count")?, None))
}

pub fn checksum_failures(row: &impl NativeRow, database: &str) -> Result<OperationalCounter> {
    let count = column(row, "count")?
        .map(Counter::parse)
        .transpose()?
        .and_then(Counter::exact_count)
        .ok_or_else(|| CollectionStop::InvalidPage.error())?;
    Ok(database_counter(
        timestamp(row, "since")?.as_ref().map(UtcInstant::as_str),
        Kind::ChecksumFailures,
        database,
        count as f64,
        timestamp(row, "last_at")?.as_ref().map(UtcInstant::as_str),
    ))
}
