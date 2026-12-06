//! Driver execution for PostgreSQL pressure signals and live wait sampling; SQL and scoring live in Knowledge.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::probe::Probe;
use crate::read::{QueryRead, query, query_one};
use crate::sources;
use culprit_model::{Coverage, Result, t, waits::WaitSample};
use culprit_postgres_knowledge::{
    connection_outcomes::DatabaseOutcomes,
    scan::pressure::{self as knowledge, ScanPressure as Pressure},
};

/// The pressure counters, each source read through `Coverage::read` (`crate::sources`).
pub async fn collect(
    client: &mut impl QueryRead,
    probe: &Probe,
    target: culprit_model::DatabaseIdentity,
) -> (Pressure, Coverage) {
    let mut p = Pressure::default();
    let mut coverage = Coverage::default();
    // One existing database-counter statement also retains session outcomes. A database reset belongs to this
    // point; it is never replaced by a shared writer/archiver reset or published as table/index counter authority.
    let from = std::time::SystemTime::now();
    let acquired = crate::native::sessions::acquire(client, target.clone()).await;
    match acquired {
        Ok(read) => {
            coverage.completed(&sources::DATABASE_STATS, read.observation.as_slice().len());
            coverage.completed(&sources::SESSIONS, read.observation.as_slice().len());
            knowledge::database_signals(&read, &mut p);
            p.base.signals.extend(knowledge::session_signals(&read));
            p.native.connection_outcomes = Some(read);
        }
        Err(error) => {
            coverage.source_failed(&sources::DATABASE_STATS, &error);
            coverage.source_failed(&sources::SESSIONS, &error);
            if let Ok(context) = culprit_protocol::ObservationReadContext::collector(from, std::time::SystemTime::now())
            {
                p.native.connection_outcomes = Some(DatabaseOutcomes {
                    target: target.into(),
                    context,
                    source: culprit_model::StateSourceCoverage::unavailable(
                        crate::native::sessions::SOURCE.into(),
                        error.code,
                        error.detail.as_ref().map(|_| culprit_protocol::CollectionStop::from_error(&error)),
                    ),
                    observation: None,
                });
            }
        }
    }
    let checkpoints = query_one(client, culprit_postgres_knowledge::maintenance::checkpoints_sql(probe.version_num))
        .await
        .and_then(|row| row.as_ref().map(knowledge::checkpoint_counts).transpose());
    if let Some(Some(counts)) =
        coverage.read(&culprit_postgres_knowledge::PostgresRead::Checkpoints.source(), checkpoints)
    {
        knowledge::push_checkpoint_signals(&counts, &mut p);
    }
    if let Some(sql) = culprit_postgres_knowledge::maintenance::wal_sql(probe.version_num)
        && let Ok(Some(r)) = query_one(client, sql).await
    {
        knowledge::push_wal_buffers_full_signal(&r, &mut p);
    }
    if let Ok(Some(r)) = query_one(client, knowledge::CONNECTIONS_SQL).await {
        knowledge::push_connections_signal(&r, &mut p);
    }
    let retention = cleanup_holders(client, probe, &mut coverage).await;
    knowledge::project_cleanup(&mut p, retention);
    (p, coverage)
}

async fn cleanup_holders(
    client: &mut impl QueryRead,
    probe: &Probe,
    coverage: &mut Coverage,
) -> culprit_postgres_knowledge::retention::RetentionSnapshot {
    use culprit_model::SourceState;
    use culprit_postgres_knowledge::retention::read::{self as cleanup, Kind};
    use culprit_postgres_knowledge::retention::{MAX_RETENTION_HOLDERS, RetentionSnapshot, RetentionSourceCoverage};
    use culprit_protocol::CollectionStop;
    let mut holders = vec![];
    let mut native_sources = vec![];
    for (kind, source) in [
        (Kind::Session, &sources::OPEN_TRANSACTIONS),
        (Kind::Slot, &sources::CLEANUP_SLOTS),
        (Kind::Prepared, &sources::CLEANUP_PREPARED),
    ] {
        let remaining = MAX_RETENTION_HOLDERS.saturating_sub(holders.len());
        let result = if !probe.privileged {
            Err(culprit_model::Error::new(
                culprit_model::ErrorCode::PermissionDenied,
                t!("provider.postgres.capability.waits.hidden"),
            ))
        } else if remaining == 0 {
            Err(CollectionStop::RowLimit.error())
        } else {
            let session = &mut *client;
            cleanup::acquire(kind, probe.version_num, remaining, |sql, limit| async move {
                session.query(&sql, limit).await
            })
            .await
        };
        let state = if let Some(reading) = coverage.read(source, result) {
            let state = knowledge::cleanup_coverage(coverage, source, kind.source(), probe.standby, &reading);
            holders.extend(reading.holders);
            state
        } else {
            SourceState::Unavailable
        };
        native_sources.push(RetentionSourceCoverage { source: kind.source().into(), state });
    }
    RetentionSnapshot { coverage: cleanup::coverage(probe.standby), holders, sources: native_sources }
}

/// Sessions sampled every second for `seconds`: each observation of a busy session counts as one second of its time.
pub async fn sample(client: &mut impl QueryRead, seconds: u32) -> Result<WaitSample> {
    let started = Instant::now();
    let taken_at =
        query_one(client, &knowledge::sample_now_sql()).await?.and_then(|r| r.text("now")).unwrap_or_default();
    let commits = |r: Option<crate::rows::Row>| r.and_then(|r| r.number("commits"));
    let before = commits(query_one(client, knowledge::SAMPLE_COMMITS_SQL).await?);
    let mut observed: BTreeMap<(String, String), f64> = BTreeMap::new();
    let mut samples = 0.0;
    let mut busy = 0.0;
    // N seconds need N + 1 samples, one at each end.
    let ticks = seconds.max(1) + 1;
    for tick in 0..ticks {
        let rows = query(client, knowledge::SAMPLE_WAITS_SQL).await?;
        samples += 1.0;
        for r in rows {
            let n = r.number("n").unwrap_or(0.0);
            busy += n;
            let key = (r.text("type").unwrap_or_default(), r.text("event").unwrap_or_else(|| "Running".into()));
            *observed.entry(key).or_default() += n;
        }
        if tick + 1 < ticks {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    let after = commits(query_one(client, knowledge::SAMPLE_COMMITS_SQL).await?);
    let elapsed = started.elapsed().as_secs_f64().max(1.0);
    Ok(knowledge::assemble_wait_sample(taken_at, seconds, elapsed, before, after, &observed, samples, busy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::waits::SignalScope;

    #[test]
    fn database_counter_period_does_not_become_a_global_or_index_counter_epoch() {
        let mut values = crate::native::sessions::tests::values();
        values["stats_reset"] = serde_json::Value::Null;
        let read = crate::native::sessions::tests::snapshot(values);
        let mut pressure = Pressure::default();
        knowledge::database_signals(&read, &mut pressure);
        assert!(pressure.base.uptime_hours.is_none());
        assert!(pressure.base.signals.iter().all(|signal| signal.scope == SignalScope::Cumulative));
        assert!(pressure.base.signal(&culprit_model::MetricKey::from_static("commits")).is_none());
        assert_eq!(
            pressure
                .base
                .signal(&culprit_model::MetricKey::from_static(culprit_model::resources::signal_id::TEMP_BYTES))
                .unwrap()
                .value,
            512.0
        );
        assert_eq!(
            pressure
                .base
                .signal(&culprit_model::MetricKey::from_static(culprit_model::resources::signal_id::CACHE_HIT))
                .unwrap()
                .value,
            100.0
        );
        assert_eq!(
            pressure.base.signal(&culprit_model::MetricKey::from_static("deadlocks")).unwrap().value,
            0.0,
            "actual measured zero remains a fact"
        );
        let read = crate::native::sessions::tests::snapshot(crate::native::sessions::tests::values());
        let mut pressure = Pressure::default();
        knowledge::database_signals(&read, &mut pressure);
        assert!(pressure.base.uptime_hours.is_none(), "the source period is not an index/shared counter lifetime");
        assert_eq!(
            pressure.base.signal(&culprit_model::MetricKey::from_static("commits")).unwrap().value,
            10.0 / 86400.0
        );
    }

    #[test]
    fn unavailable_database_counters_are_omitted_not_healthy_zeros() {
        let mut values = crate::native::sessions::tests::values();
        for key in ["blks_hit", "blks_read", "temp_bytes", "deadlocks", "xact_commit", "xact_rollback"] {
            values[key] = serde_json::Value::Null;
        }
        let read = crate::native::sessions::tests::snapshot(values);
        let mut pressure = Pressure::default();
        knowledge::database_signals(&read, &mut pressure);
        assert!(pressure.base.signals.is_empty());
        assert!(pressure.base.uptime_hours.is_none());
        assert!(
            !read.observation.unwrap().counters.counters.is_empty(),
            "independent native session measurements survive"
        );
    }

    #[test]
    fn recovery_coverage_retains_native_rows_and_explains_the_missing_cluster_boundary() {
        use culprit_model::SourceState;
        use culprit_postgres_knowledge::retention::*;
        let row = crate::rows::Row::from_fields([
            ("native_source".into(), Some("pg_stat_activity".into())),
            (
                "native_values".into(),
                Some(
                    serde_json::json!({
                        "native_id":"42","name":"42","observed_at":"2026-11-13T08:00:00.000001Z",
                        "native_scope":"database","database_oid":"16384","backend_start":"2026-11-13T06:00:00.000001Z",
                        "data_xmin":"100","data_xmin_age":"5000000","seconds":"7200"
                    })
                    .to_string(),
                ),
            ),
        ]);
        let reading = culprit_postgres_knowledge::retention::read::Reading {
            holders: vec![culprit_postgres_knowledge::retention::read::decode(&row).unwrap()],
            truncated: false,
        };
        let mut coverage = Coverage::default();
        let state =
            knowledge::cleanup_coverage(&mut coverage, &sources::OPEN_TRANSACTIONS, "pg_stat_activity", true, &reading);
        assert_eq!(state, SourceState::Partial);
        let outcome =
            coverage.outcomes().into_iter().find(|source| source.source == sources::OPEN_TRANSACTIONS.name).unwrap();
        assert!(outcome.reason.as_ref().and_then(culprit_model::LocalizedText::source).is_some());
        assert!(outcome.reason_text().unwrap().contains("complete cleanup boundary is unknown"));
        let mut pressure = Pressure::default();
        knowledge::project_cleanup(
            &mut pressure,
            RetentionSnapshot {
                coverage: RetentionCoverage {
                    native_sources: vec!["pg_stat_activity".into()],
                    qualified_horizons: vec![],
                },
                holders: reading.holders,
                sources: vec![RetentionSourceCoverage { source: "pg_stat_activity".into(), state }],
            },
        );
        assert_eq!(pressure.native.retention.as_ref().unwrap().holders.len(), 1);
        assert!(!pressure.native.retention.as_ref().unwrap().is_horizon_complete(CleanupHorizon::Data));
        assert!(pressure.base.signals.is_empty());
    }
}
