//! PostgreSQL pressure observations and paced sampling over the same bounded session.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::sources;
use crate::probe::Probe;
use crate::{
    connection_outcomes::DatabaseOutcomes,
    family::session::{own_name, unseen_sessions},
    scan::pressure::{self as knowledge, ScanPressure as Pressure},
};
use culprit_model::{Coverage, Result, SourceFailure, t, waits::WaitSample};
use culprit_protocol::text_query::{QueryRead, query, query_one};

/// The pressure counters, each source read through `Coverage::read` (`crate::scan_sources`).
pub async fn collect(
    client: &mut impl QueryRead,
    probe: &Probe,
    target: culprit_model::DatabaseIdentity,
) -> (Pressure, Coverage) {
    let mut p = Pressure::default();
    let mut coverage = Coverage::default();
    // One statement brings the totals of the database and those of its sessions. The tables show since when they count,
    // so the totals are added after these were read.
    let from = std::time::SystemTime::now();
    let acquired = crate::reads::native::sessions::acquire(client, target.clone()).await;
    match acquired {
        Ok(read) => {
            coverage.completed(&sources::DATABASE_STATS, read.observation.as_slice().len());
            coverage.completed(&sources::SESSIONS, read.observation.as_slice().len());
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
                        crate::reads::native::sessions::SOURCE.into(),
                        SourceFailure::of(&error, crate::family::rights::OPEN),
                        error.detail.as_ref().map(|_| culprit_protocol::CollectionStop::from_error(&error)),
                    ),
                    observation: None,
                });
            }
        }
    }
    let checkpoints = query_one(client, &crate::maintenance::checkpoints_sql(probe.version_num))
        .await
        .and_then(|row| row.as_ref().map(knowledge::checkpoint_counts).transpose());
    if let Some(Some(counts)) = coverage.read(&crate::PostgresRead::Checkpoints.source(), checkpoints) {
        knowledge::push_checkpoint_signals(&counts, &probe.now, &mut p);
    }
    if let Some(sql) = crate::maintenance::wal_sql(probe.version_num)
        // A view that the server doesn't have leaves nothing to record.
        && let Some(offered) = crate::probe::if_offered(query_one(client, &sql).await).transpose()
        && let Some(r) = coverage.read(&sources::WAL_BUFFERS, offered)
    {
        knowledge::push_wal_buffers_full_signal(&r, &probe.now, &mut p);
    }
    // A count without the sessions of others would look like room for more connections.
    let connections = match query_one(client, &knowledge::connections_sql()).await {
        Ok(Some(row)) if row.number("hidden").is_some_and(|hidden| hidden > 0.0) => Err(hidden_from_this_login()),
        read => read,
    };
    if let Some(Some(r)) = coverage.read(&sources::CONNECTIONS, connections) {
        knowledge::push_connections_signal(&r, &mut p);
    }
    let retention = cleanup_holders(client, probe, &mut coverage).await;
    knowledge::project_cleanup(&mut p, retention);
    (p, coverage)
}

pub fn hidden_from_this_login() -> culprit_model::Error {
    culprit_model::Error::new(
        culprit_model::ErrorCode::PermissionDenied,
        t!("provider.postgres.capability.waits.hidden"),
    )
}

async fn cleanup_holders(
    client: &mut impl QueryRead,
    probe: &Probe,
    coverage: &mut Coverage,
) -> crate::retention::RetentionSnapshot {
    use crate::retention::read::{self as cleanup, Kind};
    use crate::retention::{MAX_RETENTION_HOLDERS, RetentionSnapshot, RetentionSourceCoverage};
    use culprit_model::SourceState;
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
            Err(hidden_from_this_login())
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
pub async fn sample<F: std::future::Future<Output = ()>>(
    client: &mut impl QueryRead,
    seconds: u32,
    pause: impl Fn(Duration) -> F,
) -> Result<WaitSample> {
    let started = Instant::now();
    let taken_at =
        query_one(client, &knowledge::sample_now_sql()).await?.and_then(|r| r.text("now")).unwrap_or_default();
    let commits = |r: Option<culprit_protocol::text_query::Row>| r.and_then(|r| r.number("commits"));
    let before = commits(query_one(client, knowledge::SAMPLE_COMMITS_SQL).await?);
    let mut observed: BTreeMap<(String, String), f64> = BTreeMap::new();
    let mut samples = 0.0;
    let mut busy = 0.0;
    let mut hidden = 0;
    // N seconds need N + 1 samples, one at each end.
    let ticks = seconds.max(1) + 1;
    for tick in 0..ticks {
        let rows = query(client, &knowledge::sample_waits_sql()).await?;
        samples += 1.0;
        for r in rows {
            let n = r.number("n").unwrap_or(0.0);
            if r.flag("hidden") {
                hidden = hidden.max(n as u64);
                continue;
            }
            busy += n;
            let key = (r.text("type").unwrap_or_default(), r.text("event").unwrap_or_else(|| "Running".into()));
            *observed.entry(key).or_default() += n;
        }
        if tick + 1 < ticks {
            pause(Duration::from_secs(1)).await;
        }
    }
    let after = commits(query_one(client, knowledge::SAMPLE_COMMITS_SQL).await?);
    let elapsed = started.elapsed().as_secs_f64().max(1.0);
    let mut sample =
        knowledge::assemble_wait_sample(taken_at, seconds, elapsed, before, after, &observed, samples, busy);
    if hidden > 0 {
        // Nobody knows how many of them were busy, so the database wasn't idle either.
        sample.active_sessions = None;
        sample.notes = vec![unseen_sessions(&own_name(client, &culprit_postgres_portable::PROFILE).await?, hidden)];
    }
    Ok(sample)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{CountedFrom, CounterStart, MetricKey, UtcInstant, resources::signal_id};

    /// The totals of the fixture's database, which was reset a day before this read, with this start.
    fn recorded(change: impl Fn(&mut serde_json::Value), start: Option<(&str, CounterStart)>) -> Pressure {
        let mut values = crate::reads::native::sessions::tests::values();
        change(&mut values);
        let mut pressure = Pressure::default();
        pressure.native.connection_outcomes = Some(crate::reads::native::sessions::tests::snapshot(values));
        let start = start.map(|(at, proof)| CountedFrom { at: UtcInstant::parse(at).unwrap(), proof });
        pressure.record_database(start.as_ref());
        assert!(pressure.base.signals.iter().all(|total| total.counted_from == start));
        pressure
    }

    fn total(pressure: &Pressure, key: &'static str) -> Option<f64> {
        pressure.base.signal(&MetricKey::from_static(key)).map(|signal| signal.value)
    }

    #[test]
    fn a_total_of_the_database_names_its_start_and_has_a_rate_only_with_it() {
        const RESET: &str = "2020-01-01T00:00:00Z";
        let since_reset = recorded(|_| {}, Some((RESET, CounterStart::StatisticsReset)));
        assert_eq!(total(&since_reset, "commits"), Some(10.0 / 86_400.0));
        assert_eq!(total(&since_reset, signal_id::NEW_CONNECTIONS), Some(9_007_199_254_740_993u64 as f64 / 86_400.0));
        assert!(since_reset.native.connection_outcomes.unwrap().reset().is_some());

        // Somebody reset a single table a day ago. The database counts since it was set up, ten days before that.
        let set_up = recorded(|_| {}, Some(("2019-12-22T00:00:00Z", CounterStart::ServerSetUp)));
        assert_eq!(total(&set_up, "commits"), Some(10.0 / (11.0 * 86_400.0)));
        assert_eq!(set_up.native.connection_outcomes.unwrap().reset(), None, "nobody may divide by that reset");

        for unknown in
            [recorded(|_| {}, None), recorded(|values| values["stats_reset"] = serde_json::Value::Null, None)]
        {
            assert_eq!(total(&unknown, "commits"), None);
            assert_eq!(total(&unknown, signal_id::NEW_CONNECTIONS), None);
            assert_eq!(total(&unknown, signal_id::TEMP_BYTES), Some(512.0));
            assert_eq!(total(&unknown, signal_id::CACHE_HIT), Some(100.0));
            assert_eq!(total(&unknown, signal_id::SESSIONS_ABANDONED), Some(0.0));
            assert_eq!(total(&unknown, "deadlocks"), Some(0.0), "actual measured zero remains a fact");
            assert_eq!(unknown.native.connection_outcomes.unwrap().reset(), None);
        }
    }

    #[test]
    fn unavailable_database_counters_are_omitted_not_healthy_zeros() {
        let unread = recorded(
            |values| {
                for key in
                    ["blks_hit", "blks_read", "temp_bytes", "deadlocks", "xact_commit", "xact_rollback", "sessions"]
                {
                    values[key] = serde_json::Value::Null;
                }
            },
            None,
        );
        assert!(unread.base.signals.is_empty(), "{:?}", unread.base.signals);
        let read = unread.native.connection_outcomes.unwrap();
        assert!(!read.observation.unwrap().counters.counters.is_empty(), "the other session counters survive");
    }

    /// The settings checks need their own sources whole, so what they don't use must not be recorded there.
    #[tokio::test]
    async fn a_value_that_could_not_be_read_is_a_gap_of_its_own() {
        use culprit_model::coverage::{SourceState, source_outcome};
        use culprit_protocol::{CollectionStop, text_query::Row};
        let mut probe =
            crate::probe::decode_probe(&Row::from_fields([]), "db.invalid", crate::reads::fixture_owner()).probe;
        (probe.version_num, probe.privileged) = (140_000, false);
        let refused = || Err(CollectionStop::TimedOut.error());
        let target =
            culprit_model::DatabaseIdentity::server(culprit_postgres_portable::ID, "shop", "db.invalid", 1, None);
        let mut reader = culprit_protocol::text_query::scripted::Reader {
            replies: [refused(), Ok(vec![]), refused(), refused()].into(),
            ..Default::default()
        };
        let (_, coverage) = super::collect(&mut reader, &probe, target).await;
        assert!(reader.replies.is_empty());
        let outcomes = coverage.outcomes();
        for source in [&sources::WAL_BUFFERS, &sources::CONNECTIONS] {
            let unread = source_outcome(&outcomes, source.name).unwrap();
            assert_eq!(unread.state, SourceState::Unavailable, "{}", source.name);
            assert_eq!(unread.reason_text(), Some(CollectionStop::TimedOut.error().message.as_str()));
        }
        let needed = crate::analysis_policy::EVIDENCE_POLICY.settings_sources;
        assert!(needed.iter().all(|(source, _)| source_outcome(&outcomes, source).is_none()));
    }

    fn row(values: &[(&str, &str)]) -> culprit_protocol::text_query::Row {
        culprit_protocol::text_query::Row::from_fields(
            values.iter().map(|(name, value)| (name.to_string(), Some(value.to_string()))),
        )
    }

    /// "1 of 40 connections is used" hides that the other 39 are too, and that the next one is refused.
    #[tokio::test]
    async fn a_login_that_may_not_see_others_does_not_know_how_many_connections_are_used() {
        use culprit_model::coverage::{SourceState, source_outcome};
        let mut probe = crate::probe::decode_probe(&row(&[]), "db.invalid", crate::reads::fixture_owner()).probe;
        probe.version_num = 130_000;
        for (hidden, used, state) in [("38", None, SourceState::Unavailable), ("0", Some(5.0), SourceState::Collected)]
        {
            let target =
                culprit_model::DatabaseIdentity::server(culprit_postgres_portable::ID, "shop", "db.invalid", 1, None);
            let connections = row(&[("used", "2"), ("max", "40"), ("hidden", hidden)]);
            let mut reader = culprit_protocol::text_query::scripted::Reader {
                replies: [Ok(vec![]), Ok(vec![]), Ok(vec![connections])].into(),
                ..Default::default()
            };
            let (pressure, coverage) = collect(&mut reader, &probe, target).await;
            assert!(reader.replies.is_empty(), "{:#?}", reader.calls);
            assert_eq!(total(&pressure, signal_id::CONNECTIONS), used, "{hidden} sessions are hidden");
            let outcomes = coverage.outcomes();
            let read = source_outcome(&outcomes, sources::CONNECTIONS.name).unwrap();
            assert_eq!(read.state, state);
            assert_eq!(read.reason_text().is_some(), used.is_none());
        }
    }

    /// The database was said to be idle, whatever the sessions of other logins did.
    #[tokio::test]
    async fn a_sample_of_waits_does_not_call_a_database_idle_whose_sessions_are_hidden() {
        let active = row(&[("type", "Lock"), ("event", "tuple"), ("hidden", "f"), ("n", "1")]);
        let hidden = |n: &str| row(&[("hidden", "t"), ("n", n)]);
        let idle = t!("provider.postgres.sample.idle");
        let missing = "Culprit's login reader can't see what up to 3 sessions of other logins do";
        for (samples, busy, said) in [
            ([vec![hidden("3")], vec![hidden("2")]], None, Some(missing)),
            ([vec![active.clone(), hidden("3")], vec![]], None, Some(missing)),
            ([vec![active.clone()], vec![active]], Some(1.0), None),
            ([vec![], vec![]], Some(0.0), Some(idle.as_str())),
        ] {
            let commits = || Ok(vec![row(&[("commits", "7")])]);
            let [first, last] = samples;
            let mut reader = culprit_protocol::text_query::scripted::Reader {
                replies: [
                    Ok(vec![row(&[("now", "2026-11-14T00:00:00Z")])]),
                    commits(),
                    Ok(first),
                    Ok(last),
                    commits(),
                    Ok(vec![row(&[("login", "reader")])]),
                ]
                .into(),
                ..Default::default()
            };
            let sample = sample(&mut reader, 1, |_| std::future::ready(())).await.unwrap();
            assert_eq!(sample.active_sessions, busy);
            let notes: Vec<_> = sample.notes.iter().map(|note| note.as_str()).collect();
            assert_eq!(notes.len(), usize::from(said.is_some()), "{notes:?}");
            assert!(said.is_none_or(|said| notes[0].starts_with(said)), "{notes:?}");
        }
    }

    #[test]
    fn recovery_coverage_retains_native_rows_and_explains_the_missing_cluster_boundary() {
        use crate::retention::*;
        use culprit_model::SourceState;
        let row = culprit_protocol::text_query::Row::from_fields([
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
        let reading = crate::retention::read::Reading {
            holders: vec![crate::retention::read::decode(&row).unwrap()],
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
