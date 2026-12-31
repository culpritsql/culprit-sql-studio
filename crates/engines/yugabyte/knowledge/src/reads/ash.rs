//! Native task samples have weights, not elapsed durations. Never mix these with PGSS or exclusive wait timings.
use crate::probe::AshRequests;
use crate::reads::{global, probe::Probe};
use crate::{
    DocdbRead, YugabyteRow,
    docdb::{NodeId, Population, Visibility, Window, activity_bounds_sql, activity_sql, long_waits_sql},
    operational::SampledWindow,
    storage_wait::RequestWaits,
};
use culprit_model::{
    Coverage, Error, Result, UtcInstant, format,
    snapshot_options::SnapshotOptions,
    waits::{ActivityEvent, ActivityHistory, ActivityPeriod},
    workload::CounterScope,
};
use culprit_protocol::text_query::{ArrayParameter, NoticeRead};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SAMPLES: usize = 10_000;

pub(super) async fn collect(
    driver: &impl super::ScanDriver,
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    coverage: &mut Coverage,
) -> Option<ActivityHistory> {
    let result = driver.observe_substep(read_from(session, probe, options, MAX_SAMPLES)).await;
    let history = coverage.read(&DocdbRead::ActivityHistory.source(), result)?;
    coverage.completed(&DocdbRead::ActivityHistory.source(), history.period.observations as usize);
    if history.period.partial {
        coverage.partial(
            &DocdbRead::ActivityHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.activity_partial"),
        );
    }
    Some(history)
}

pub async fn read_from(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<ActivityHistory> {
    Ok(read_history(session, probe, options, limit, false).await?.history)
}

pub(crate) struct AshReading {
    pub history: ActivityHistory,
    pub window: SampledWindow,
    pub storage_waits: Vec<culprit_model::native_counters::NativeCounterSet>,
}

pub(crate) async fn read_local_requests(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<AshReading> {
    read_history(session, probe, options, limit, true).await
}

async fn read_history(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
    include_requests: bool,
) -> Result<AshReading> {
    let end = culprit_model::format::epoch_seconds(&probe.now)
        .ok_or_else(|| Error::invalid(culprit_model::message!("provider.yugabyte.error.invalid_ash_time")))?;
    let minutes = options.window_in_minutes();
    let start = end - f64::from(minutes) * 60.0;
    let before = session.notices();
    let inventory =
        if probe.global { Some(Ok::<_, culprit_model::Error>(global::nodes_from(session).await?)) } else { None };
    let limit = limit.clamp(1, MAX_SAMPLES);
    let local_node = probe.node.as_deref().and_then(|node| NodeId::parse(node).ok());
    let population = if probe.global { Population::Cluster } else { Population::Local(local_node.as_ref()) };
    let visibility = probe.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
    let bounds = Window::from_epoch_seconds(start, end)?;
    let (sql, params) = activity_sql(population, visibility, probe.oid, &bounds, limit as u32);
    let rows = session.query_array_rows(&sql, ArrayParameter::Text(params), limit + 1).await?;
    let truncated = rows.len() > limit;
    let rows = rows.into_iter().take(limit);
    let mut partial = false;
    let mut seen = BTreeSet::new();
    let mut events = BTreeMap::<(String, String, String, Option<String>, Option<String>), ActivityEvent>::new();
    let mut first: Option<UtcInstant> = None;
    let mut last: Option<UtcInstant> = None;
    let mut observations = 0.0;
    let mut weighted = 0.0;
    for row in rows {
        let Ok(YugabyteRow::ActivityHistory(sample)) = DocdbRead::ActivityHistory.decode(|name| row.value(name)) else {
            partial = true;
            continue;
        };
        let weight = sample.weight;
        if !(start..end).contains(&sample.at.epoch_seconds()) || !(weighted + weight).is_finite() {
            partial = true;
            continue;
        }
        let node = Some(sample.node.as_str().to_owned());
        seen.insert(sample.node.as_str().to_owned());
        let query = match sample.query {
            Some(id) if !(0..=12).contains(&id) => Some(id.to_string()),
            Some(_) => None, // Reserved IDs describe background work or an unresolved query.
            None => {
                partial = true;
                None
            }
        };
        first = first.into_iter().chain([sample.at.clone()]).min();
        last = last.max(Some(sample.at));
        let component = sample.component;
        let event = sample.event;
        let category = crate::activity::wait_class(sample.kind.as_deref().unwrap_or_default(), &event).key();
        let key = (category.to_string(), component.clone(), event.clone(), query.clone(), node.clone());
        let entry = events.entry(key).or_insert(ActivityEvent {
            category: category.into(),
            component,
            wait_event: event,
            query_id: query,
            node,
            observations: 0.0,
            weighted_observations: 0.0,
        });
        entry.observations += 1.0;
        entry.weighted_observations += weight;
        observations += 1.0;
        weighted += weight;
    }
    let nodes = if let Some(inventory) = inventory {
        let after = global::nodes_from(session).await;
        match inventory.ok().zip(after.ok()) {
            Some((a, b)) if a == b && seen.is_subset(&a) => a,
            _ => {
                partial = true;
                seen
            }
        }
    } else {
        if probe.node.is_none() {
            partial = true;
        }
        probe.node.iter().cloned().collect()
    };
    partial |= session.notices() != before;
    // The newest samples come first. Others of the oldest moment can be among those that had no room.
    let whole_from = match (partial, truncated, &first) {
        (true, ..) | (false, true, None) => None,
        (false, true, Some(oldest)) => Some(format::iso_from_epoch(oldest.epoch_seconds() + 1.0)),
        (false, false, _) => Some(format::iso_from_epoch(start)),
    };
    let mut partial = partial || truncated;
    let requests = if include_requests { requests_of(probe) } else { AshRequests::Unknown };
    let waits = long_waits_sql(local_node.as_ref(), visibility, probe.oid, &bounds, requests, limit as u32);
    let mut request_waits = RequestWaits::default();
    if let Some((sql, params)) = waits {
        let rows = session.query_array_rows(&sql, ArrayParameter::Text(params), limit + 1).await?;
        partial |= rows.len() > limit;
        for row in rows.iter().take(limit) {
            match DocdbRead::ActivityHistory.decode(|name| row.value(name)) {
                Ok(YugabyteRow::ActivityHistory(sample)) if sample.query.is_some() => {
                    request_waits.observe(&sample.query.unwrap_or_default().to_string(), &sample);
                }
                _ => partial = true,
            }
        }
    }
    let (bounds_sql, bounds_params) = activity_bounds_sql(&bounds);
    let window = session
        .query_array_rows(&bounds_sql, ArrayParameter::Text(bounds_params), 2)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Error::invalid(culprit_model::message!("provider.yugabyte.error.no_ash_bounds")))?;
    if probe.statement_role.is_none() && !window.flag("all_stats") {
        return Err(Error::new(
            culprit_model::ErrorCode::PermissionDenied,
            culprit_model::message!("provider.yugabyte.error.privilege_changed_activity"),
        ));
    }
    let mut notes = vec![
        culprit_model::message!("provider.yugabyte.activity.weights"),
        culprit_model::message!("provider.yugabyte.activity.buffer"),
        culprit_model::message!("provider.yugabyte.activity.scope"),
    ];
    if partial {
        notes.push(culprit_model::message!("provider.yugabyte.activity.partial"));
    }
    let source_message = culprit_model::message!(
        "model.observation.source.ysql",
        relation = culprit_model::i18n::MessageValue::keyword("yb_active_session_history"),
        scope = culprit_model::i18n::MessageValue::keyword(if probe.global {
            "cluster"
        } else if probe.node.is_some() {
            "node"
        } else {
            "unknown"
        }),
        node = probe.node.as_deref().unwrap_or_default(),
        limited = culprit_model::i18n::MessageValue::keyword(if probe.statement_role.is_some() { "yes" } else { "no" }),
        role = probe.statement_role.map(|id| id.to_string()).unwrap_or_default()
    );
    let from = window.string("start");
    let until = window.string("end");
    let storage_waits = request_waits.observations(probe.node.as_deref().unwrap_or_default(), probe.oid, &from, &until);
    let every_ms = window.value("sampled_every").flatten().and_then(|every| every.parse().ok());
    let sampled = SampledWindow { whole_from, every_ms: every_ms.filter(|&every| every > 0) };
    let history = ActivityHistory {
        period: ActivityPeriod {
            source: culprit_model::LocalizedText::new(source_message),
            requested_start: from,
            requested_end: until,
            first_sample: first.map(UtcInstant::into_string),
            last_sample: last.map(UtcInstant::into_string),
            scope: if probe.global { CounterScope::Cluster } else { CounterScope::Node },
            nodes: nodes.into_iter().collect(),
            observations,
            weighted_observations: weighted,
            partial,
            notes: notes.into_iter().map(culprit_model::LocalizedText::new).collect(),
        },
        events: events.into_values().collect(),
    };
    Ok(AshReading { history, window: sampled, storage_waits })
}

/// Only the samples of a known node can be told apart by request, because each node records its own.
fn requests_of(probe: &Probe) -> AshRequests {
    if probe.global || probe.node.is_none() { AshRequests::Unknown } else { probe.ash_requests }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::UtcInstant;

    #[test]
    fn the_declared_window_keeps_microsecond_endpoints() {
        let until = "2026-11-15T10:00:00.123456Z";
        let epoch = culprit_model::format::epoch_seconds(until).unwrap();
        let window = Window::from_epoch_seconds(epoch - 60.0, epoch).unwrap();
        let at = |text| UtcInstant::parse(text).unwrap();
        assert!(!window.contains(&at("2026-11-15T09:59:00.123455Z")));
        assert!(window.contains(&at("2026-11-15T09:59:00.123456Z")));
        assert!(window.contains(&at("2026-11-15T10:00:00.123455Z")));
        assert!(!window.contains(&at(until)));
    }

    struct UnusedRead;

    #[async_trait::async_trait]
    impl culprit_protocol::text_query::QueryRead for UnusedRead {
        async fn query(&mut self, _: &str, _: usize) -> Result<Vec<culprit_protocol::text_query::Row>> {
            panic!("invalid window must fail before issuing a query")
        }
        async fn query_array_rows(
            &mut self,
            _: &str,
            _: ArrayParameter,
            _: usize,
        ) -> Result<Vec<culprit_protocol::text_query::Row>> {
            panic!("invalid window must fail before issuing a query")
        }
    }

    #[async_trait::async_trait]
    impl NoticeRead for UnusedRead {
        fn notices(&self) -> u64 {
            0
        }
    }

    #[test]
    fn requests_are_followed_only_in_the_samples_of_a_known_node() {
        let known = Probe { node: Some("b".repeat(32)), ash_requests: AshRequests::WithSession, ..probe_fixture() };
        assert_eq!(requests_of(&known), AshRequests::WithSession);
        assert_eq!(requests_of(&Probe { global: true, ..known.clone() }), AshRequests::Unknown);
        assert_eq!(requests_of(&Probe { node: None, ..known }), AshRequests::Unknown);
    }

    fn probe_fixture() -> Probe {
        Probe {
            identity: crate::probe::Identity {
                now: "2026-11-15T10:00:00Z".into(),
                started: None,
                version: "2.20.0.0".into(),
                compatibility: 110_200,
                database: "app".into(),
                oid: 1,
                statement_role: None,
            },
            node: None,
            cluster: false,
            global: false,
            has_global_views: true,
            statements: false,
            statement_schema: None,
            statement_info: false,
            metrics: false,
            rpc_metrics: false,
            ash_requests: crate::probe::AshRequests::Unknown,
        }
    }

    #[tokio::test]
    async fn truncated_and_interrupted_samples_cannot_establish_a_complete_history() {
        use crate::reads::fixture::{NODE, Reader, row};
        let probe = Probe { node: Some(NODE.into()), ..probe_fixture() };
        let options = SnapshotOptions::default().with_window_minutes(1).unwrap();
        let sample = row(&[
            ("at", Some("2026-11-15T09:59:35Z")),
            ("query", Some("-42")),
            ("node", Some(NODE)),
            ("component", Some("YSQL")),
            ("kind", Some("RPCWait")),
            ("event", Some("TableWrite")),
            ("weight", Some("1")),
        ]);
        for (warns_with, rows, interval, expected) in
            [(None, 1, "1000", Some(1000)), (Some(1), 1, "1000", Some(1000)), (None, 2, "0", None)]
        {
            let bounds = row(&[
                ("start", Some("2026-11-15T09:59:00Z")),
                ("end", Some("2026-11-15T10:00:00Z")),
                ("all_stats", Some("t")),
                ("sampled_every", Some(interval)),
            ]);
            let mut reader = Reader {
                replies: [Ok(vec![sample.clone(); rows]), Ok(vec![bounds])].into(),
                warns_with,
                ..Reader::default()
            };
            let reading = read_local_requests(&mut reader, &probe, &options, 1).await.unwrap();
            assert_eq!(reading.history.period.partial, warns_with.is_some() || rows > 1);
            assert_eq!(reading.history.period.observations, 1.0);
            assert_eq!(reading.window.every_ms, expected);
            assert_eq!(reading.window.whole_from.is_some(), warns_with.is_none());
        }
    }

    /// The newest samples of a busy node cover a few seconds. A wait of five seconds was among them only by luck.
    #[tokio::test]
    async fn a_request_that_waited_long_is_found_although_the_history_has_no_room_for_its_samples() {
        use crate::reads::fixture::{NODE, Reader, row};
        const REQUEST: &str = "12345678-1111-2222-3333-444444444444";
        let probe = Probe { node: Some(NODE.into()), ash_requests: AshRequests::WithSession, ..probe_fixture() };
        let options = SnapshotOptions::default().with_window_minutes(1).unwrap();
        let sample = |at, query, request| {
            row(&[
                ("at", Some(at)),
                ("query", Some(query)),
                ("node", Some(NODE)),
                ("component", Some("YSQL")),
                ("kind", Some("RPCWait")),
                ("event", Some("TableWrite")),
                ("weight", Some("1")),
                ("root_request", request),
                ("origin_node", Some(NODE)),
                ("process", Some("4711")),
            ])
        };
        let newest = vec![sample("2026-11-15T09:59:59Z", "7", None); 4];
        let waited = ["2026-11-15T09:59:01Z", "2026-11-15T09:59:02Z", "2026-11-15T09:59:07Z"];
        let waits = waited.map(|at| sample(at, "-42", Some(REQUEST))).to_vec();
        let bounds = row(&[
            ("start", Some("2026-11-15T09:59:00Z")),
            ("end", Some("2026-11-15T10:00:00Z")),
            ("all_stats", Some("t")),
            ("sampled_every", Some("1000")),
        ]);
        let replies = [Ok(newest), Ok(waits), Ok(vec![bounds])];
        let mut reader = Reader { replies: replies.into(), ..Reader::default() };
        let reading = read_local_requests(&mut reader, &probe, &options, 3).await.unwrap();
        assert!(reading.history.period.partial, "the history itself is cut");
        let [wait] = reading.storage_waits.as_slice() else { panic!("{:?}", reading.storage_waits) };
        assert_eq!(wait.identity.id.as_str(), REQUEST);
        assert_eq!(wait.properties["last-sample"], waited[2]);
    }

    #[tokio::test]
    async fn read_history_refuses_zero_and_above_ceiling_windows_without_clamping() {
        let probe = probe_fixture();
        for invalid_minutes in [0, culprit_model::window::MAX_WINDOW_MINUTES + 1] {
            let mut io = UnusedRead;
            let err = async {
                let options = SnapshotOptions::default().with_window_minutes(invalid_minutes)?;
                read_from(&mut io, &probe, &options, 10).await
            }
            .await
            .expect_err("out-of-range window must be refused without clamping");
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "minutes={invalid_minutes}");
        }
    }
}
