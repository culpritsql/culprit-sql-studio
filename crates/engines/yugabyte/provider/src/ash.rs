//! Native task samples have weights, not elapsed durations. Never mix these with PGSS or exclusive wait timings.
use crate::{global, probe::Probe};
use culprit_model::{
    Coverage, Error, Result,
    snapshot_options::SnapshotOptions,
    waits::{ActivityEvent, ActivityHistory, ActivityPeriod},
    workload::CounterScope,
};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_pgwire::ObservedSession;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_pgwire_host::BorrowedRead;
use culprit_pgwire_host::NoticeRead;
use culprit_yugabyte_knowledge::{
    DocdbRead, YugabyteRow,
    docdb::{NodeId, Population, Visibility, Window, activity_sql},
};
use std::collections::{BTreeMap, BTreeSet};

mod request_waits;

const MAX_SAMPLES: usize = 10_000;

pub(crate) async fn collect(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    coverage: &mut Coverage,
) -> Option<ActivityHistory> {
    let result = crate::read::substep_deadline(
        culprit_model::limits::OBSERVE_TIMEOUT,
        read_from(session, probe, options, MAX_SAMPLES),
    )
    .await;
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

#[cfg(any(test, feature = "native-test-support"))]
pub async fn read(
    session: &ObservedSession,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<ActivityHistory> {
    read_from(&mut BorrowedRead::new(session), probe, options, limit).await
}
pub(crate) async fn read_from(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<ActivityHistory> {
    Ok(read_history(session, probe, options, limit, false).await?.history)
}

pub(crate) struct AshReading {
    pub history: ActivityHistory,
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
    let minutes = options.window_in_minutes().min(culprit_model::window::MAX_WINDOW_MINUTES);
    let start = end - f64::from(minutes) * 60.0;
    let before = session.notices();
    let inventory =
        if probe.global { Some(Ok::<_, culprit_model::Error>(global::nodes_from(session).await?)) } else { None };
    let limit = limit.clamp(1, MAX_SAMPLES);
    let local_node = probe.node.as_deref().and_then(|node| NodeId::parse(node).ok());
    let population = if probe.global { Population::Cluster } else { Population::Local(local_node.as_ref()) };
    let visibility = probe.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
    let bounds = Window::from_epoch_seconds(start, end)?;
    let collect_requests = include_requests && probe.ash_request_ids && !probe.global && probe.node.is_some();
    let mut request_waits = request_waits::RequestWaits::default();
    let sql = activity_sql(population, visibility, probe.oid, &bounds, collect_requests, limit as u32);
    let rows = session.query(&sql, limit + 1).await?;
    let truncated = rows.len() > limit;
    let rows = rows.into_iter().take(limit);
    let mut partial = truncated;
    let mut seen = BTreeSet::new();
    let mut events = BTreeMap::<(String, String, String, Option<String>, Option<String>), ActivityEvent>::new();
    let mut first: Option<String> = None;
    let mut last: Option<String> = None;
    let mut observations = 0.0;
    let mut weighted = 0.0;
    for row in rows {
        let Ok(YugabyteRow::ActivityHistory(sample)) = DocdbRead::ActivityHistory.decode(|name| row.value(name)) else {
            partial = true;
            continue;
        };
        let at = sample.at.as_str();
        let weight = sample.weight;
        if culprit_model::format::epoch_seconds(at).is_none_or(|t| t < start || t >= end)
            || !(weighted + weight).is_finite()
        {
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
        if collect_requests && let Some(query) = query.as_deref() {
            request_waits.observe(query, &sample);
        }
        first = Some(first.map_or_else(|| at.to_owned(), |previous| previous.min(at.to_owned())));
        last = Some(last.map_or_else(|| at.to_owned(), |previous| previous.max(at.to_owned())));
        let component = sample.component;
        let event = sample.event;
        let category =
            culprit_yugabyte_knowledge::activity::wait_class(sample.kind.as_deref().unwrap_or_default(), &event).key();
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
    let window = session
        .query(
            &format!(
                "SELECT {} AS start,{} AS end,{} AS all_stats",
                crate::probe::timestamp(&format!("to_timestamp({start})")),
                crate::probe::timestamp(&format!("to_timestamp({end})")),
                crate::probe::ALL_STATS
            ),
            2,
        )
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
        relation = "yb_active_session_history",
        scope = if probe.global {
            "cluster"
        } else if probe.node.is_some() {
            "node"
        } else {
            "unknown"
        },
        node = probe.node.as_deref().unwrap_or_default(),
        limited = if probe.statement_role.is_some() { "yes" } else { "no" },
        role = probe.statement_role.map(|id| id.to_string()).unwrap_or_default()
    );
    let from = window.string("start");
    let until = window.string("end");
    let storage_waits = request_waits.observations(probe.node.as_deref().unwrap_or_default(), probe.oid, &from, &until);
    let history = ActivityHistory {
        period: ActivityPeriod {
            source: culprit_model::LocalizedText::new(source_message),
            requested_start: from,
            requested_end: until,
            first_sample: first,
            last_sample: last,
            scope: if probe.global { CounterScope::Cluster } else { CounterScope::Node },
            nodes: nodes.into_iter().collect(),
            observations,
            weighted_observations: weighted,
            partial,
            notes: notes.into_iter().map(culprit_model::LocalizedText::new).collect(),
        },
        events: events.into_values().collect(),
    };
    Ok(AshReading { history, storage_waits })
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
}
