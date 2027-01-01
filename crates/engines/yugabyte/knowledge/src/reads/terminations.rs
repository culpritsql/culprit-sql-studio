//! Unexpected backend terminations are an evictable record set, not an error rate or a complete SQL error log.
use crate::reads::{global, probe::Probe};
use crate::{
    DocdbRead, YugabyteRow,
    docdb::{NodeId, Population, Visibility, Window, termination_bounds_sql, terminations_sql},
};
use culprit_model::{
    Coverage, Error, Result, i18n::Message, snapshot_options::SnapshotOptions, time::canonical_time,
    workload::CounterScope,
};
use culprit_protocol::text_query::{ArrayParameter, NoticeRead};
use culprit_yugabyte_portable::reports::{QueryTermination, TerminationHistory};
use std::collections::BTreeSet;

const MAX_RECORDS: usize = 1000;

pub(crate) async fn collect(
    driver: &impl super::ScanDriver,
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    coverage: &mut Coverage,
) -> Option<TerminationHistory> {
    let result = driver.observe_substep(read_from(session, probe, options, MAX_RECORDS)).await;
    let history = coverage.read(&DocdbRead::Terminations.source(), result)?;
    coverage.completed(&DocdbRead::Terminations.source(), history.events.len());
    if history.partial {
        coverage.partial(
            &DocdbRead::Terminations.source(),
            culprit_model::message!("provider.yugabyte.coverage.terminations_partial"),
        );
    }
    Some(history)
}

pub async fn read_from(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<TerminationHistory> {
    let end = culprit_model::format::epoch_seconds(&probe.now)
        .ok_or_else(|| Error::invalid(culprit_model::message!("provider.yugabyte.error.invalid_termination_time")))?;
    let minutes = options.window_in_minutes();
    let start = end - f64::from(minutes) * 60.0;
    let before = session.notices();
    // Global views cannot filter an owner id for these records. Preserve native local visibility for restricted
    // logins instead of relying on a remote view's privilege mapping to establish a role boundary.
    let cluster = probe.global && probe.statement_role.is_none();
    let inventory =
        if cluster { Some(Ok::<_, culprit_model::Error>(global::nodes_from(session).await?)) } else { None };
    let limit = limit.clamp(1, MAX_RECORDS);
    let local_node = probe.node.as_deref().and_then(|node| NodeId::parse(node).ok());
    let population = if cluster { Population::Cluster } else { Population::Local(local_node.as_ref()) };
    let visibility = probe.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
    let bounds = Window::from_epoch_seconds(start, end)?;
    // Never fetch query text, backend PIDs or arbitrary native messages.
    let (sql, params) = terminations_sql(population, visibility, &bounds, limit as u32)?;
    let rows = session.query_array_rows(&sql, ArrayParameter::Text(params), limit + 1).await?;
    let truncated = rows.len() > limit;
    let rows = rows.into_iter().take(limit);
    let mut partial = truncated;
    let mut seen = BTreeSet::new();
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(YugabyteRow::Terminations(event)) = DocdbRead::Terminations.decode(|name| row.value(name)) else {
            partial = true;
            continue;
        };
        let ended_at: String = event.ended.into();
        let Some(ended) = culprit_model::format::epoch_seconds(&ended_at).filter(|at| *at >= start && *at < end) else {
            partial = true;
            continue;
        };
        let started_at = event
            .started
            .filter(|at| culprit_model::format::epoch_seconds(at.as_str()).is_some_and(|time| time <= ended))
            .map(Into::into);
        partial |= started_at.is_none();
        let node: String = event.node.into();
        seen.insert(node.clone());
        let node = Some(node);
        let query_id = event.query.filter(|id| !(0..=12).contains(id)).map(|id| id.to_string());
        events.push(QueryTermination { query_id, node, started_at, ended_at, reason: event.reason });
    }
    let nodes = if let Some(inventory) = inventory {
        match (inventory, global::nodes_from(session).await) {
            (Ok(a), Ok(b)) if a == b && seen.is_subset(&a) => a,
            _ => {
                partial = true;
                seen
            }
        }
    } else {
        partial |= probe.node.is_none();
        probe.node.iter().cloned().collect()
    };
    let (bounds_sql, bounds_params) = termination_bounds_sql(&bounds, visibility);
    let window = session
        .query_array_rows(&bounds_sql, ArrayParameter::Text(bounds_params), 2)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Error::invalid(culprit_model::message!("provider.yugabyte.error.no_termination_bounds")))?;
    if !window.flag("allowed") {
        return Err(Error::new(
            culprit_model::ErrorCode::PermissionDenied,
            culprit_model::message!("provider.yugabyte.error.privilege_changed_terminations"),
        ));
    }
    partial |= session.notices() != before;
    let mut notes = notes();
    if probe.global && !cluster {
        notes.push(culprit_model::message!("provider.yugabyte.terminations.local"));
    }
    let visibility_message = match probe.statement_role {
        None => culprit_model::message!("provider.yugabyte.terminations.complete_visibility"),
        Some(role) => {
            culprit_model::message!("provider.yugabyte.terminations.role_visibility", role = role.to_string())
        }
    };
    Ok(TerminationHistory {
        source: culprit_model::LocalizedText::new(source_message(cluster, probe.node.as_deref())),
        requested_start: window.string("start"),
        requested_end: window.string("end"),
        scope: if cluster { CounterScope::Cluster } else { CounterScope::Node },
        nodes: nodes.into_iter().collect(),
        visibility: culprit_model::LocalizedText::new(visibility_message),
        partial,
        notes: notes.into_iter().map(culprit_model::LocalizedText::new).collect(),
        events,
    })
}

/// The records that one capture of a node saved, as a scan has them. `until` is when the capture started.
pub(crate) fn saved(
    node: &str,
    until: &str,
    login_sees_all: bool,
    partial: bool,
    events: Vec<QueryTermination>,
) -> Result<TerminationHistory> {
    let end = culprit_model::parse_utc_instant(until)?;
    let start = end - chrono::TimeDelta::minutes(super::native::operational::WINDOW_MINUTES.into());
    let visibility = if login_sees_all {
        culprit_model::message!("provider.yugabyte.terminations.complete_visibility")
    } else {
        culprit_model::message!("provider.yugabyte.terminations.own_role")
    };
    Ok(TerminationHistory {
        source: culprit_model::LocalizedText::new(source_message(false, Some(node))),
        requested_start: canonical_time(&start.to_rfc3339())?,
        requested_end: canonical_time(until)?,
        scope: CounterScope::Node,
        nodes: vec![node.into()],
        visibility: culprit_model::LocalizedText::new(visibility),
        partial,
        notes: notes().into_iter().map(culprit_model::LocalizedText::new).collect(),
        events,
    })
}

fn notes() -> Vec<Message> {
    vec![
        culprit_model::message!("provider.yugabyte.terminations.scope"),
        culprit_model::message!("provider.yugabyte.terminations.dates"),
        culprit_model::message!("provider.yugabyte.terminations.sigkill"),
    ]
}

fn source_message(cluster: bool, node: Option<&str>) -> Message {
    culprit_model::message!(
        "model.observation.source.ysql",
        relation = culprit_model::i18n::MessageValue::keyword("yb_terminated_queries"),
        scope = culprit_model::i18n::MessageValue::keyword(if cluster {
            "cluster"
        } else if node.is_some() {
            "node"
        } else {
            "unknown"
        }),
        node = node.unwrap_or_default(),
        limited = culprit_model::i18n::MessageValue::keyword("no"),
        role = ""
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::fixture::{NODE, NOW, OTHER_NODE, Reader, row};
    use culprit_protocol::text_query::Row;

    const THIRD_NODE: &str = "3d2d9e10555b4ae2a683a8402505e418";

    /// The nodes before and after the read, and one session that ended on each of these.
    async fn cluster(before: &[&str], after: &[&str], ended_on: &[&str]) -> TerminationHistory {
        let nodes = |ids: &[&str]| Ok(ids.iter().map(|id| row(&[("node", Some(id))])).collect::<Vec<Row>>());
        let ended = |node: &&str| {
            let (started, ended) = ("2020-01-01T05:58:00.000000Z", "2020-01-01T05:59:00.000000Z");
            let fields = [("query", None), ("node", Some(*node)), ("started", Some(started)), ("ended", Some(ended))];
            row(&[&fields[..], &[("reason", Some("sigkill"))]].concat())
        };
        let window = row(&[("start", Some("2020-01-01T05:00:00Z")), ("end", Some(NOW)), ("allowed", Some("t"))]);
        let replies = [nodes(before), Ok(ended_on.iter().map(ended).collect()), nodes(after), Ok(vec![window])];
        let mut session = Reader { replies: replies.into(), ..Reader::default() };
        let probe = Probe {
            identity: crate::probe::Identity { now: NOW.into(), ..probe().identity },
            node: Some(NODE.into()),
            global: true,
            ..probe()
        };
        read_from(&mut session, &probe, &SnapshotOptions::default(), 10).await.unwrap()
    }

    #[tokio::test]
    async fn a_cluster_that_changed_during_the_read_gives_a_partial_history() {
        let both = [NODE, OTHER_NODE];
        for (what, before, after, ended_on, nodes, partial) in [
            ("the same nodes", &both[..], &both[..], &[NODE][..], &both[..], false),
            ("a node joined", &both[..], &[NODE, OTHER_NODE, THIRD_NODE][..], &[NODE][..], &[NODE][..], true),
            ("a node that nobody lists", &both[..], &both[..], &[THIRD_NODE][..], &[THIRD_NODE][..], true),
        ] {
            let history = cluster(before, after, ended_on).await;
            assert_eq!(history.events.len(), 1, "{what}");
            assert!(history.nodes.iter().eq(nodes), "{what}: {:?}", history.nodes);
            assert_eq!(history.partial, partial, "{what}");
        }
    }

    fn probe() -> Probe {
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

    #[tokio::test]
    async fn read_from_refuses_zero_and_above_ceiling_windows_without_clamping() {
        let probe = probe();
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
