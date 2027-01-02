//! One YSQL operational snapshot, including per-source completeness and final identity.
use super::approval::Approval;
pub use super::native::long_waits::SilentNodes;
use super::native::{
    self,
    long_waits::{Limits, Others},
    metadata::{self, Metadata},
    operational,
};
#[cfg(any(test, feature = "native-test-support"))]
use super::recorded;
use super::{
    STATS_AND_CLUSTER,
    declaration::{DeclaredRecipe, Form, FormedRead, TELEMETRY},
    global::{MORE_THAN_ITS_LIMIT, WAIT_FOR_A_NODE},
};
use crate::docdb::{self, LongWaits, Population, Visibility, Window};
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::family::{
    declared::Recipe,
    rights::ALL_STATS,
    session::{refused_only_this_statement, statement_limit_sql},
};
use crate::operational::{OperationalHeader, OperationalRead as Kind, OperationalRow};
use crate::own_scans::NodeAnalysis;
use crate::probe::{Probe, may_ask_all_nodes_sql, show_all_nodes_sql};
use culprit_model::{
    ErrorCode, Result, SourceFailure,
    coverage::{SourcePart, WhyPartial},
    releases::Releases,
};
use culprit_protocol::{
    CollectionBudget, RecipePurpose, SnapshotRecheck, SnapshotRecord, SnapshotScope,
    activity::MissingReason,
    declared_reads::{Approval as Approved, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    slow_source,
    text_query::{NoticeRead, TimedQuery},
};
use std::{convert::Infallible, time::Duration};

/// The node that answers asks every other one for its processor and memory, and after 5 seconds it says which one didn't
/// answer. With less time a node that hangs costs this answer, just when its name matters most. The wait costs nothing.
/// It's never shorter than half a second, because each node looks at its processor twice and sleeps that long in between:
/// `TabletServer::GetMetrics` calls `GetCpuUsageInInterval(500)` on
/// [2025.2](https://github.com/yugabyte/yugabyte-db/blob/v2025.2.9.1/src/yb/tserver/tablet_server.cc#L2500) and
/// [2026.1](https://github.com/yugabyte/yugabyte-db/blob/v2026.1.2.0/src/yb/tserver/tablet_server.cc#L2552).
/// Ten of the statements are only for a request that waited while nobody here knows why, and four more for the nodes of a
/// large cluster that could have left the last such question without an answer.
const LIMIT: CollectionBudget =
    CollectionBudget { statement_timeout_ms: 6_000, total_timeout_ms: 10_000, max_queries: 32, ..TELEMETRY };
/// All nodes may have to say why a request waited. Without their answer it only stays open, so this is no longer than twice
/// the time of the others.
const FOR_LONG_WAITS: Duration = Duration::from_secs(2);
/// Each source that only this node answers has this time, and so has a question to one other node. On four processors with
/// work for more, a node needed a third of a second for it.
pub(super) const FOR_A_SOURCE: Duration = Duration::from_millis(TELEMETRY.statement_timeout_ms as u64);

/// The questions to all nodes leave so much of the whole time for the sources after them and for the end of the read.
const FOR_THE_REST: Duration = Duration::from_millis(1_500);

/// A limit that ends before the node says which other one hangs costs its time and names nobody. So such a limit isn't used
/// up, and the questions after it have more time. Beside other work, the cluster of 18 nodes answered within 1.3 seconds.
const WITHOUT_A_NAME: Duration = Duration::from_millis(1_500);

/// A limit of the server can only get shorter in a session, so the sources come in this order. After a node that hangs there
/// is no time for more than one second each.
fn time_limit(kind: Kind, budget: &CollectionBudget, limits: &Limits) -> Duration {
    let all = Duration::from_millis(budget.statement_timeout_ms.into());
    let all = if all > WAIT_FOR_A_NODE { all } else { all.min(WITHOUT_A_NAME) };
    match kind {
        Kind::Resources => all,
        Kind::LongWaits if limits.has_room_for(FOR_LONG_WAITS) => all.min(FOR_LONG_WAITS),
        Kind::LongWaits | Kind::Database | Kind::Activity | Kind::Terminations => all.min(FOR_A_SOURCE),
    }
}

/// How a node and its cluster are: everything that opens an incident by itself.
pub struct Operational;

impl DeclaredRecipe for Operational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.operational"),
        version: 7,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approved::WithoutNumbers(
            Releases::Every,
            "The server waits half a second by itself before it says how busy its processors are, and that costs it \
             no processor. Beside other work on the same four processors, one statement took up to 670 ms on \
             2025.2, 904 with 5 nodes of 2026.1 and 1241 with 18.",
        ),
        on_standby: OnStandby::Answers,
        sources: &Kind::SOURCES,
        limit: LIMIT,
        rights: STATS_AND_CLUSTER,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::Read(NodeAnalysis::Operational);

    /// A request waits, and only the other nodes know why. They are as many as it takes for the most questions.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let all_nodes = [("has_view", Some("t")), ("is_on", Some("f")), ("may_set", Some("t"))];
        let period = [("start", Some(recorded::BACKEND)), ("end", Some(recorded::NOW))];
        let counted = [
            ("id", Some(recorded::DATABASE)),
            ("sessions", Some("14")),
            ("commits", Some("91204331")),
            ("rollbacks", Some("1204")),
            ("deadlocks", Some("0")),
            ("conflicts", Some("3")),
            ("reset", None),
        ];
        let sample = [
            ("at", Some(recorded::REQUEST)),
            ("query", Some("-42")),
            ("component", Some("TServer")),
            ("kind", Some("DiskIO")),
            ("event", Some("RocksDB_ReadBlockFromFile")),
            ("weight", Some("1")),
            ("node", Some(recorded::NODE)),
        ];
        let ended = [
            ("query", Some("-42")),
            ("node", Some(recorded::NODE)),
            ("started", Some("2020-01-01T05:58:00.000000Z")),
            ("ended", Some(recorded::REQUEST)),
            ("reason", Some("sigkill")),
        ];
        let sampled = [("all_stats", Some("t")), ("sampled_every", Some("1000"))];
        let others = (1..=21).map(|number| format!("{number:032x}"));
        let nodes = [recorded::NODE.to_owned()].into_iter().chain(others).collect::<Vec<_>>();
        vec![
            Answers::default()
                .to(["pg_catalog.pg_stat_database"], [row(&counted)])
                .to(
                    ["SELECT uuid::text AS node FROM pg_catalog.yb_servers()"],
                    nodes.iter().map(|node| row(&[("node", Some(node))])),
                )
                .to(["yb_servers_metrics()"], nodes.iter().map(|node| recorded::measured(node, "10")))
                .to(["AS has_view"], [row(&all_nodes)])
                .to(["AS waits", "gv$"], [])
                .to(["AS waits"], [recorded::long_wait()])
                .to(["AS sampled_every"], [row(&[&period[..], &sampled].concat())])
                .to(["::float8 AS weight"], [row(&sample)])
                .to([" AS start,", " AS allowed"], [row(&[&period[..], &[("allowed", Some("t"))]].concat())])
                .to(["ELSE 'other' END AS reason"], [row(&ended)])
                .to(["AS statement_timeout"], [])
                .to(["AS all_nodes"], [])
                .to([docdb::clock_sql()], [row(&[("at", Some(recorded::NOW))])]),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"reason": "sigkill", "query_id": "-42"})
    }
}

impl FormedRead for Operational {
    const FORM: Form = Form::Operational;

    fn statements(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
        statements(limit, server)
    }
}

/// One statement or more for each of the sources. Two of them are about all nodes: how full they are, and why a request
/// waited if this node doesn't know. Each node gets the second one by itself, and in a large cluster a few share one.
fn statements(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
    let rows = limit.max_snapshot_rows;
    let visibility = server.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
    let window = Window::from_epoch_seconds(0.0, 1.0)?;
    let node = server.node.as_deref().and_then(|node| docdb::NodeId::parse(node).ok());
    let waits = |whose: LongWaits<'_>| {
        docdb::long_waits_sql(&whose, visibility, server.oid, &window, server.ash_requests, rows).map(|(sql, _)| sql)
    };
    let mut statements = vec![
        docdb::database_counters_sql(server.oid),
        crate::probe::nodes_sql((rows as usize).min(super::resources::MAX_NODES)),
        docdb::clock_sql(),
        docdb::resources_sql(rows),
        statement_limit_sql(FOR_LONG_WAITS),
        statement_limit_sql(WITHOUT_A_NAME),
        statement_limit_sql(FOR_A_SOURCE),
        docdb::activity_sql(Population::Local(None), visibility, server.oid, &window, rows).0,
        docdb::activity_bounds_sql(&window).0,
        docdb::terminations_sql(Population::Local(None), visibility, &window, rows)?.0,
        docdb::termination_bounds_sql(&window, visibility).0,
    ];
    statements.extend(waits(LongWaits::OfThisNode(node.as_ref())));
    if let Some(may_ask) = may_ask_all_nodes_sql(server.compatibility) {
        statements.extend(
            waits(LongWaits::OfRequests { requests: &[], on: &[] })
                .into_iter()
                .flat_map(|sql| [may_ask.to_owned(), show_all_nodes_sql(true), sql, show_all_nodes_sql(false)]),
        );
    }
    Ok(statements)
}

pub struct OperationalCapture {
    host: String,
    port: u16,
    metadata: Option<Metadata>,
    budget: CollectionBudget,
    rows: Option<Vec<SnapshotRecord<OperationalRow>>>,
    scopes: Vec<SnapshotScope>,
    nodes: Others,
}

impl OperationalCapture {
    pub fn new(host: String, port: u16, budget: CollectionBudget) -> Self {
        Self { host, port, metadata: None, budget, rows: None, scopes: vec![], nodes: Others::default() }
    }

    /// `silent` comes from the last read, and a read leaves it for the next one: the nodes that didn't say why a request waited.
    #[must_use]
    pub fn after(mut self, silent: SilentNodes) -> Self {
        self.nodes.silent = silent;
        self
    }

    pub fn silent(&self) -> &SilentNodes {
        &self.nodes.silent
    }

    pub async fn describe(
        &mut self,
        reader: &mut impl NoticeRead,
        approval: Approval<'_>,
    ) -> Result<OperationalHeader> {
        if self.metadata.is_some() {
            return Err(native::invalid());
        }
        approval.ensure_active()?;
        let meta = metadata::read(reader, &self.host, self.port).await?;
        approval.admit(reader, &meta)?;
        meta.named()?;
        let description = OperationalHeader {
            target: meta.database.clone(),
            execution: meta.completed_action_context(&meta),
            node: meta.node.clone(),
            observed_from: meta.probe.now.clone(),
        };
        self.metadata = Some(meta);
        Ok(description)
    }

    pub async fn begin(&mut self, reader: &mut (impl NoticeRead + TimedQuery)) -> Result<()> {
        if self.rows.is_some() || !self.scopes.is_empty() {
            return Err(native::invalid());
        }
        let meta = self.metadata.as_ref().ok_or_else(native::invalid)?;
        let mut rows = vec![];
        let connection = reader.connection_generation();
        let mut limits = Limits {
            rows: self.budget.max_snapshot_rows as usize,
            time: Duration::from_millis(self.budget.statement_timeout_ms.into()),
            left: Duration::from_millis(self.budget.total_timeout_ms.into()).saturating_sub(FOR_THE_REST),
        };
        let mut late = 0;
        for &kind in Kind::ALL {
            let source = kind.source();
            if late == slow_source::MOST_LATE {
                let failure = SourceFailure::after_slow_parts();
                self.scopes.push(SnapshotScope::Unavailable { source: source.into(), failure });
                continue;
            }
            limits.shorten(reader, time_limit(kind, &self.budget, &limits)).await?;
            let notices = reader.notices();
            let own_only = kind.needs() == ALL_STATS && meta.probe.statement_role.is_some();
            match operational::read(kind, reader, meta, &mut limits, &mut self.nodes).await {
                Ok(operational::Answer { records, complete, part }) => {
                    // They had time of their own, so a node that hangs still leaves room for one more source that is late.
                    if std::mem::take(&mut self.nodes.were_late) {
                        late = late.max(1);
                    }
                    let lacks_some = !complete || reader.notices() != notices;
                    let left_out = || lacks_some.then_some(SourcePart::Because(WhyPartial::LeftOut));
                    let scope = SnapshotScope::Available {
                        source: source.into(),
                        failure: own_only.then(|| SourceFailure::missing(ALL_STATS)),
                        unread_counts: Vec::new(),
                        part: part.or_else(left_out),
                        unread_texts: None,
                        unread_use: None,
                        other_members: None,
                        unproven_right: None,
                        unplaced: None,
                        hidden_start: None,
                        server_started_at: None,
                    };
                    let complete_scope = scope.is_whole();
                    let record = |record| SnapshotRecord { source: source.into(), record, complete_scope };
                    rows.extend(records.into_iter().map(record));
                    self.scopes.push(scope);
                }
                Err(error)
                    if matches!(
                        error.code,
                        ErrorCode::PermissionDenied | ErrorCode::Unsupported | ErrorCode::QueryFailed
                    ) && error.detail.is_none() =>
                {
                    let failure = SourceFailure::of(&error, kind.needs());
                    self.scopes.push(SnapshotScope::Unavailable { source: source.into(), failure });
                }
                Err(error) => {
                    let reason = MissingReason::of(error.clone(), refused_only_this_statement);
                    let goes_on = slow_source::is_same_session(connection, reader.connection_generation());
                    let failure = slow_source::failure(&reason, limits.time, goes_on).ok_or(error)?;
                    late += 1;
                    if matches!(kind, Kind::Resources) {
                        limits.spend(limits.time + MORE_THAN_ITS_LIMIT);
                    }
                    self.scopes.push(SnapshotScope::Unavailable { source: source.into(), failure });
                }
            }
        }
        self.rows = Some(rows);
        Ok(())
    }

    pub fn take_rows(&mut self) -> Result<Vec<SnapshotRecord<OperationalRow>>> {
        self.rows.take().ok_or_else(native::invalid)
    }

    pub async fn recheck(
        &mut self,
        reader: &mut impl NoticeRead,
        approval: Approval<'_>,
    ) -> Result<SnapshotRecheck<Infallible>> {
        let before = self.metadata.as_ref().ok_or_else(native::invalid)?;
        if self.rows.is_some() || self.scopes.len() != Kind::ALL.len() {
            return Err(native::invalid());
        }
        let after = metadata::read(reader, &self.host, self.port).await?;
        approval.complete_read(reader, before, &after)?;
        let unchanged = before.same_source(&after);
        Ok(SnapshotRecheck {
            settings_context: None,
            execution: before.completed_action_context(&after).filter(|_| unchanged).map(Box::new),
            unchanged,
            observed_until: after.probe.identity.now,
            scopes: std::mem::take(&mut self.scopes),
        })
    }
}
