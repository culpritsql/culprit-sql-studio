//! Incident wording from the owner's authenticated native rows.
use crate::evidence::{
    ClickHouseIncident, ClickHouseInsertFailures, ClickHouseInvestigation, ClickHouseObservation, ClickHouseReplica,
    OperationalSource, names_table, plain_name,
};
use crate::reads::{
    DeclaredRead, node_statements::NodeStatements, replication_queue::ReplicationQueue,
    running_statements::RunningStatements, sending_stops::SendingStops,
};
use chrono::{DateTime, Utc};
use culprit_check_kit::{
    incident_limit::DeclaredTrouble,
    own_conditions::{MeantStatement, RecordedMeaning, RecordedRun},
};
use culprit_model::{
    DatabaseIdentity, DatabaseLocation, MeasurementScope, NativeQueryIdentity, SharedResourceKind, StateSourceCoverage,
    coverage::{UnreadLog, WhyPartial},
    finding::QueryPart,
    i18n::{Message, MessageValue, ReportText},
    ids::valid_evidence_key,
    valid_digest,
    workload::family::FamilyBasis,
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, SourcePartition, diagnostic_revision::TroubleOf, recipes::Trigger,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

const MAX_CONTEXT_REFERENCES: usize = 6;
const MOST_AT_WORK: usize = 3;
/// Nobody is named for less than one of so many parts of all work.
const PARTS_OF_ALL_WORK: u64 = 10;

/// One positive condition qualified from a sealed native operational record.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_clickhouse_portable::ID)]
#[serde(deny_unknown_fields)]
pub struct ClickHouseOriginalCondition {
    pub incident: ClickHouseIncident,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub subject: Option<String>,
}

impl ClickHouseOriginalCondition {
    pub fn from_observation(point: &ClickHouseObservation) -> Option<Self> {
        Some(Self { incident: point.incident()?, subject: Some(point.incident_subject()?) })
    }

    pub fn is_valid(&self) -> bool {
        self.subject.as_deref().is_none_or(valid_digest)
    }

    pub fn group_namespace(&self) -> Option<&'static str> {
        self.subject.as_ref().map(|_| "diagnostic-clickhouse-subject-v1")
    }

    pub fn declared(&self) -> DeclaredTrouble {
        let kind = self.incident.declared();
        DeclaredTrouble {
            of: kind.of,
            limit: kind.limit,
            responsible: kind.responsible,
            trigger: Trigger::Own(self.incident.own_trigger()),
            over: kind.over.policy(),
        }
    }

    pub fn title(&self) -> Message {
        (self.incident.declared().words.title)()
    }

    pub fn allows_recorded_execution(&self) -> bool {
        self.subject.is_some() && self.incident.has_execution_lookup()
    }

    pub fn fits_measurement(&self, measured: MeasurementScope) -> bool {
        let of = match self.incident.declared().of {
            TroubleOf::Server => MeasurementScope::Node,
            TroubleOf::Database => MeasurementScope::Database,
        };
        measured == of
    }

    pub fn execution_lookup(
        &self,
        point: &ClickHouseObservation,
        target: &DatabaseIdentity,
    ) -> Option<ClickHouseInvestigation> {
        if !self.allows_recorded_execution() || Self::from_observation(point).as_ref() != Some(self) {
            return None;
        }
        point.execution_lookup(target)
    }
}

/// A follow-up can re-use a database-scoped request only when its original identifies the database lifetime.
pub fn recorded_execution_target(target: &DatabaseIdentity, source: &str) -> bool {
    target.engine == culprit_clickhouse_portable::ID
        && target.incarnation.as_deref().is_some_and(valid_evidence_key)
        && OperationalSource::from_name(source) == Some(OperationalSource::Database)
}

/// Prefer the repeated async-insert condition over its individual log entries in the same original.
pub fn repeated_insert_context<'a>(
    source: &str,
    points: impl Iterator<Item = &'a ClickHouseObservation>,
) -> Option<ClickHouseInsertFailures> {
    (OperationalSource::from_name(source) == Some(OperationalSource::Database))
        .then(|| ClickHouseInsertFailures::from_capture(points))
}

pub(super) fn verification(point: &ClickHouseObservation) -> culprit_model::i18n::Message {
    let identity = point.identity();
    let node = identity.qualifiers.get("node").map(String::as_str).unwrap_or_default();
    culprit_model::message!("provider.clickhouse.verify", node = node)
}

/// Stored explanations are shared, so one names what is at fault and leaves out a partition, a part and any other text
/// that can hold a value of a table.
fn shared_message(message: Message) -> Message {
    let grammar = culprit_clickhouse_portable::PROFILE.grammar;
    message.shared(grammar).unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.into())
}

/// Admission and replay both require the database's native node, or the exact shared member and epoch.
pub fn diagnostic_measurement(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> Option<MeasurementScope> {
    if target.engine() != culprit_clickhouse_portable::ID || !target.is_valid() || !partition.is_valid_for(target) {
        return None;
    }
    match (OperationalSource::from_name(source)?, target, partition) {
        (
            OperationalSource::Node,
            CollectionTarget::Shared(node),
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) },
        ) if member == node && node.kind == SharedResourceKind::Node => Some(MeasurementScope::Node),
        (OperationalSource::Database, CollectionTarget::Database(database), SourcePartition::Target)
            if database.incarnation.is_some()
                && matches!(&database.location, DatabaseLocation::Server { instance: Some(node), .. } if valid_evidence_key(node)) =>
        {
            Some(MeasurementScope::Database)
        }
        _ => None,
    }
}

/// What this row says about its trouble, and which other rows of the same capture belong to it. `None` for a row that
/// shows none.
pub fn recorded_meaning<'a>(
    point: &ClickHouseObservation,
    others: impl IntoIterator<Item = (usize, &'a ClickHouseObservation)>,
) -> Option<RecordedMeaning> {
    let incident = point.incident()?;
    let words = &incident.declared().words;
    let others = others.into_iter().collect::<Vec<_>>();
    let text_of = |query: &NativeQueryIdentity| {
        others.iter().find_map(|(place, other)| match other {
            ClickHouseObservation::QueryFamily(row) if other.query().as_ref() == Some(query) => {
                Some((*place, row.sample.clone()))
            }
            _ => None,
        })
    };
    let statement = point.query().map(|identity| {
        let text = text_of(&identity);
        MeantStatement { identity, part: incident.part_of_the_query(point.says_about_its_run()), text }
    });
    let beside = others.iter().filter_map(|(place, other)| Some((*place, context_label(point, other)?)));
    Some(RecordedMeaning {
        title: (words.title)(),
        mechanism: Some(shared_message(match point {
            ClickHouseObservation::Replica(late) => late.summary_message(source_of(late, &others)),
            _ => point.summary_message(),
        })),
        action: (words.next_step)(),
        verify: shared_message(verification(point)),
        beside: beside.take(MAX_CONTEXT_REFERENCES).collect(),
        statement,
        at_work: writers_of(point, &others)
            .into_iter()
            .chain(who_stopped(point, &others))
            .chain(most_at_work(point, &others))
            .collect(),
        limitations: Vec::new(),
    })
}

/// Why nobody knows which replica the oldest task of a late one comes from, if the read of the queue didn't answer.
pub fn unread_queue(point: &ClickHouseObservation, sources: &[StateSourceCoverage]) -> Option<Message> {
    let is_late = point.incident() == Some(ClickHouseIncident::ReplicaDelay);
    let queue = sources.iter().find(|read| is_late && read.source == ReplicationQueue::READ.source.name)?;
    if matches!(queue.stopped, Some(CollectionStop::RowLimit | CollectionStop::ByteLimit)) {
        return Some(culprit_model::message!("provider.clickhouse.queue_too_long"));
    }
    queue.failure_message(|_| culprit_model::message!("provider.clickhouse.queue_unread"))
}

/// The replica that the oldest task of this one comes from. It can be this one. `None` if nobody knows.
fn source_of<'a>(late: &ClickHouseReplica, others: &[(usize, &'a ClickHouseObservation)]) -> Option<&'a str> {
    let tasks = others.iter().filter_map(|(_, other)| match other {
        ClickHouseObservation::ReplicationTask(task)
            if task.table == late.table && task.replica_name == late.replica_name =>
        {
            Some(task)
        }
        _ => None,
    });
    tasks.min_by_key(|task| (task.created_seconds, &task.node_name))?.source()
}

/// What of a statement's writing makes the trouble of a table.
#[derive(Clone, Copy)]
enum Writing {
    Bytes,
    /// A run makes at least one part, however little it writes, unless the server collects small inserts.
    Runs,
}

/// The table that has this trouble because of what statements wrote to it.
fn written_table(
    point: &ClickHouseObservation,
    others: &[(usize, &ClickHouseObservation)],
) -> Option<(String, Writing)> {
    match (point, point.incident()?) {
        // Work that comes from another replica was written there, so no statement of this node has a part in it.
        (ClickHouseObservation::Replica(late), ClickHouseIncident::ReplicaDelay)
            if source_of(late, others) == Some(&late.replica_name) =>
        {
            Some((format!("{}.{}", late.database, late.table), Writing::Bytes))
        }
        // A view of the table can be the one with too many parts, and the error doesn't say which it is.
        (ClickHouseObservation::Failure(failure), ClickHouseIncident::PartsLimit) => match failure.tables.as_slice() {
            [table] if failure.total_tables == 1 => Some((plain_name(table), Writing::Runs)),
            _ => None,
        },
        _ => None,
    }
}

/// The statements that wrote the most to the table of this trouble.
fn writers_of(point: &ClickHouseObservation, others: &[(usize, &ClickHouseObservation)]) -> Vec<RecordedRun> {
    let Some((table, writing)) = written_table(point, others) else { return Vec::new() };
    let mut writers: Vec<_> = others
        .iter()
        .filter_map(|(place, other)| {
            let ClickHouseObservation::QueryFamily(family) = other else { return None };
            let resources = family.resources.as_ref()?;
            let runs = family.executions.saturating_sub(family.failures);
            let writer = RecordedRun {
                place: *place,
                statement: MeantStatement {
                    identity: other.query()?,
                    part: QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition },
                    text: Some((*place, family.sample.clone())),
                },
                client: resources.run_that_wrote_to(&table)?.client.clone(),
                started_at: family.first_seen.clone(),
                ended_at: family.last_seen.clone(),
                measured: match writing {
                    Writing::Bytes => resources.bytes_written.map(|bytes| {
                        let written = MessageValue::Bytes(bytes as f64);
                        culprit_model::message!(
                            "provider.clickhouse.context_wrote",
                            family = family.family.as_str(),
                            written = written
                        )
                    }),
                    Writing::Runs => Some(culprit_model::message!(
                        "provider.clickhouse.context_wrote_often",
                        family = family.family.as_str(),
                        runs = runs
                    )),
                },
            };
            let wrote = match writing {
                Writing::Bytes => resources.bytes_written,
                Writing::Runs => Some(runs),
            };
            Some((wrote, writer))
        })
        .collect();
    writers.sort_by_key(|(written, _)| std::cmp::Reverse(*written));
    writers.into_iter().take(MOST_AT_WORK).map(|(_, writer)| writer).collect()
}

/// The statements that had the most of what the node lacks. A statement that ran before and still runs has a row in the log
/// and one in the list of processes. Both count.
fn most_at_work(point: &ClickHouseObservation, others: &[(usize, &ClickHouseObservation)]) -> Vec<RecordedRun> {
    let Some(kind) = point.asks_for_work() else { return Vec::new() };
    let rows = others.iter().filter_map(|(place, other)| Some((*place, *other, other.node_statement()?)));
    let rows = rows.collect::<Vec<_>>();
    // Each row has the sum of its own read.
    let of_reads: BTreeMap<_, _> =
        rows.iter().map(|(_, other, row)| (other.source_name(), kind.of(&row.of_all))).collect();
    let all = of_reads.values().sum::<u64>();
    let mut statements = BTreeMap::<_, Vec<_>>::new();
    for row in &rows {
        let (_, _, statement) = row;
        let user = statement.client.user.as_deref();
        statements.entry((&statement.family, &statement.database, user)).or_default().push(row);
    }
    let mut most: Vec<_> = statements
        .into_values()
        .filter_map(|rows| {
            let work = rows.iter().map(|(_, _, row)| kind.of(&row.work)).sum::<u64>();
            if work == 0 || work.saturating_mul(PARTS_OF_ALL_WORK) < all {
                return None;
            }
            let (place, other, row) = rows.iter().max_by_key(|(_, _, row)| kind.of(&row.work))?;
            let run = RecordedRun {
                place: *place,
                statement: MeantStatement {
                    identity: other.query()?,
                    part: QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition },
                    text: Some((*place, row.sample.clone())),
                },
                client: Some(row.client.clone()),
                started_at: moment(rows.iter().map(|(_, _, row)| row.from_us).min()?)?,
                ended_at: moment(rows.iter().map(|(_, _, row)| row.until_us).max()?)?,
                measured: Some(kind.message(&row.family, work as f64 / all as f64)),
            };
            Some((work, run))
        })
        .collect();
    most.sort_by_key(|(work, _)| std::cmp::Reverse(*work));
    most.into_iter().take(MOST_AT_WORK).map(|(_, run)| run).collect()
}

fn moment(us: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_micros(us).map(crate::reads::instant)
}

/// The statement that stopped the rows of this table.
fn who_stopped(point: &ClickHouseObservation, others: &[(usize, &ClickHouseObservation)]) -> Option<RecordedRun> {
    let table = point.stopped_table()?;
    others.iter().find_map(|(place, other)| {
        let ClickHouseObservation::SendingStop(stop) = other else { return None };
        (stop.table == table).then_some(())?;
        Some(RecordedRun {
            place: *place,
            statement: MeantStatement {
                identity: other.query()?,
                part: QueryPart::AskedForIt,
                text: Some((*place, stop.sample.clone())),
            },
            client: Some(stop.client.clone()),
            started_at: moment(stop.started_us)?,
            ended_at: moment(stop.ended_us)?,
            measured: None,
        })
    })
}

/// Why a read has nothing, or not all, about the statements that this trouble is about. The newest statement that stopped
/// a table is all that there is to find, so an unread rest of the log is only missing without it.
pub fn unread_work(
    point: &ClickHouseObservation,
    named: &[RecordedRun],
    sources: &[StateSourceCoverage],
) -> Vec<Message> {
    let asked: &[&str] = match point.stopped_table() {
        Some(_) if !named.is_empty() => &[],
        Some(_) => &[SendingStops::READ.source.name],
        None if point.asks_for_work().is_some() => {
            &[NodeStatements::READ.source.name, RunningStatements::READ.source.name]
        }
        None => &[],
    };
    let of_work = sources.iter().filter(|read| asked.contains(&read.source.as_str()));
    let unread = of_work.filter_map(|read| {
        let has_too_much = matches!(read.stopped, Some(CollectionStop::RowLimit | CollectionStop::ByteLimit));
        if has_too_much && read.source != RunningStatements::READ.source.name {
            return Some(culprit_model::message!("provider.clickhouse.work_too_much"));
        }
        if point.stopped_table().is_some() && read.why_partial == Some(WhyPartial::NotUnderstood) {
            return Some(culprit_model::message!("provider.clickhouse.stop_not_understood"));
        }
        let source = MessageValue::name(&read.source);
        let nothing = |_| culprit_model::message!("provider.clickhouse.source_unread", source = source);
        // A stop is named by its own time, so only who worked the most depends on how far the read went back.
        let since = match read.unread_log.as_deref() {
            Some(UnreadLog::Before { time }) if point.stopped_table().is_none() => Some(time),
            _ => None,
        };
        let shorter = since.map(|time| {
            let time = MessageValue::Timestamp(time.clone());
            culprit_model::message!("provider.clickhouse.work_since", time = time)
        });
        read.failure_message(nothing).or(shorter).or_else(|| read.missing_rows_message())
    });
    unread.collect()
}

/// What the log says about the one run that somebody asked for because of this kind of incident. `None` for every other row.
pub fn recorded_run(
    incident: ClickHouseIncident,
    asked: &ClickHouseInvestigation,
    point: &ClickHouseObservation,
    place: usize,
) -> Option<RecordedRun> {
    let ClickHouseObservation::Execution(run) = point else { return None };
    let text = run.statement.clone().map(|text| (place, text));
    Some(RecordedRun {
        place,
        statement: MeantStatement { identity: point.query()?, part: incident.part_of_the_query(asked.mentioned), text },
        client: run.client.clone(),
        started_at: moment(run.focus.started_us)?,
        ended_at: moment(run.focus.ended_us)?,
        measured: None,
    })
}

fn context_label(point: &ClickHouseObservation, context: &ClickHouseObservation) -> Option<ReportText> {
    if let Some(summary) = point.resource_context(context) {
        return Some(summary.into());
    }
    Some(shared_message(context_message(point, context)?).into())
}

fn context_message(point: &ClickHouseObservation, context: &ClickHouseObservation) -> Option<Message> {
    if let (ClickHouseObservation::Failure(failure), ClickHouseObservation::QueryFamily(family)) = (point, context) {
        return (failure.family == family.family).then(|| {
            culprit_model::message!(
                "provider.clickhouse.context_family",
                family = family.family.as_str(),
                runs = family.executions,
                from = MessageValue::Timestamp(family.from.clone()),
                until = MessageValue::Timestamp(family.until.clone())
            )
        });
    }
    if let ClickHouseObservation::Failure(failure) = point {
        match context {
            ClickHouseObservation::ViewEvent(view)
                if view.initial_query_id == failure.query_id
                    && (failure.started_us..=failure.ended_us).contains(&view.ended_us) =>
            {
                return Some(context.summary_message());
            }
            ClickHouseObservation::WorkerExecution(worker) if worker.belongs_to(&failure.request()) => {
                return Some(culprit_model::message!(
                    "provider.clickhouse.worker_summary",
                    node = worker.node.as_str(),
                    request = worker.query_id.as_str(),
                    duration = MessageValue::Duration(worker.query_duration_ms as f64)
                ));
            }
            ClickHouseObservation::AsyncInsert(row)
                if row.failed_flush()
                    && (row.query_id == failure.query_id || row.flush_query_id.as_ref() == Some(&failure.query_id))
                    && row.queued_us <= failure.ended_us
                    && row.flushed_us.is_some_and(|at| at >= failure.started_us) =>
            {
                return Some(culprit_model::message!(
                    "provider.clickhouse.flush_context",
                    request = row.query_id.as_str(),
                    table = crate::evidence::table_argument(&row.table)
                ));
            }
            _ => {}
        }
    }
    let context_id = context.identity();
    let table = context_id.qualifiers.get("table")?;
    let shares_table = match point {
        ClickHouseObservation::Failure(failure) => names_table(&failure.tables, &failure.database, table),
        _ => point.identity().qualifiers.get("table") == Some(table),
    };
    if !shares_table {
        return None;
    }
    // Co-occurrence on a table does not identify the query or actor responsible for a failure.
    let record = match context {
        ClickHouseObservation::ReplicationTask(task) if matches!(point, ClickHouseObservation::Replica(replica) if replica.matches_postponement(task)) => {
            task.postponement_message()
        }
        ClickHouseObservation::PartsMinute(row) if point.preceding_parts(row) => row.summary_message(),
        ClickHouseObservation::Parts(row) => culprit_model::message!(
            "provider.clickhouse.context_parts",
            partition = MessageValue::private_engine_text(&row.partition_id),
            parts = row.active_parts
        ),
        ClickHouseObservation::Merge(row) => culprit_model::message!(
            "provider.clickhouse.context_merge",
            part = MessageValue::private_engine_text(&row.result_part_name)
        ),
        ClickHouseObservation::Replica(row) => culprit_model::message!(
            "provider.clickhouse.context_replica",
            replica = row.replica_name.as_str(),
            tasks = row.queue_size
        ),
        ClickHouseObservation::Mutation(row) => culprit_model::message!(
            "provider.clickhouse.context_mutation",
            mutation = row.mutation_id.as_str(),
            parts = row.parts_to_do
        ),
        _ => return None,
    };
    Some(culprit_model::message!(
        "provider.clickhouse.context_table",
        table = crate::evidence::table_argument(table),
        observation = record
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        ClickHouseIncident, ClickHouseObservation, ClickHouseOriginalCondition, MeasurementScope, RecordedMeaning,
        RecordedRun, StateSourceCoverage, diagnostic_measurement, recorded_meaning, recorded_run, unread_work,
    };
    use crate::evidence::{CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseReplicationTask};
    use crate::own_conditions::ClickhouseConditionFamily;
    use crate::reads::{
        DeclaredRead, failures::ClickHouseFailure, node_statements::NodeStatements,
        running_statements::RunningStatements, sending_stops::SendingStops,
    };
    use crate::test_capture::{failed_insert, family, full_disk, node_statement, sending_stop, task_of, writer};
    use culprit_check_kit::own_conditions::ConditionFamily;
    use culprit_model::{
        DatabaseIdentity, ErrorCode,
        coverage::{SourcePart, UnreadLog, WhyPartial},
        finding::QueryPart,
        i18n::Message,
        workload::family::FamilyBasis,
    };
    use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition};

    fn target() -> DatabaseIdentity {
        let node = Some("node".into());
        DatabaseIdentity {
            incarnation: Some("lifetime".into()),
            ..DatabaseIdentity::server(culprit_clickhouse_portable::ID, "demo", "demo.invalid", 8123, node)
        }
    }

    #[test]
    fn a_database_original_needs_its_named_family_even_with_an_exact_target() {
        let target = CollectionTarget::Database(target());
        let measure = |source| diagnostic_measurement(&target, &SourcePartition::Target, source);
        assert_eq!(measure(CLICKHOUSE_OPERATIONAL_SOURCE), Some(MeasurementScope::Database));
        assert_eq!(measure(CLICKHOUSE_NODE_SOURCE), None);
        assert_eq!(measure("unrelated-source"), None);
    }

    /// The part of the query in an incident whose row leads to this run. The processor worked on it all the time.
    fn part_of(incident: ClickHouseIncident, row: serde_json::Value) -> QueryPart {
        let row: ClickHouseObservation = serde_json::from_value(row).unwrap();
        assert_eq!(row.incident(), Some(incident));
        let asked = row.execution_lookup(&target()).unwrap();
        let run = serde_json::from_value(serde_json::json!({ "kind": "execution", "observation": {
            "focus": asked.request, "family": "7", "outcome": "QueryFinish", "exception_code": 0,
            "query_duration_ms": 2_000, "read_rows": 0, "read_bytes": 0, "written_rows": 0, "written_bytes": 0,
            "memory_usage": 0, "profile": { "UserTimeMicroseconds": 2_000_000 },
        } }))
        .unwrap();
        recorded_run(incident, &asked, &run, 0).unwrap().statement.part
    }

    #[test]
    fn a_run_has_a_part_in_the_trouble_only_if_the_server_says_so() {
        let did_it = QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition };
        let insert = |status| {
            let row = serde_json::json!({ "kind": "async-insert", "observation": {
                "node": "node", "database": "demo", "table": "events", "query_id": "write", "flush_query_id": null,
                "status": status, "queued_us": 1_000_000, "flushed_us": 2_000_000, "bytes": 42,
            } });
            part_of(ClickHouseIncident::AsyncInsertFailure, row)
        };
        assert_eq!(insert("ParsingError"), did_it, "the server can't read what it sent");
        assert_eq!(insert("FlushError"), QueryPart::HadTheTrouble);
        let view = |incident, code| {
            let row = serde_json::json!({ "kind": "view-event", "observation": {
                "node": "node", "database": "demo", "view_name": "demo.days", "view_target": "demo.totals",
                "initial_query_id": "write", "ended_us": 1_000_000, "view_duration_ms": 1_500, "exception_code": code,
                "outcome": if code == 0 { "QueryFinish" } else { "ExceptionWhileProcessing" }, "read_rows": 1,
                "written_rows": 0,
            } });
            part_of(incident, row)
        };
        assert_eq!(view(ClickHouseIncident::MaterializedViewFailure, 6), QueryPart::HadTheTrouble);
        let slow = view(ClickHouseIncident::SlowMaterializedView, 0);
        assert_eq!(slow, QueryPart::HadTheTrouble, "the view computed, and the insert only waited for it");
    }

    #[test]
    fn a_slower_query_and_its_run_say_the_same_about_its_part() {
        let parts = |recent_rows: u64| {
            let row = serde_json::json!({ "kind": "distributed-regression", "observation": {
                "node": "node", "database": "demo", "family": "7", "from_us": 1_000_000, "boundary_us": 901_000_000,
                "until_us": 1_801_000_000, "earlier_runs": 75, "recent_runs": 75, "earlier_ms": 75_000,
                "recent_ms": 225_000, "earlier_rows": 7_500, "recent_rows": recent_rows,
                "example": ["slow", 1_790_000_000, 1_795_000_000],
            } });
            let point: ClickHouseObservation = serde_json::from_value(row.clone()).unwrap();
            let asked = point.execution_lookup(&target()).unwrap();
            let times = [1_790_000_000..=1_790_000_000, 1_795_000_000..=1_795_000_000];
            assert_eq!(asked.times(), times, "the log of queries has the times of the run itself");
            let shown = recorded_meaning(&point, []).unwrap().statement.unwrap().part;
            [shown, part_of(ClickHouseIncident::DistributedQueryRegression, row)]
        };
        let did_it = QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition };
        assert_eq!(parts(22_500), [did_it, did_it], "each run read three times as many rows");
        assert_eq!(parts(7_500), [QueryPart::HadTheTrouble; 2], "one of the servers can have been slow");
    }

    #[test]
    fn a_late_replica_names_who_wrote_the_most_only_if_the_work_is_its_own() {
        let rows = [
            writer("1", "demo.events", 5),
            writer("2", "demo.events", 70),
            writer("3", "demo.others", 900),
            writer("4", "demo.events", 6),
            writer("5", "demo.events", 800),
        ];
        let named = |source: Option<&str>| {
            let late: ClickHouseObservation = serde_json::from_value(serde_json::json!({
                "kind": "replica", "observation": {
                    "node": "node", "database": "demo", "table": "events", "replica_name": "r1", "is_readonly": 0,
                    "is_session_expired": 0, "queue_size": 40, "oldest_seconds": 100, "absolute_delay": 400,
                    "read_seconds": 500,
                },
            }))
            .unwrap();
            // An older task of another table, and one of another replica of this table, say nothing about this one.
            let of_another = |spoil: fn(&mut ClickHouseReplicationTask)| {
                let mut task = task_of(90, Some("another"));
                let ClickHouseObservation::ReplicationTask(row) = &mut task else { unreachable!() };
                spoil(row);
                task
            };
            let tasks = [
                task_of(101, Some("newer")),
                task_of(100, source),
                of_another(|task| task.table = "others".into()),
                of_another(|task| task.replica_name = "r7".into()),
            ];
            let rows = rows.iter().cloned().chain(tasks).collect::<Vec<_>>();
            let meaning = recorded_meaning(&late, rows.iter().enumerate()).unwrap();
            let read = |mut message: Message| {
                culprit_model::redact::redact_message_values(&mut message, &|_| "hidden".to_owned());
                message.render()
            };
            let who = meaning.at_work.into_iter().map(|run| {
                assert_eq!(run.statement.part, QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition });
                (run.place, run.client.unwrap().user.unwrap().to_string(), read(run.measured.unwrap()))
            });
            (who.collect::<Vec<_>>(), read(meaning.mechanism.unwrap()))
        };
        let (who, said) = named(Some("r1"));
        let wrote = |family: &str, bytes: f64| {
            format!("Statement {family} wrote {}, counted before compression.", culprit_model::format::bytes(bytes))
        };
        let most = [(4, "5", 800.0), (1, "2", 70.0), (3, "4", 6.0)];
        assert_eq!(who, most.map(|(place, family, bytes)| (place, family.to_owned(), wrote(family, bytes))));
        assert!(said.ends_with("The oldest one comes from this replica itself."), "{said}");
        let (who, said) = named(Some("r2"));
        assert_eq!(who, []);
        assert!(said.ends_with("The oldest one comes from replica r2."), "{said}");
        for nobody_knows in [None, Some("")] {
            let (who, said) = named(nobody_knows);
            assert!(who.is_empty() && said.ends_with("of delay."), "{said}");
        }
    }

    #[test]
    fn a_table_with_too_many_parts_names_who_wrote_to_it_most_often() {
        let wrote = |family: &str, table: &str, executions: u64, failures: u64| {
            let mut row = writer(family, table, 1);
            let ClickHouseObservation::QueryFamily(counted) = &mut row else { unreachable!() };
            (counted.executions, counted.failures) = (executions, failures);
            row
        };
        let rows = [
            wrote("7", "demo.events", 900, 850),
            wrote("8", "demo.events", 4_000, 0),
            wrote("9", "demo.others", 9_000, 0),
            wrote("10", "demo.events", 60, 0),
            wrote("11", "demo.events", 2, 0),
        ];
        let named = |spoil: fn(&mut ClickHouseFailure)| {
            let mut failed = failed_insert();
            let ClickHouseObservation::Failure(row) = &mut failed else { unreachable!() };
            spoil(row);
            let at_work = recorded_meaning(&failed, rows.iter().enumerate()).unwrap().at_work;
            let said = at_work.into_iter().map(|run| {
                assert_eq!(run.statement.part, QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition });
                (run.place, run.measured.unwrap().render())
            });
            said.collect::<Vec<_>>()
        };
        let often = |family: &str, runs: &str| {
            let made = "Each one made at least one part, unless the server collected small inserts first.";
            format!("Runs of statement {family} that wrote to this table: {runs}. {made}")
        };
        // Most runs of the first one failed, and those made no part.
        assert_eq!(named(|_| ()), [(1, often("8", "4,000")), (3, often("10", "60")), (0, often("7", "50"))]);
        let in_a_view = |row: &mut ClickHouseFailure| {
            row.tables.push("demo.totals".into());
            row.total_tables = 2;
        };
        assert_eq!(named(in_a_view), [], "the view can be the one with too many parts");
        assert_eq!(named(|row| row.exception_name = "MEMORY_LIMIT_EXCEEDED".into()), []);
    }

    /// The trouble of a node, and the statements that were at work with it: family, user, threads and new parts. A family
    /// below 100 is from the log, and it still runs with 100 more.
    fn node_in_trouble(point: &ClickHouseObservation, statements: &[(u64, &str, u64, u64)]) -> RecordedMeaning {
        // From 100 on they still run.
        let of_all = |still_runs: bool, of: fn(&(u64, &str, u64, u64)) -> u64| {
            statements.iter().filter(|one| (one.0 >= 100) == still_runs).map(of).sum::<u64>()
        };
        let rows = statements.iter().map(|one| {
            let all = [of_all(one.0 >= 100, |one| one.2), of_all(one.0 >= 100, |one| one.3)];
            node_statement(one.0, one.1, [one.2, one.3], all)
        });
        let rows = rows.collect::<Vec<_>>();
        assert!(rows.iter().all(ClickHouseObservation::is_valid));
        recorded_meaning(point, rows.iter().enumerate()).unwrap()
    }

    fn named(meaning: &RecordedMeaning) -> Vec<(usize, &str, &str)> {
        let runs = meaning.at_work.iter().map(|run| {
            assert_eq!(run.statement.part, QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition });
            let user = run.client.as_ref().unwrap().user.as_deref().unwrap();
            (run.place, run.statement.identity.query_id.as_str(), user)
        });
        runs.collect()
    }

    fn busy_workers() -> ClickHouseObservation {
        let minute = |minute: i64| {
            serde_json::json!({
                "minute": 1_800_000_000 - minute * 60, "wait_us": 60_000_000, "scheduled_jobs": 200, "intervals": 58,
            })
        };
        let minutes = [5, 4, 3, 2, 1].map(minute);
        serde_json::from_value(serde_json::json!({ "kind": "worker-pool-window", "observation": {
            "node": "node", "until_minute": 1_800_000_000, "minutes": minutes,
        } }))
        .unwrap()
    }

    #[test]
    fn a_node_in_trouble_names_the_statements_that_had_the_most_of_what_it_lacks() {
        let growing: ClickHouseObservation = serde_json::from_value(serde_json::json!({
            "kind": "node-pressure", "observation": {
                "node": "node", "database": "demo", "metric": "replicated-merge-queue", "first_minute": 1_800_000_000,
                "values": [10.0, 12.0, 14.0, 16.0, 18.0],
            },
        }))
        .unwrap();
        let statements =
            [(1, "etl", 300, 60), (2, "shop", 90, 30), (3, "app", 10, 10), (101, "etl", 100, 0), (102, "app", 500, 0)];
        let threads = node_in_trouble(&busy_workers(), &statements);
        // Two users can send the same statement. What one of them ran before and still runs counts together.
        assert_eq!(named(&threads), [(4, "2", "app"), (0, "1", "etl")], "the shop had 9% of the threads");
        let times =
            threads.at_work.iter().map(|run| (run.started_at.as_str(), run.ended_at.as_str())).collect::<Vec<_>>();
        assert_eq!(times[1], ("1970-01-01T00:00:01.000001Z", "1970-01-01T00:00:09.000101Z"));
        let said = |meaning: &RecordedMeaning| {
            meaning.at_work.iter().map(|run| run.measured.as_ref().unwrap().render()).collect::<Vec<_>>()
        };
        assert_eq!(
            said(&threads),
            [
                "Statement 2 had 50% of the time of all threads that worked for statements.",
                "Statement 1 had 40% of the time of all threads that worked for statements.",
            ]
        );
        let parts = node_in_trouble(&growing, &statements);
        assert_eq!(named(&parts), [(0, "1", "etl"), (1, "2", "shop"), (2, "3", "app")]);
        assert_eq!(said(&parts)[0], "Statement 1 made 60% of all parts that statements made on this node.");
        let many = [1, 2, 3, 4].map(|family| (family, "etl", 25, 0));
        assert_eq!(node_in_trouble(&busy_workers(), &many).at_work.len(), 3);
        assert!(node_in_trouble(&growing, &many).at_work.is_empty(), "nobody made a part");
        assert!(node_in_trouble(&busy_processors(), &statements).at_work.is_empty(), "it isn't about the threads");
    }

    /// A trouble of the node that no statement is named for.
    fn busy_processors() -> ClickHouseObservation {
        serde_json::from_value(serde_json::json!({ "kind": "node-pressure", "observation": {
            "node": "node", "database": "demo", "metric": "quota-cpu", "first_minute": 1_800_000_000,
            "values": [0.9, 0.9, 0.9, 0.9, 0.9],
        } }))
        .unwrap()
    }

    const TOO_BUSY: &str =
        "The log was too busy to name statements that have already ended. It has more than this read may go over.";

    #[test]
    fn a_table_that_sends_nothing_names_who_stopped_it() {
        let queue = |table: &str| -> ClickHouseObservation {
            serde_json::from_value(serde_json::json!({ "kind": "distributed-queue", "observation": {
                "node": "node", "database": "demo", "table": table, "queue_id": "ab".repeat(32), "is_blocked": 1,
                "error_count": 0, "data_files": 4, "data_compressed_bytes": 1, "last_error_seconds": 0,
            } }))
            .unwrap()
        };
        let stops = [sending_stop("orders", "ops"), sending_stop("events", "deploy")];
        assert!(stops.iter().all(ClickHouseObservation::is_valid));
        let who = |table: &str| {
            let named = recorded_meaning(&queue(table), stops.iter().enumerate()).unwrap().at_work;
            let who = |run: RecordedRun| (run.statement.part, run.client.unwrap().user.unwrap().to_string());
            named.into_iter().map(who).collect::<Vec<_>>()
        };
        assert_eq!(who("events"), [(QueryPart::AskedForIt, "deploy".into())]);
        assert!(who("else").is_empty());
        let not_read = |stop: CollectionStop| {
            let read =
                StateSourceCoverage::unavailable(SendingStops::READ.source.name.into(), stop.error().code, Some(stop));
            unread_work(&queue("events"), &[], &[read]).iter().map(Message::render).collect::<Vec<_>>()
        };
        assert_eq!(not_read(CollectionStop::TimedOut), [CollectionStop::TimedOut.message().render()]);
        assert_eq!(not_read(CollectionStop::RowLimit), [TOO_BUSY]);
        // Without the whole log, nobody can say that it has no such statement.
        let since = UnreadLog::Before { time: "2026-01-02T03:04:00Z".into() };
        let part =
            StateSourceCoverage::collected(SendingStops::READ.source.name.into(), 0).with_unread_log(Some(since));
        let part = [part];
        let said = unread_work(&queue("else"), &[], &part).iter().map(Message::render).collect::<String>();
        assert!(said.contains("Older entries were left out"), "{said}");
        let part = StateSourceCoverage::collected(SendingStops::READ.source.name.into(), 0)
            .with_part(Some(SourcePart::Because(WhyPartial::NotUnderstood)));
        let part = [part];
        let said = unread_work(&queue("else"), &[], &part).iter().map(Message::render).collect::<Vec<_>>();
        let nobody = "Culprit couldn't read a statement about the sending of distributed tables. So nobody can say who \
                      stopped this one.";
        assert_eq!(said, [nobody]);
        let named = recorded_meaning(&queue("events"), stops.iter().enumerate()).unwrap().at_work;
        assert!(unread_work(&queue("events"), &named, &part).is_empty(), "the newest one is all that there is");
    }

    #[test]
    fn a_node_in_trouble_says_why_it_names_nobody() {
        let read = |source: &str| StateSourceCoverage::collected(source.into(), 0);
        let late = StateSourceCoverage::unavailable(
            NodeStatements::READ.source.name.into(),
            CollectionStop::TimedOut.error().code,
            Some(CollectionStop::TimedOut),
        );
        let said = |point: &ClickHouseObservation, sources: &[StateSourceCoverage]| {
            unread_work(point, &[], sources).iter().map(Message::render).collect::<Vec<_>>()
        };
        let sources = [read("system.metric_log"), late, read(RunningStatements::READ.source.name)];
        assert_eq!(said(&busy_workers(), &sources), [CollectionStop::TimedOut.message().render()]);
        assert!(said(&busy_workers(), &sources[2..]).is_empty(), "it was read, and nobody was there");
        assert!(said(&busy_processors(), &sources).is_empty());
        let broken =
            StateSourceCoverage::unavailable(RunningStatements::READ.source.name.into(), ErrorCode::QueryFailed, None);
        let why =
            "The server gave no answer for system.processes.node-statements. It could have shown who was at work.";
        assert_eq!(said(&busy_workers(), &[broken]), [why]);
        for limit in [CollectionStop::RowLimit, CollectionStop::ByteLimit] {
            let code = limit.error().code;
            let refused = StateSourceCoverage::unavailable(NodeStatements::READ.source.name.into(), code, Some(limit));
            assert_eq!(said(&busy_workers(), &[refused]), [TOO_BUSY]);
        }
        // The statements of the last minute can be others than those of all five.
        let since = UnreadLog::Before { time: "2026-01-02T03:04:00Z".into() };
        let minute = read(NodeStatements::READ.source.name).with_unread_log(Some(since));
        let [since] = &said(&busy_workers(), &[minute])[..] else { panic!("one reason") };
        assert!(since.contains("since 2026-01-02T03:04:00Z") && since.contains("other statements can have"), "{since}");
    }

    #[test]
    fn replay_cannot_recover_a_database_scope_that_lacks_the_original_node() {
        let condition =
            ClickHouseOriginalCondition { incident: ClickHouseIncident::PartsLimit, subject: Some("a".repeat(64)) };
        for (node, expected) in [(Some("node-a".into()), true), (None, false)] {
            let target = CollectionTarget::Database(DatabaseIdentity {
                incarnation: Some("lifetime".into()),
                ..DatabaseIdentity::server(culprit_clickhouse_portable::ID, "demo", "demo.invalid", 8123, node)
            });
            let source = CLICKHOUSE_OPERATIONAL_SOURCE;
            let partition = SourcePartition::Target;
            assert_eq!(diagnostic_measurement(&target, &partition, source).is_some(), expected);
            let kept = |measured| {
                ClickhouseConditionFamily::Operational.qualify(&target, &partition, source) == Ok(measured)
                    && condition.fits_measurement(measured)
            };
            assert_eq!(kept(MeasurementScope::Database), expected);
            assert!(!kept(MeasurementScope::Node));
        }
    }

    #[test]
    fn a_failed_query_has_the_text_that_the_same_capture_has_of_its_family() {
        let failed = failed_insert();
        let another_database = |mut row: ClickHouseObservation| {
            let ClickHouseObservation::QueryFamily(row_of) = &mut row else { unreachable!() };
            row_of.database = "other".into();
            row
        };
        let insert = "INSERT INTO events SELECT * FROM numbers(10)";
        let shown = |others: &[ClickHouseObservation]| {
            let others = others.iter().enumerate().map(|(place, row)| (place + 1, row));
            let named = recorded_meaning(&failed, others).unwrap().statement.unwrap();
            assert_eq!((named.identity.query_id.as_str(), named.part), ("7", QueryPart::HadTheTrouble));
            named.text.map(|(place, text)| (place, text.whole_text().unwrap().to_owned()))
        };
        assert_eq!(shown(&[family("8", "SELECT 1"), family("7", insert)]).unwrap().0, 2);
        assert!(shown(&[family("7", insert)]).unwrap().1.starts_with("INSERT INTO events"));
        assert_eq!(shown(&[family("8", insert), another_database(family("7", insert))]), None);
        assert_eq!(full_disk().query(), None, "it isn't about a query");
        let asked = failed.execution_lookup(&target()).unwrap();
        let run = recorded_run(ClickHouseIncident::PartsLimit, &asked, &failed, 0);
        assert!(run.is_none(), "it isn't the answer about a run");
    }
}
