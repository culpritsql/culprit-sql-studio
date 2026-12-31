//! Incident wording from the owner's authenticated native rows.
use crate::evidence::{
    ClickHouseIncident, ClickHouseInsertFailures, ClickHouseInvestigation, ClickHouseObservation, OperationalSource,
};
use chrono::{DateTime, Utc};
use culprit_check_kit::{
    incident_limit::DeclaredTrouble,
    own_conditions::{MeantStatement, RecordedMeaning, RecordedRun},
};
use culprit_model::{
    DatabaseIdentity, DatabaseLocation, MeasurementScope, NativeQueryIdentity, SharedResourceKind,
    i18n::{Message, MessageValue, ReportText},
    ids::valid_evidence_key,
    valid_digest,
};
use culprit_protocol::{CollectionTarget, SourcePartition, diagnostic_revision::TroubleOf, recipes::Trigger};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_CONTEXT_REFERENCES: usize = 6;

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
        MeantStatement { identity, part: incident.part_of_the_query(), text }
    });
    let beside = others.iter().filter_map(|(place, other)| Some((*place, context_label(point, other)?)));
    Some(RecordedMeaning {
        title: (words.title)(),
        mechanism: Some(shared_message(point.summary_message())),
        action: (words.next_step)(),
        verify: shared_message(verification(point)),
        beside: beside.take(MAX_CONTEXT_REFERENCES).collect(),
        statement,
    })
}

/// What the log says about the one run that an incident of this kind happened to. `None` for every other row.
pub fn recorded_run(incident: ClickHouseIncident, point: &ClickHouseObservation, place: usize) -> Option<RecordedRun> {
    let ClickHouseObservation::Execution(run) = point else { return None };
    let at = |us| DateTime::<Utc>::from_timestamp_micros(us).map(crate::reads::instant);
    let text = run.statement.clone().map(|text| (place, text));
    Some(RecordedRun {
        place,
        statement: MeantStatement { identity: point.query()?, part: incident.part_of_the_query(), text },
        client: run.client.clone(),
        started_at: at(run.focus.started_us)?,
        ended_at: at(run.focus.ended_us)?,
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
        ClickHouseObservation::Failure(failure) => failure.tables.contains(&format!("{}.{}", failure.database, table)),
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
        ClickHouseIncident, ClickHouseObservation, ClickHouseOriginalCondition, MeasurementScope,
        diagnostic_measurement, recorded_meaning, recorded_run,
    };
    use crate::evidence::{CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE};
    use crate::own_conditions::ClickhouseConditionFamily;
    use crate::test_capture::{failed_insert, family, full_disk};
    use culprit_check_kit::own_conditions::ConditionFamily;
    use culprit_model::{DatabaseIdentity, finding::QueryPart};
    use culprit_protocol::{CollectionTarget, SourcePartition};

    #[test]
    fn a_database_original_needs_its_named_family_even_with_an_exact_target() {
        let target = CollectionTarget::Database(DatabaseIdentity {
            incarnation: Some("lifetime".into()),
            ..DatabaseIdentity::server(
                culprit_clickhouse_portable::ID,
                "demo",
                "demo.invalid",
                8123,
                Some("node".into()),
            )
        });
        let measure = |source| diagnostic_measurement(&target, &SourcePartition::Target, source);
        assert_eq!(measure(CLICKHOUSE_OPERATIONAL_SOURCE), Some(MeasurementScope::Database));
        assert_eq!(measure(CLICKHOUSE_NODE_SOURCE), None);
        assert_eq!(measure("unrelated-source"), None);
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
        assert!(recorded_run(ClickHouseIncident::PartsLimit, &failed, 0).is_none(), "it isn't the answer about a run");
    }
}
