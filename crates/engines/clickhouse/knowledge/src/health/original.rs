//! Incident wording from the owner's authenticated native rows.
use crate::{
    evidence::{
        ClickHouseIncident, ClickHouseInsertFailures, ClickHouseInvestigation, ClickHouseObservation, OperationalSource,
    },
    health::check::DECLARATION,
};
use culprit_check_kit::incident_limit::RecordedTrouble;
use culprit_model::i18n::ReportText;
use culprit_model::{
    CheckId, DatabaseIdentity, DatabaseLocation, EngineId, FindingId, MeasurementScope, NativeQueryIdentity,
    SharedResourceKind, StateSourceCoverage,
    finding::QueryRef,
    i18n::{Message, MessageValue},
    ids::valid_evidence_key,
    plan::DefinitionPayload,
    valid_digest,
};
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, SourcePartition, recipes::Trigger};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_CONTEXT_REFERENCES: usize = 6;

pub struct OriginalMeaning {
    pub words: IncidentWords,
    pub context: Vec<Context>,
}

/// One verified original with its own clock and coverage. Family totals can overlap another original.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_clickhouse_portable::ID)]
pub struct WindowClickHouseCapture {
    pub original: DiagnosticCaptureRef,
    pub observed_from: String,
    pub observed_until: String,
    pub read_complete: bool,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<ClickHouseObservation>,
}

pub struct Context {
    pub position: usize,
    pub label: ReportText,
}

pub struct Representative<'a> {
    pub position: usize,
    pub identity: NativeQueryIdentity,
    pub sql: &'a DefinitionPayload,
}

pub struct IncidentWords {
    pub title: Message,
    pub mechanism: Message,
    pub action: Message,
    pub verify: Message,
}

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

    pub fn declared(&self) -> RecordedTrouble {
        RecordedTrouble {
            limit: self.incident.incident_limit(),
            responsible: self.incident.responsible(),
            trigger: Trigger::Own(self.incident.own_trigger()),
        }
    }

    pub fn investigation_label(&self) -> Message {
        self.incident.followup()
    }

    pub fn allows_recorded_execution(&self) -> bool {
        self.subject.is_some() && self.incident.has_execution_lookup()
    }

    pub fn fits_measurement(&self, measured: MeasurementScope) -> bool {
        measured == if self.incident.is_shared_node() { MeasurementScope::Node } else { MeasurementScope::Database }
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

impl crate::reads::QualifiedOperationalPoint<'_> {
    pub fn incident(&self) -> Option<ClickHouseOriginalCondition> {
        ClickHouseOriginalCondition::from_observation(self.point())
    }
}

/// Check the declared owner of a baseline original without resolving an engine from a saved ID.
pub fn owns_operational_source(owner: &EngineId, source: &str) -> bool {
    *owner == culprit_clickhouse_portable::ID && OperationalSource::from_name(source).is_some()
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

/// Render one incident for the original's archived explanation.
fn words(point: &ClickHouseObservation, incident: ClickHouseIncident) -> IncidentWords {
    IncidentWords {
        title: incident.title(),
        mechanism: shared_message(point.summary_message()),
        action: incident.followup(),
        verify: shared_message(verification(point)),
    }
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

/// Interpret the selected original and the qualified rows from that same capture.
/// Positions are carried back to the host so it can issue references to the original receipts.
pub fn explain_original<'a>(
    point: &ClickHouseObservation,
    context: impl IntoIterator<Item = (usize, &'a ClickHouseObservation)>,
) -> Option<OriginalMeaning> {
    let words = words(point, point.incident()?);
    let context = context
        .into_iter()
        .filter_map(|(position, sibling)| Some(Context { position, label: context_label(point, sibling)? }))
        .take(MAX_CONTEXT_REFERENCES)
        .collect();
    Some(OriginalMeaning { words, context })
}

pub fn supports_finding(point: &ClickHouseObservation, check: &CheckId, id: &FindingId) -> bool {
    if check == &crate::disk_space::DECLARATION.id {
        return crate::disk_space::supports_finding(point, id);
    }
    check == &DECLARATION.id
        && point
            .incident_subject()
            .and_then(|subject| FindingId::new(check, &subject).ok())
            .is_some_and(|expected| id == &expected)
}

/// Open the one recorded family that represents the finding within its own qualified capture.
pub fn representative<'a>(
    queries: &[QueryRef],
    rows: impl IntoIterator<Item = (usize, &'a ClickHouseObservation)>,
) -> Option<Representative<'a>> {
    let [query] = queries else { return None };
    rows.into_iter().find_map(|(position, point)| {
        let ClickHouseObservation::QueryFamily(family) = point else { return None };
        (family.family == query.id).then(|| Representative {
            position,
            identity: NativeQueryIdentity { query_id: family.family.clone(), qualifiers: point.identity().qualifiers },
            sql: &family.sample,
        })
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
                runs = MessageValue::Count(family.executions as f64),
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
            parts = MessageValue::Count(row.active_parts as f64)
        ),
        ClickHouseObservation::Merge(row) => culprit_model::message!(
            "provider.clickhouse.context_merge",
            part = MessageValue::private_engine_text(&row.result_part_name)
        ),
        ClickHouseObservation::Replica(row) => culprit_model::message!(
            "provider.clickhouse.context_replica",
            replica = row.replica_name.as_str(),
            tasks = MessageValue::Count(row.queue_size as f64)
        ),
        ClickHouseObservation::Mutation(row) => culprit_model::message!(
            "provider.clickhouse.context_mutation",
            mutation = row.mutation_id.as_str(),
            parts = MessageValue::Count(row.parts_to_do as f64)
        ),
        _ => return None,
    };
    Some(culprit_model::message!(
        "provider.clickhouse.context_table",
        table = crate::evidence::table_argument(table),
        observation = record
    ))
}

/// The two retained operational source keys are reserved for this owner's own records.
pub fn owns_operational_meaning(key: &culprit_protocol::MeaningKey) -> culprit_model::Result<bool> {
    if OperationalSource::from_name(key.source.as_str()).is_none()
        || key.stream != culprit_protocol::TelemetryStream::OperationalSamples
        || key.dataset != "operational"
    {
        return Ok(false);
    }
    if !owns_operational_source(&key.owner, key.source.as_str()) {
        return Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
    }
    Ok(true)
}

#[cfg(test)]
mod meaning_key_tests {
    use super::{
        ClickHouseIncident, ClickHouseOriginalCondition, MeasurementScope, diagnostic_measurement,
        owns_operational_meaning,
    };
    use crate::evidence::{CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE};
    use crate::own_conditions::ClickhouseConditionFamily;
    use culprit_check_kit::own_conditions::ConditionFamily;
    use culprit_model::{DatabaseIdentity, EngineId, ErrorDetail, SourceId, error_detail::DeliveryProblem};
    use culprit_protocol::{CollectionTarget, MeaningKey, SourcePartition, TelemetryStream};

    #[test]
    fn archived_operational_meaning_reserves_both_exact_source_keys_for_their_owner() {
        for source in [CLICKHOUSE_OPERATIONAL_SOURCE, CLICKHOUSE_NODE_SOURCE] {
            let mut key = MeaningKey {
                owner: culprit_clickhouse_portable::ID,
                stream: TelemetryStream::OperationalSamples,
                dataset: "operational".into(),
                source: SourceId::parse(source).unwrap(),
            };
            assert!(owns_operational_meaning(&key).unwrap());
            key.owner = EngineId::from_static("foreign-owner");
            let error = owns_operational_meaning(&key).unwrap_err();
            assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
            key.owner = culprit_clickhouse_portable::ID;
            key.dataset = "current-request-work".into();
            assert!(!owns_operational_meaning(&key).unwrap());
        }
    }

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
}
