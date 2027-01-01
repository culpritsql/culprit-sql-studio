use culprit_check_kit::incident_limit::Extent;
use culprit_model::{MeasurementScope, Result, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{CURRENT_REQUEST_WORK, ClickHouseInvestigation, ClickHouseObservation, CurrentRequestWork, identity_key};

/// The ClickHouse payload carried by the host's tagged evidence envelope.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = culprit_clickhouse_portable::ID)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub enum ClickhouseFact {
    Observation(Box<ClickHouseObservation>),
    CurrentRequestWork(Box<CurrentRequestWork>),
    ClickHouseInvestigationScope { focus: Box<ClickHouseInvestigation> },
}

/// A native sample whose identity was validated at the read that produced it.
pub struct CapturedFact {
    source: &'static str,
    key: String,
    fact: ClickhouseFact,
}

impl CapturedFact {
    pub fn new(source: &'static str, fact: ClickhouseFact) -> Result<Self> {
        let key = fact.capture_key(source)?;
        Ok(Self { source, key, fact })
    }

    pub(crate) fn observation(&self) -> Option<&ClickHouseObservation> {
        self.fact.observation()
    }

    pub fn into_parts(self) -> (&'static str, String, ClickhouseFact) {
        (self.source, self.key, self.fact)
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublishedScope<Snapshot> {
    ClickHouseInvestigation { snapshot: Snapshot, focus_key: String },
}

impl ClickhouseFact {
    pub fn observation(&self) -> Option<&ClickHouseObservation> {
        match self {
            Self::Observation(row) => Some(row),
            Self::CurrentRequestWork(_) | Self::ClickHouseInvestigationScope { .. } => None,
        }
    }

    /// What this row adds to the trouble that it shows.
    pub fn incident_extent(&self) -> Extent {
        let Self::Observation(row) = self else { return Extent::default() };
        row.incident_extent()
    }

    pub fn investigation(&self) -> Option<&ClickHouseInvestigation> {
        match self {
            Self::ClickHouseInvestigationScope { focus } => Some(focus.as_ref()),
            Self::Observation(_) | Self::CurrentRequestWork(_) => None,
        }
    }

    pub fn investigation_key(&self) -> Result<Option<String>> {
        self.investigation().map(ClickHouseInvestigation::key).transpose()
    }

    /// Publish only the validated focus digest alongside the host's public snapshot header.
    pub(crate) fn published_investigation<Snapshot: Serialize>(
        &self,
        snapshot: Snapshot,
    ) -> Result<Option<impl Serialize>> {
        Ok(self.investigation_key()?.map(|focus_key| PublishedScope::ClickHouseInvestigation { snapshot, focus_key }))
    }

    fn sample_key(&self) -> Result<String> {
        match self {
            Self::Observation(point) => identity_key(&point.identity()),
            Self::CurrentRequestWork(point) => point.key(),
            Self::ClickHouseInvestigationScope { .. } => Err(CollectionStop::InvalidPage.error()),
        }
    }

    fn sample_source(&self) -> Option<&'static str> {
        match self {
            Self::Observation(point) => Some(point.source_name()),
            Self::CurrentRequestWork(_) => Some(CURRENT_REQUEST_WORK.source()),
            Self::ClickHouseInvestigationScope { .. } => None,
        }
    }

    /// Validate the payload against the read that produced it and return its native row key.
    pub fn capture_key(&self, source: &str) -> Result<String> {
        use culprit_protocol::SamplePayload;
        if !self.valid_sample_from(source) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.sample_key()
    }

    pub fn redact_sample(&mut self) {
        match self {
            Self::Observation(point) => match point.as_mut() {
                ClickHouseObservation::QueryFamily(row) => row.redact_statement(),
                ClickHouseObservation::Execution(row) => row.redact_statement(),
                ClickHouseObservation::NodeStatement(row) | ClickHouseObservation::RunningStatement(row) => {
                    row.redact_statement()
                }
                ClickHouseObservation::SendingStop(row) => row.redact_statement(),
                // Names, IDs, states, clocks and counts. An exception has its name without its message.
                ClickHouseObservation::NodeMinute(_)
                | ClickHouseObservation::NodePressure(_)
                | ClickHouseObservation::WorkerPoolWindow(_)
                | ClickHouseObservation::ActivityMinute(_)
                | ClickHouseObservation::DiskSpace(_)
                | ClickHouseObservation::PartsMinute(_)
                | ClickHouseObservation::QuerySample(_)
                | ClickHouseObservation::ViewEvent(_)
                | ClickHouseObservation::WorkerExecution(_)
                | ClickHouseObservation::DistributedRegression(_)
                | ClickHouseObservation::ExecutionPressure(_)
                | ClickHouseObservation::Failure(_)
                | ClickHouseObservation::PlanComparison(_)
                | ClickHouseObservation::Replica(_)
                | ClickHouseObservation::ReplicationTask(_)
                | ClickHouseObservation::DistributedQueue(_)
                | ClickHouseObservation::AsyncInsert(_) => {}
                // Their rows are joined by partition and part, so the archive keeps both. A shared report hides them.
                ClickHouseObservation::PartEvent(_)
                | ClickHouseObservation::PartRetention(_)
                | ClickHouseObservation::Parts(_)
                | ClickHouseObservation::PartLimit(_)
                | ClickHouseObservation::Merge(_)
                | ClickHouseObservation::Mutation(_) => {}
            },
            Self::CurrentRequestWork(point) => point.redact_statement(),
            Self::ClickHouseInvestigationScope { .. } => {}
        }
    }

    pub fn withdraw_for_sharing(
        &mut self,
        hidden: &mut culprit_model::redact::HiddenValues,
    ) -> culprit_protocol::redact::FactShareDisposition {
        use culprit_protocol::redact::FactShareDisposition;
        match self.redact_snapshot_observation(hidden) {
            Ok(()) => FactShareDisposition::Keep,
            Err(_) => FactShareDisposition::DropAndRecordUnavailable {
                order: 0,
                source: super::SCAN_OBSERVATION_SOURCE,
                message: culprit_model::message!("collection.invalid_source"),
            },
        }
    }

    pub fn redact_snapshot_observation(&mut self, hidden: &mut culprit_model::redact::HiddenValues) -> Result<()> {
        match self {
            Self::Observation(point) => point.redact_for_sharing(hidden)?,
            Self::CurrentRequestWork(point) => point.redact_for_sharing()?,
            Self::ClickHouseInvestigationScope { focus } => {
                if !focus.is_valid() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                culprit_model::redact::redact_identity(&mut focus.target);
                focus.request.redact_for_sharing();
                if let Some(earlier) = &mut focus.earlier_request {
                    earlier.redact_for_sharing();
                }
            }
        }
        Ok(())
    }

    pub fn record_definitions<'a>(&'a self, fields: &mut culprit_protocol::DefinitionFields<'a, '_>) {
        use culprit_protocol::DefinitionContentKind::Sql;
        match self {
            Self::Observation(point) => match point.as_ref() {
                ClickHouseObservation::QueryFamily(row) => fields.add(Sql, "observation/sample", &row.sample),
                ClickHouseObservation::NodeStatement(row) | ClickHouseObservation::RunningStatement(row) => {
                    fields.add(Sql, "observation/sample", &row.sample)
                }
                ClickHouseObservation::SendingStop(row) => fields.add(Sql, "observation/sample", &row.sample),
                ClickHouseObservation::Execution(row) => {
                    if let Some(statement) = &row.statement {
                        fields.add(Sql, "observation/statement", statement);
                    }
                }
                // None of these has SQL.
                ClickHouseObservation::NodeMinute(_)
                | ClickHouseObservation::NodePressure(_)
                | ClickHouseObservation::WorkerPoolWindow(_)
                | ClickHouseObservation::ActivityMinute(_)
                | ClickHouseObservation::DiskSpace(_)
                | ClickHouseObservation::PartsMinute(_)
                | ClickHouseObservation::QuerySample(_)
                | ClickHouseObservation::ViewEvent(_)
                | ClickHouseObservation::WorkerExecution(_)
                | ClickHouseObservation::DistributedRegression(_)
                | ClickHouseObservation::ExecutionPressure(_)
                | ClickHouseObservation::Failure(_)
                | ClickHouseObservation::PlanComparison(_)
                | ClickHouseObservation::Replica(_)
                | ClickHouseObservation::ReplicationTask(_)
                | ClickHouseObservation::DistributedQueue(_)
                | ClickHouseObservation::AsyncInsert(_)
                | ClickHouseObservation::PartEvent(_)
                | ClickHouseObservation::PartRetention(_)
                | ClickHouseObservation::Parts(_)
                | ClickHouseObservation::PartLimit(_)
                | ClickHouseObservation::Merge(_)
                | ClickHouseObservation::Mutation(_) => {}
            },
            Self::CurrentRequestWork(row) => fields.add(Sql, "statement", &row.statement),
            Self::ClickHouseInvestigationScope { .. } => {}
        }
    }

    pub fn current_request_work(&self) -> Option<&CurrentRequestWork> {
        if let Self::CurrentRequestWork(point) = self { Some(point) } else { None }
    }
}

impl culprit_protocol::SamplePayload for ClickhouseFact {
    fn sample_scope(&self) -> MeasurementScope {
        match self {
            Self::Observation(_) => MeasurementScope::Server,
            Self::CurrentRequestWork(_) | Self::ClickHouseInvestigationScope { .. } => MeasurementScope::Database,
        }
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        self.sample_source() == Some(source)
            && match self {
                Self::Observation(point) => point.is_valid(),
                Self::CurrentRequestWork(point) => point.is_valid(),
                Self::ClickHouseInvestigationScope { .. } => false,
            }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        self.sample_key().is_ok_and(|expected| key == expected)
    }

    fn is_named_by_its_read(&self) -> bool {
        false
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evidence::{
        ClickHouseProcessInterval, RequestCounters, RequestWorkScope, clickhouse_running_actor,
        clickhouse_running_statement,
    };
    use crate::reads::source_id::CLICKHOUSE_LIVE;
    use culprit_model::{
        Counter, EngineId,
        engine_owners::{EngineOwners, OwnerVisitor, OwnerWalkError},
        plan::{DefinitionPayload, PayloadUnavailable},
    };

    pub(crate) fn request_work() -> CurrentRequestWork {
        let actor = clickhouse_running_actor("reader", "client-query", "75000000").unwrap();
        CurrentRequestWork {
            observed_at: "2026-01-02T03:04:05Z".into(),
            statement_identity: clickhouse_running_statement(&actor).unwrap(),
            actor,
            database: "examples".into(),
            scope: RequestWorkScope::SessionDatabase,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            work: RequestCounters {
                elapsed_us: Counter::new(30_000_000),
                read_rows: Counter::new(32),
                read_bytes: Counter::new(9_007_199_254_740_993),
                written_rows: Counter::new(0),
                written_bytes: Counter::new(0),
                memory_bytes: Some(Counter::new(0)),
                cpu_us: None,
                slept_us: None,
            },
            interval: ClickHouseProcessInterval { before_seconds: 100, after_seconds: 100 },
        }
    }

    #[test]
    fn current_request_capture_keeps_exact_owner_source_and_wire_key() {
        let point = request_work();
        let legacy_key_bytes =
            serde_json::to_vec(&(&point.actor, &point.statement_identity, &point.database, "session-database"))
                .unwrap();
        let expected_key = super::super::digest(&legacy_key_bytes);
        let fact = ClickhouseFact::CurrentRequestWork(Box::new(point));
        assert_eq!(<ClickhouseFact as EngineOwners<EngineId>>::FIXED_OWNER, Some(culprit_clickhouse_portable::ID));
        assert_eq!(OwnerVisitor::walk(&fact, &mut |id| *id == culprit_clickhouse_portable::ID), Ok(()));
        assert_eq!(OwnerVisitor::walk(&fact, &mut |_| false), Err(OwnerWalkError::Refused));
        assert_eq!(fact.capture_key(CLICKHOUSE_LIVE).unwrap(), expected_key);
        assert!(fact.capture_key("system.query_log").is_err());

        let mut wire = serde_json::to_value(&fact).unwrap();
        assert_eq!(wire["kind"], "current-request-work");
        assert_eq!(wire["data"]["scope"], "session-database");
        assert_eq!(wire["data"]["work"]["read_bytes"], "9007199254740993");
        assert_eq!(wire["data"]["work"]["memory_bytes"], "0");
        assert!(wire["data"]["work"]["cpu_us"].is_null());
        let reopened: ClickhouseFact = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(reopened, fact);
        assert_eq!(reopened.capture_key(CLICKHOUSE_LIVE).unwrap(), expected_key);
        wire["data"]["work"]["read_bytes"] = serde_json::json!("09");
        assert!(serde_json::from_value::<ClickhouseFact>(wire).is_err());
    }

    #[test]
    fn current_request_capture_rejects_a_reused_request_outside_its_proven_lifetime() {
        let mut point = request_work();
        assert!(point.is_valid());
        point.interval = ClickHouseProcessInterval { before_seconds: 120, after_seconds: 120 };
        assert!(!point.is_valid());
        let fact = ClickhouseFact::CurrentRequestWork(Box::new(point));
        assert_eq!(
            culprit_model::error_detail::CollectionStop::from_error(&fact.capture_key(CLICKHOUSE_LIVE).unwrap_err()),
            CollectionStop::InvalidPage,
        );
    }
}
