//! Export identity excludes delivery attempts, redaction, endpoint aliases and observation timestamps.
use super::{
    CaptureIdentity, CollectionDescription, DatabaseIdentity, NativeRecordIdentity, SourceObservation, SourcePartition,
    TelemetryRecord, TelemetryStream, canonical_time, digest, valid_digest, valid_key,
};
use crate::Result;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const EXPORT_FORMAT_VERSION: u32 = 92;
pub const REPRESENTATION_VERSION: u32 = 4;
pub(super) use super::primitives::{parse_utc_instant, valid_utc_instant};

impl CollectionDescription {
    /// Stable grouping for the latest complete observation set. Captured scopes retain native generations.
    pub fn logical_source_id(&self) -> Result<String> {
        if !self.partition.is_valid_for(&self.target) {
            return Err(crate::locate_error!(super::CollectionStop::InvalidPage.error()));
        }
        match &self.partition {
            SourcePartition::Target => target_scoped_id("logical-source-v1", &self.target, &self.source, &()),
            SourcePartition::InstanceLocal { member, .. } => {
                target_scoped_id("logical-source-v1", &self.target, &self.source, &("instance-local", member))
            }
        }
    }
    pub fn scoped_id(&self, domain: &str, identity: &impl Serialize) -> Result<String> {
        if !self.partition.is_valid_for(&self.target) {
            return Err(crate::locate_error!(super::CollectionStop::InvalidPage.error()));
        }
        match &self.observation {
            SourceObservation::Activity { snapshot, header: None, scope: None } => source_scoped_id(
                domain,
                self,
                &activity_identity(&snapshot.epoch, snapshot.population, snapshot.scope, identity),
            ),
            _ => match self.observation.range()? {
                super::TelemetryRange::Focused { key } => source_scoped_id(domain, self, &(key, identity)),
                _ => source_scoped_id(domain, self, identity),
            },
        }
    }

    fn point_record_id(&self, domain: &str, capture: &CaptureIdentity, identity: &impl Serialize) -> Result<String> {
        if self.is_partition_qualified() {
            self.scoped_id(domain, identity)
        } else {
            self.scoped_id(domain, &(capture, identity))
        }
    }
    pub fn captured_range(&self) -> Result<super::CapturedRange> {
        if !self.partition_is_consistent() {
            return Err(crate::locate_error!(super::CollectionStop::InvalidPage.error()));
        }
        Ok(super::CapturedRange {
            scope_id: self.scoped_id("outbox-source-v1", &())?,
            range: self.observation.range()?.canonical()?,
        })
    }
}

/// Plain Activity receipts include the epoch, activity population and measurement scope.
pub(super) fn activity_receipt_scope_id(scope: &super::DiagnosticScope) -> Option<String> {
    let super::DiagnosticPopulation::Activity { population } = scope.population else { return None };
    partition_scoped_id(
        "outbox-source-v1",
        &scope.target,
        &scope.source,
        &scope.partition,
        &activity_identity(&scope.native_epoch, population, scope.measurement_scope, &()),
    )
    .ok()
}

fn activity_identity<'a>(
    epoch: &'a Option<String>,
    population: super::ActivityPopulation,
    scope: crate::MeasurementScope,
    identity: &'a impl Serialize,
) -> impl Serialize + 'a {
    (epoch, population, scope, identity)
}

fn source_scoped_id(domain: &str, source: &CollectionDescription, identity: &impl Serialize) -> Result<String> {
    partition_scoped_id(domain, &source.target, &source.source, &source.partition, identity)
}
fn partition_scoped_id(
    domain: &str,
    target: &super::CollectionTarget,
    source: &str,
    partition: &SourcePartition,
    identity: &impl Serialize,
) -> Result<String> {
    match partition {
        SourcePartition::Target => target_scoped_id(domain, target, source, identity),
        partition => target_scoped_id(domain, target, source, &(partition, identity)),
    }
}
impl super::CapturedRange {
    /// Native interval discovery and capture must use the same database/source namespace.
    pub fn native_interval(
        database: &DatabaseIdentity,
        source: &str,
        partition: &SourcePartition,
        interval: &super::TelemetryInterval,
    ) -> Result<Self> {
        let target = super::CollectionTarget::Database(database.clone());
        if !partition.is_valid_for(&target) || !partition.is_qualified() {
            return Err(crate::locate_error!(super::CollectionStop::InvalidPage.error()));
        }
        Ok(Self {
            scope_id: partition_scoped_id("outbox-source-v1", &target, source, partition, &())?,
            range: super::TelemetryRange::NativeInterval { interval: interval.clone() }.canonical()?,
        })
    }
}
fn target_scoped_id(
    domain: &str,
    target: &super::CollectionTarget,
    source: &str,
    identity: &impl Serialize,
) -> Result<String> {
    let bytes = serde_json::to_vec(&(domain, target.telemetry_id()?, source, identity))
        .map_err(|_| crate::locate_error!(super::CollectionStop::InvalidPage.error()))?;
    Ok(digest(&bytes))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct ExportedRecord {
    pub format_version: u32,
    pub representation_version: u32,
    pub capture: CaptureIdentity,
    pub batch_id: String,
    /// Absent when the source could not resolve the native definition. Such rows cannot enter trusted totals.
    pub record_id: Option<String>,
    pub record: TelemetryRecord,
}

// The source gives shared native formats their owner while the walk checks both inputs.
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
struct ScopedRecord<'a> {
    source: &'a CollectionDescription,
    record: &'a TelemetryRecord,
}

impl ScopedRecord<'_> {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        Some(self.source.target.engine())
    }
}

impl ExportedRecord {
    /// Digest of the canonical exported record, excluding its NDJSON line terminator.
    pub fn payload_sha256(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| crate::locate_error!(super::CollectionStop::InvalidPage.error()))
    }

    pub fn new(source: &CollectionDescription, capture: &CaptureIdentity, record: TelemetryRecord) -> Result<Self> {
        Self::check_source_shape(source, &record)?;
        Self::new_for_profile(source, capture, record, Self::original_profile(source)?)
    }

    // Canonical record reconstruction is a native operation and never issues an admitted handle.
    fn original_profile(source: &CollectionDescription) -> Result<&'static crate::Profile> {
        let id = source.target.engine();
        crate::engines::native_spec_for_id(&id)
            .record_profile()
            .ok_or_else(|| crate::EngineRefusal::unknown(id.as_str()).into())
    }

    pub(super) fn reconstruct(
        source: &CollectionDescription,
        capture: &CaptureIdentity,
        record: TelemetryRecord,
    ) -> Result<Self> {
        Self::check_source_shape(source, &record)?;
        let profile = Self::original_profile(source)?;
        Self::check_record_owner(source, &record, profile.id)?;
        Self::new_for_profile(source, capture, record, profile)
    }

    /// Export under the admitted owner of the source.
    pub fn new_in(
        source: &CollectionDescription,
        capture: &CaptureIdentity,
        record: TelemetryRecord,
        engine: crate::ResolvedEngine,
    ) -> Result<Self> {
        Self::check_source_shape(source, &record)?;
        if source.target.engine() != engine.id() {
            return Err(crate::locate_error!(super::CollectionStop::InvalidPage.error()));
        }
        Self::check_record_owner(source, &record, &engine.id())?;
        Self::new_for_profile(source, capture, record, engine.spec())
    }

    fn check_record_owner(
        source: &CollectionDescription,
        record: &TelemetryRecord,
        owner: &crate::EngineId,
    ) -> Result<()> {
        let scoped = ScopedRecord { source, record };
        crate::OwnerVisitor::walk(&scoped, &mut |id| id == owner).map_err(|_| {
            crate::locate_error!(super::CollectionStop::InvalidPage.error(), "telemetry.export.owner_matches_capture")
        })
    }

    fn invalid_source_partition() -> crate::Error {
        crate::locate_error!(super::CollectionStop::InvalidPage.error(), "telemetry.export.source_partition_valid")
    }

    // Validate the portable partition structure and required qualification before owner admission.
    // Native acquisition checks remain in partition_is_consistent after the owner walk.
    fn check_source_shape(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
        if source.has_conflicting_observation_shape()
            || !source.partition.is_valid_for(&source.target)
            || !source.is_partition_qualified()
                && matches!(
                    record,
                    TelemetryRecord::QueryDefinition(_)
                        | TelemetryRecord::PlanDefinition(_)
                        | TelemetryRecord::QueryRuntime(_)
                        | TelemetryRecord::QueryWaits(_)
                        | TelemetryRecord::ResourceSample(_)
                        | TelemetryRecord::Deadlock(_)
                )
        {
            return Err(Self::invalid_source_partition());
        }
        Ok(())
    }

    fn new_for_profile(
        source: &CollectionDescription,
        capture: &CaptureIdentity,
        record: TelemetryRecord,
        profile: &crate::Profile,
    ) -> Result<Self> {
        if !source.partition_is_consistent() {
            return Err(Self::invalid_source_partition());
        }
        let record = record.for_export(source, profile)?;
        let interval = source
            .query_history()
            .map(|history| {
                Ok::<_, crate::Error>((
                    history.interval.native_id.clone(),
                    canonical_time(&history.interval.from)?,
                    canonical_time(&history.interval.until)?,
                ))
            })
            .transpose()?;
        let record_id = match &record {
            TelemetryRecord::QueryDefinition(definition) => Some(definition.id.clone()),
            TelemetryRecord::PlanDefinition(definition) => Some(definition.id.clone()),
            TelemetryRecord::QueryRuntime(row) if row.key.references.is_resolved() => Some(
                source.scoped_id(
                    "runtime-native-row-v2",
                    &(
                        interval
                            .as_ref()
                            .ok_or_else(|| crate::locate_error!(super::CollectionStop::InvalidPage.error()))?,
                        &row.key.native,
                    ),
                )?,
            ),
            TelemetryRecord::QueryWaits(row) if row.key.references.is_resolved() => Some(
                source.scoped_id(
                    "wait-native-row-v2",
                    &(
                        interval
                            .as_ref()
                            .ok_or_else(|| crate::locate_error!(super::CollectionStop::InvalidPage.error()))?,
                        &row.key.native,
                        &row.category,
                    ),
                )?,
            ),
            // This view does not identify a historical member. A captured observation cannot collide with
            // another member's same-clock sample or masquerade as a distinct native execution/reset.
            TelemetryRecord::ResourceSample(row)
                if super::resources::mssql::is_mssql_readable_resource_source(source) =>
            {
                Some(source.scoped_id("readable-resource-observation-v1", &(capture, &row.at))?)
            }
            TelemetryRecord::ResourceSample(row) => {
                Some(source.scoped_id("resource-sample-v1", &(&row.at, &row.replica_id))?)
            }
            TelemetryRecord::Activity(row) => Some(source.point_record_id(
                "activity-observation-v1",
                capture,
                &(&capture.observation_id, &row.key),
            )?),
            TelemetryRecord::Deadlock(row) => {
                Some(source.scoped_id("deadlock-event-v1", &(&row.position, row.graph_ordinal))?)
            }
            TelemetryRecord::DiagnosticCheckpoint(row) => Some(source.point_record_id(
                "diagnostic-checkpoint-v1",
                capture,
                &(&capture.observation_id, &row.id),
            )?),
            TelemetryRecord::Operational(row) => Some(source.point_record_id(
                "state-observation-v1",
                capture,
                &(&capture.observation_id, &row.source, &row.key),
            )?),
            TelemetryRecord::WaitCounter(row) => Some(source.point_record_id(
                "wait-counter-observation-v1",
                capture,
                &(&capture.observation_id, &row.source, &row.wait_type),
            )?),
            TelemetryRecord::Replication(row) => Some(source.point_record_id(
                "replication-observation-v1",
                capture,
                &(&capture.observation_id, &row.source, row.fact.key()),
            )?),
            TelemetryRecord::Setting(row) => Some(source.point_record_id(
                "setting-observation-v1",
                capture,
                &(&capture.observation_id, &row.source, &row.namespace, &row.name),
            )?),
            TelemetryRecord::Tuning(row) => Some(source.point_record_id(
                "tuning-observation-v1",
                capture,
                &(&capture.observation_id, &row.source, row.fact.key()),
            )?),
            TelemetryRecord::ObjectDefinition(row) => {
                Some(source.point_record_id("object-definition-v1", capture, &(&row.source, &row.key, &row.version))?)
            }
            TelemetryRecord::CollectorConnection(row) => {
                Some(source.scoped_id("collector-connection-attempt-v1", &row.original.capture)?)
            }
            TelemetryRecord::DerivedIncident(row) => {
                Some(source.scoped_id("derived-incident-v1", &(&row.analysis_id, row.key()))?)
            }
            TelemetryRecord::DerivedFinding(row) => {
                Some(source.scoped_id("derived-finding-v1", &(&row.analysis_id, row.key()))?)
            }
            TelemetryRecord::DerivedChange(row) => {
                Some(source.scoped_id("derived-change-v1", &(&row.analysis_id, row.key()))?)
            }
            TelemetryRecord::QueryRuntime(_) | TelemetryRecord::QueryWaits(_) => None,
        };
        Ok(Self {
            format_version: EXPORT_FORMAT_VERSION,
            representation_version: REPRESENTATION_VERSION,
            capture: capture.clone(),
            batch_id: batch_id(&capture.observation_id, record.stream())?,
            record_id,
            record,
        })
    }
}

impl NativeRecordIdentity {
    pub fn stream(&self) -> TelemetryStream {
        match self {
            Self::Runtime(_) => TelemetryStream::QueryRuntime,
            Self::Waits { .. } => TelemetryStream::QueryWaits,
            Self::QueryDefinition(_) => TelemetryStream::QueryDefinitions,
            Self::PlanDefinition(_) => TelemetryStream::PlanDefinitions,
            Self::ResourceSample { .. } => TelemetryStream::ResourceSamples,
            Self::Activity(_) => TelemetryStream::ActivityObservations,
            Self::DiagnosticCheckpoint(_) => TelemetryStream::DiagnosticCheckpoints,
            Self::Deadlock { .. } => TelemetryStream::DeadlockEvents,
            Self::Operational { .. } => TelemetryStream::OperationalSamples,
            Self::WaitCounter { .. } => TelemetryStream::WaitCounterSamples,
            Self::Replication { .. } => TelemetryStream::ReplicationSamples,
            Self::Setting { .. } => TelemetryStream::SettingObservations,
            Self::Tuning { .. } => TelemetryStream::TuningObservations,
            Self::ObjectDefinition { .. } => TelemetryStream::ObjectDefinitions,
            Self::DerivedIncident { .. } => TelemetryStream::DerivedIncidents,
            Self::DerivedFinding { .. } => TelemetryStream::DerivedFindings,
            Self::DerivedChange { .. } => TelemetryStream::DerivedChanges,
            Self::CollectorConnection { .. } => TelemetryStream::CollectorConnections,
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::DerivedIncident { analysis_id, key }
            | Self::DerivedFinding { analysis_id, key }
            | Self::DerivedChange { analysis_id, key } => valid_digest(analysis_id) && valid_key(key),
            Self::CollectorConnection { attempt } => valid_key(attempt),
            Self::Runtime(key) => key.is_valid(),
            Self::Waits { key, category } => key.is_valid() && valid_key(category),
            Self::Activity(key) => key.is_valid(),
            Self::QueryDefinition(key) | Self::PlanDefinition(key) | Self::DiagnosticCheckpoint(key) => {
                valid_digest(key)
            }
            Self::ResourceSample { at, replica_id } => {
                valid_utc_instant(at) && replica_id.as_deref().is_none_or(valid_key)
            }
            Self::Deadlock { position, .. } => valid_key(position),
            Self::Operational { source, key }
            | Self::Replication { source, key }
            | Self::Tuning { source, key }
            | Self::ObjectDefinition { source, key } => valid_key(source) && valid_key(key),
            Self::WaitCounter { source, wait_type } => valid_key(source) && valid_key(wait_type),
            Self::Setting { source, namespace, name } => valid_key(source) && valid_key(namespace) && valid_key(name),
        }
    }
}

pub fn batch_id(observation_id: &str, stream: TelemetryStream) -> Result<String> {
    let bytes = serde_json::to_vec(&("capture-batch-v1", observation_id, stream))
        .map_err(|_| crate::Error::internal(crate::t!("collection.invalid_source")))?;
    Ok(digest(&bytes))
}

/// Preserve PostgreSQL's existing local database/process token. It grants no member or source authority.
pub fn postgres_activity_epoch(database_oid: &str, started_at: &str, version: u32) -> String {
    digest(format!("{database_oid}|{started_at}|{version}|pg-activity-v1").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::ObservationBounds;

    #[test]
    fn positive_duration_uses_strict_instants_without_rejecting_point_observations() {
        let point = ObservationBounds::new("2026-11-17T08:00:00+02:00", "2026-11-17T06:00:00Z").unwrap();
        assert!(!point.has_positive_duration());
        assert!(point.contains("2026-11-17T06:00:00Z"));
        let span = ObservationBounds::new("2026-11-17T06:00:00.000000001Z", "2026-11-17T06:00:00.000000002Z").unwrap();
        assert!(span.has_positive_duration());
        assert!(ObservationBounds::new("2026-11-17T06:00:00.0000000001Z", "2026-11-17T06:00:01Z").is_none());
    }

    #[test]
    fn interval_duration_preserves_exact_limits_offsets_and_point_observations() {
        let point = ObservationBounds::new("2026-11-17T08:00:00+02:00", "2026-11-17T06:00:00Z").unwrap();
        assert!(point.duration_at_most(std::time::Duration::ZERO));
        let exact =
            ObservationBounds::new("2026-11-17T08:00:00.000000001+02:00", "2026-11-17T06:00:01.000000001Z").unwrap();
        assert!(exact.duration_at_most(std::time::Duration::from_secs(1)));
        assert!(!exact.duration_at_most(std::time::Duration::from_nanos(999_999_999)));
        let over = ObservationBounds::new("2026-11-17T06:00:00Z", "2026-11-17T06:00:01.000000001Z").unwrap();
        assert!(!over.duration_at_most(std::time::Duration::from_secs(1)));
        assert!(ObservationBounds::new("2026-11-17T06:00:01.000000001Z", "2026-11-17T06:00:01Z").is_none());
    }

    #[test]
    fn database_resource_id_uses_native_incarnation_and_preserves_endpoint_uncertainty() {
        let mut original = DatabaseIdentity::server(crate::engine_ids::MSSQL, "db", "old.invalid", 1433, None);
        let mut alias = DatabaseIdentity::server(crate::engine_ids::MSSQL, "renamed", "new.invalid", 1433, None);
        assert_ne!(original.telemetry_id().unwrap(), alias.telemetry_id().unwrap());
        original.incarnation = Some("native-guid".into());
        alias.incarnation = original.incarnation.clone();
        assert_eq!(original.telemetry_id().unwrap(), alias.telemetry_id().unwrap());
        alias.incarnation = Some("recreated-guid".into());
        assert_ne!(original.telemetry_id().unwrap(), alias.telemetry_id().unwrap());
    }
    #[test]
    fn a_local_file_incarnation_does_not_claim_a_global_server_identity() {
        let mut first = DatabaseIdentity::file(crate::engine_ids::SQLITE, "sample", "/first/sample.sqlite".into());
        first.incarnation = Some("local-file-id".into());
        let mut second = DatabaseIdentity::file(crate::engine_ids::SQLITE, "sample", "/second/sample.sqlite".into());
        second.incarnation = first.incarnation.clone();
        assert_ne!(first.telemetry_id().unwrap(), second.telemetry_id().unwrap());
        second.location = first.location.clone();
        assert_eq!(first.telemetry_id().unwrap(), second.telemetry_id().unwrap());
    }
    use crate::telemetry::{
        NativeMeasurementKey, NativePlanIdentity, NativeQueryIdentity, SourceContinuity, TelemetryInterval,
        WaitMeasurement,
    };

    fn source() -> CollectionDescription {
        let mut database = DatabaseIdentity::server(crate::engine_ids::MSSQL, "sample", "original.invalid", 1433, None);
        database.incarnation = Some("native-database-guid".into());
        CollectionDescription {
            partition: crate::telemetry::SourcePartition::Target,
            target: database.into(),
            source: "query_store".into(),
            observation: crate::telemetry::SourceObservation::QueryHistory(crate::telemetry::QueryHistoryDescription {
                acquisition_owner: None,
                population_binding: crate::telemetry::QueryHistoryPopulationBinding::Unknown,
                population_catalog: None,
                waits: None,
                interval: TelemetryInterval {
                    native_id: "7".into(),
                    from: "2020-01-01T06:00:00Z".into(),
                    until: "2020-01-01T07:00:00Z".into(),
                },
                dimensions: [("replica_group_id".into(), vec!["1".into()])].into(),
                native_properties: [
                    ("capture_mode".into(), "AUTO".into()),
                    ("waits_capture_enabled".into(), (true).to_string()),
                ]
                .into(),
            }),
            continuity: SourceContinuity::Unverified,
        }
    }
    fn plan() -> NativePlanIdentity {
        NativePlanIdentity {
            plan_id: "3".into(),
            query: NativeQueryIdentity {
                query_id: "2".into(),
                qualifiers: [
                    ("context_settings_id".into(), "1".into()),
                    ("object_id".into(), "0".into()),
                    ("query_hash".into(), "0123456789ABCDEF".into()),
                    ("initial_compile_at".into(), "2020-01-01T05:00:00Z".into()),
                ]
                .into(),
            },
            qualifiers: [
                ("plan_hash".into(), "FEDCBA9876543210".into()),
                ("initial_compile_at".into(), "2020-01-01T05:00:01Z".into()),
            ]
            .into(),
        }
    }
    fn wait(source: &CollectionDescription) -> TelemetryRecord {
        TelemetryRecord::QueryWaits(WaitMeasurement {
            key: NativeMeasurementKey {
                cohort: None,
                native: crate::telemetry::NativeIdentity::new("1")
                    .qualified("plan_id", "3")
                    .qualified("replica_group_id", "1")
                    .qualified("execution_type", (0).to_string()),
                references: crate::telemetry::StatementReferences {
                    query: Some(crate::telemetry::NativeDefinitionReference {
                        native: plan().query.native(),
                        definition_id: Some(plan().query.definition_id(source).unwrap()),
                    }),
                    plan: Some(crate::telemetry::NativeDefinitionReference {
                        native: plan().native(),
                        definition_id: Some(plan().definition_id(source).unwrap()),
                    }),
                },
            },
            category: (1).to_string(),
            unit: crate::telemetry::RuntimeMetricUnit::Milliseconds,
            total: crate::telemetry::MeasurementValue::Integer("2".into()),
            average: Some(2.0),
            minimum: Some(crate::telemetry::MeasurementValue::Integer("2".into())),
            maximum: Some(crate::telemetry::MeasurementValue::Integer("2".into())),
            last: None,
            standard_deviation: None,
            category_description: None,
            outcome_description: None,
        })
    }

    fn export_runtime(first: Option<&str>, last: Option<&str>) -> crate::Result<ExportedRecord> {
        let roster = culprit_portable_roster::builtin_roster();
        let source = source();
        let TelemetryRecord::QueryWaits(wait) = wait(&source) else { panic!("native identity fixture") };
        let mut key = wait.key;
        key.native.qualifiers.insert("native-local-generation".into(), "2020-01-01T05:00:00.1234567".into());
        ExportedRecord::new_in(
            &source,
            &CaptureIdentity { observation_id: "runtime-capture".into(), revision: None },
            TelemetryRecord::QueryRuntime(crate::telemetry::RuntimeMeasurement {
                key,
                executions: "2".into(),
                metrics: vec![crate::telemetry::RuntimeMetric::average(
                    crate::telemetry::RuntimeMetricKey::Duration,
                    crate::telemetry::RuntimeMetricUnit::Milliseconds,
                    1.25,
                )],
                page_server_reads: None,
                first_execution_at: first.map(str::to_owned),
                last_execution_at: last.map(str::to_owned),
            }),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
    }

    #[test]
    fn equivalent_runtime_utc_instants_have_one_export_representation_without_rewriting_native_identity() {
        let offset =
            export_runtime(Some("2020-01-01T08:00:00.1234567+02:00"), Some("2020-01-01T08:00:01+02:00")).unwrap();
        let canonical =
            export_runtime(Some("2020-01-01T06:00:00.123456700Z"), Some("2020-01-01T06:00:01.000000000Z")).unwrap();
        assert_eq!(offset, canonical);
        assert_eq!(serde_json::to_vec(&offset).unwrap(), serde_json::to_vec(&canonical).unwrap());
        let TelemetryRecord::QueryRuntime(row) = &offset.record else { panic!("runtime") };
        assert_eq!(row.first_execution_at.as_deref(), Some("2020-01-01T06:00:00.123456700Z"));
        assert_eq!(row.last_execution_at.as_deref(), Some("2020-01-01T06:00:01.000000000Z"));
        assert_eq!(row.key.native.qualifiers["native-local-generation"], "2020-01-01T05:00:00.1234567");
        assert_eq!(
            row.key.references.query.as_ref().unwrap().native.qualifiers["initial_compile_at"],
            "2020-01-01T05:00:00Z"
        );
    }

    #[test]
    fn runtime_instant_export_preserves_nanosecond_values_instead_of_truncating_to_store_precision() {
        let exported =
            export_runtime(Some("2020-01-01T06:00:00.123456789Z"), Some("2020-01-01T06:00:01.000000001Z")).unwrap();
        let TelemetryRecord::QueryRuntime(row) = exported.record else { panic!("runtime") };
        assert_eq!(row.first_execution_at.as_deref(), Some("2020-01-01T06:00:00.123456789Z"));
        assert_eq!(row.last_execution_at.as_deref(), Some("2020-01-01T06:00:01.000000001Z"));
    }

    #[test]
    fn missing_runtime_instants_stay_missing_and_invalid_utc_fields_cannot_enter_an_export() {
        let exported = export_runtime(None, None).unwrap();
        let TelemetryRecord::QueryRuntime(row) = exported.record else { panic!("runtime") };
        assert!(row.first_execution_at.is_none() && row.last_execution_at.is_none());
        assert!(
            export_runtime(Some("2020-01-01T06:00:00"), None).is_err(),
            "a local timestamp is not an established UTC instant"
        );
        assert!(export_runtime(None, Some("invalid-native-time")).is_err());
    }

    #[test]
    fn runtime_instant_normalization_cannot_erase_excess_length_or_subnanosecond_values() {
        let too_long = format!("2020-01-01T06:00:00.{}Z", "0".repeat(50));
        assert!(too_long.len() > 64);
        for instant in [too_long.as_str(), "2020-01-01T06:00:00.0000000001Z", "2020-01-01T06:00:00.1234567891Z"] {
            assert!(canonical_time(instant).is_err());
            assert!(export_runtime(Some(instant), None).is_err());
            assert!(export_runtime(None, Some(instant)).is_err());
        }
        assert_eq!(canonical_time("2020-01-01T06:00:00.1234567890Z").unwrap(), "2020-01-01T06:00:00.123456789Z");
    }

    #[test]
    fn replay_and_an_endpoint_rename_preserve_ids_with_native_database_identity() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = source();
        let first = ExportedRecord::new_in(
            &source,
            &CaptureIdentity { observation_id: "first-capture".into(), revision: None },
            wait(&source),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        let mut renamed = source.clone();
        let super::super::CollectionTarget::Database(database) = &mut renamed.target else { panic!("database") };
        database.database = "renamed".into();
        database.location =
            crate::DatabaseLocation::Server { host: "renamed.invalid".into(), port: 1433, instance: None };
        if let super::super::SourceObservation::QueryHistory(history) = &mut renamed.observation {
            history.interval.from = "2020-01-01T08:00:00+02:00".into();
        }
        let replay = ExportedRecord::new_in(
            &renamed,
            &CaptureIdentity { observation_id: "another-capture".into(), revision: None },
            wait(&renamed),
            crate::test_support::engine(&roster, &renamed.target.engine()),
        )
        .unwrap();
        assert_eq!(first.record_id, replay.record_id);
        assert_ne!(first.capture.observation_id, replay.capture.observation_id);
        assert!(first.record_id.is_some());
    }
    #[test]
    fn reused_native_ids_cannot_hide_a_new_database_or_definition() {
        let source = source();
        let old = plan().definition_id(&source).unwrap();
        let mut changed = plan();
        changed.qualifiers.insert("initial_compile_at".into(), "2020-01-02T05:00:01Z".into());
        assert_ne!(old, changed.definition_id(&source).unwrap());
        let mut recreated = source.clone();
        let super::super::CollectionTarget::Database(database) = &mut recreated.target else { panic!("database") };
        database.incarnation = Some("different-guid".into());
        assert_ne!(old, plan().definition_id(&recreated).unwrap());
        // Native qualifier meaning and canonicalization belong to the adapter.
        changed = plan();
        changed.qualifiers.insert("initial_compile_at".into(), "2020-01-01T07:00:01+02:00".into());
        assert_ne!(old, changed.definition_id(&source).unwrap());
    }
    #[test]
    fn unresolved_measurements_do_not_receive_a_trusted_record_id() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = source();
        let mut record = wait(&source);
        if let TelemetryRecord::QueryWaits(row) = &mut record {
            row.key.references.plan.as_mut().unwrap().definition_id = None;
        }
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "capture".into(), revision: None },
                record,
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .unwrap()
            .record_id
            .is_none()
        );
    }
}
