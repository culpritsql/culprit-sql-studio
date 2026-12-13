//! Provider-neutral resource samples. Native adapters supply explicit units, scope and aggregation.
use super::{CollectionDescription, Deserialize, Serialize, SourceObservation, TS, require_rule};
use culprit_model::error::Result;
#[cfg(test)]
use culprit_model::identity::DatabaseIdentity;
use culprit_model::time::canonical_time;
use culprit_model::{CaptureIdentity, error_detail::CollectionStop};
use culprit_protocol::SampleHistoryHeader;
#[cfg(test)]
use {
    super::{ExportedRecord, TelemetryRecord},
    culprit_model::{
        CaptureRevision,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        plan::digest,
        time::SourceContinuity,
    },
    culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, SampleHistoryDescription, SourcePartition},
};

pub(in crate::telemetry) mod mssql;
use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceSample;
pub use mssql::{
    CapturedManagedInstanceResourceRead, MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS,
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS, MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS,
    MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, MSSQL_READABLE_RESOURCE_HISTORY_SOURCE,
    MssqlManagedInstanceResourceHistory, MssqlReadableResourceHistory, MssqlReadableResourceLimitation,
    RecordedManagedInstanceResourceRead, managed_instance_observation, readable_resource_observation,
};
pub(crate) use mssql::{managed_instance_history_matches, readable_resource_accepts};

use culprit_model::resources::{DataIoAccounting, ResourceMetricSample};

/// A native role observation is independent from the identity of the member that supplied a historical row.
/// The source tag establishes the native vocabulary; no role supplies physical-member continuity.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(tag = "source", content = "role", rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum NativeResourceReplicaRole {
    MssqlDbResourceStats(MssqlResourceReplicaRole),
}

impl NativeResourceReplicaRole {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::MssqlDbResourceStats(_) => Some(crate::engines::admission_ids::MSSQL),
        }
    }
}

pub use culprit_mssql::resources::readable_history::MssqlResourceReplicaRole;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct ResourceMeasurement {
    pub data_io_accounting: DataIoAccounting,
    /// Native UTC timestamp. The collection window selects samples without prorating their values.
    pub at: String,
    /// Native replica identity only when the source binds this historical row to that member. A role code or
    /// the current reader's ReplicaID does not establish this relationship; a pool sample invents neither.
    pub replica_id: Option<String>,
    /// The source-reported role observed while reading this row, not proof of the role at its historical timestamp.
    /// Missing never supplies a primary, member identity or ownership.
    pub replica_role: Option<NativeResourceReplicaRole>,
    pub metrics: Vec<ResourceMetricSample>,
}
impl ResourceMeasurement {
    pub fn is_valid(&self) -> bool {
        culprit_model::resources::valid_resource_measurement(&self.at, self.replica_id.as_deref(), &self.metrics)
    }
}

/// Exact original form of a resource row. Managed-instance metrics are derived from the native sample.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "kind", content = "sample", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
pub enum ResourceSampleRecord {
    Portable(ResourceMeasurement),
    ManagedInstance(Box<MssqlManagedInstanceResourceSample>),
}

impl ResourceSampleRecord {
    pub fn at(&self) -> &str {
        match self {
            Self::Portable(measurement) => &measurement.at,
            Self::ManagedInstance(sample) => &sample.ended_at,
        }
    }

    pub fn replica_id(&self) -> Option<&str> {
        match self {
            Self::Portable(measurement) => measurement.replica_id.as_deref(),
            Self::ManagedInstance(_) => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Portable(measurement) => measurement.is_valid(),
            Self::ManagedInstance(sample) => sample.is_valid(),
        }
    }

    pub(super) fn normalize_for_source(&mut self, source: &CollectionDescription) -> Result<()> {
        match self {
            Self::Portable(measurement) => {
                measurement.at = canonical_time(&measurement.at).map_err(|error| {
                    culprit_model::locate_error!(error, "telemetry.export.resource_sample_time_valid")
                })?;
                validate_resource_sample(measurement, source)
            }
            Self::ManagedInstance(sample) => source
                .managed_instance_history()?
                .accepts(sample)
                .then_some(())
                .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }

    /// The row is already normalized against the source before its stored identity is computed.
    pub(super) fn record_id(&self, source: &CollectionDescription, capture: &CaptureIdentity) -> Result<String> {
        match &source.observation {
            SourceObservation::SampleHistory { header, scope: Some(scope) }
                if scope.sample_identity_is_capture_local(header) =>
            {
                // A captured view of an unknown historical member cannot identify a native execution.
                source.scoped_id("readable-resource-observation-v1", &(capture, self.at()))
            }
            _ => source.scoped_id("resource-sample-v1", &(self.at(), self.replica_id())),
        }
    }

    /// The common analytical columns are a read-only projection of the native interval.
    pub(super) fn analytical_measurement(&self) -> std::borrow::Cow<'_, ResourceMeasurement> {
        match self {
            Self::Portable(measurement) => std::borrow::Cow::Borrowed(measurement),
            Self::ManagedInstance(sample) => std::borrow::Cow::Owned(ResourceMeasurement {
                data_io_accounting: DataIoAccounting::Unknown,
                at: sample.ended_at.clone(),
                replica_id: None,
                replica_role: None,
                metrics: vec![sample.cpu_metric()],
            }),
        }
    }
}

fn validate_resource_sample(row: &ResourceMeasurement, source: &CollectionDescription) -> Result<()> {
    match &source.observation {
        SourceObservation::SampleHistory { header, scope: Some(scope) } => {
            require_rule(scope.accepts_resource_sample(source, header, row), || {
                culprit_model::locate_error!(
                    CollectionStop::InvalidPage.error(),
                    "telemetry.export.scoped_resource_sample_matches"
                )
            })?;
        }
        SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(_), scope: None } => {
            require_rule(source.observation.accepts_sample(&row.at), || {
                culprit_model::locate_error!(
                    CollectionStop::InvalidPage.error(),
                    "telemetry.export.retained_resource_sample_in_bounds"
                )
            })?;
        }
        _ => {
            return Err(culprit_model::locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.export.resource_sample_source_supported"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CaptureIdentity, CaptureRevision, CollectionDescription, CollectionStop, CollectionTarget, DatabaseIdentity,
        DiagnosticEvidenceRef, ExportedRecord, MssqlResourceReplicaRole, NativeIdentity, NativeResourceReplicaRole,
        ResourceMeasurement, SampleHistoryDescription, SampleHistoryHeader, SharedResourceIdentity, SharedResourceKind,
        SourceContinuity, SourceObservation, SourcePartition, TelemetryRecord, digest,
    };
    use culprit_model::resources::{
        DataIoAccounting, ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit,
    };
    fn sample() -> ResourceMeasurement {
        ResourceMeasurement {
            replica_role: None,
            data_io_accounting: culprit_model::resources::DataIoAccounting::Unknown,
            at: "2020-01-01T06:00:15Z".into(),
            replica_id: Some("primary".into()),
            metrics: vec![ResourceMetricSample {
                key: "cpu".into(),
                scope: culprit_model::MeasurementScope::Database,
                unit: ResourceUnit::Percent,
                statistic: ResourceStatistic::Mean,
                period_ms: Some(15_000),
                limit_basis: ResourceLimitBasis::DatabaseLimit,
                value: Some(0.0),
            }],
        }
    }
    fn source() -> CollectionDescription {
        CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
                "fixture",
                "fixture.invalid",
                5432,
                None,
            )
            .into(),
            source: "native-resources".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::retained_samples(SampleHistoryDescription {
                from: "2020-01-01T06:00:00Z".into(),
                until: "2020-01-01T06:01:00Z".into(),
                observed_at: "2020-01-01T06:02:00Z".into(),
                available_from: Some("2020-01-01T05:55:00Z".into()),
                available_until: Some("2020-01-01T06:01:30Z".into()),
                expected_samples: 1,
                nominal_period_ms: Some(15_000),
            }),
        }
    }
    #[test]
    fn canonical_receipt_matching_preserves_exact_payload_bytes_and_native_scope() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = source();
        let capture = CaptureIdentity {
            observation_id: "canonical-resource-read".into(),
            revision: Some(CaptureRevision {
                outbox_id: "canonical-resource-owner".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let original = ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::from(sample()),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        let reference =
            DiagnosticEvidenceRef::from_export(&source, &digest(b"original manifest"), &original, 0).unwrap();
        reference.validate_canonical_record(&source, &original.record).unwrap();

        for value in [1.0, -0.0] {
            let mut changed = original.record.clone();
            let TelemetryRecord::ResourceSample(crate::telemetry::ResourceSampleRecord::Portable(sample)) =
                &mut changed
            else {
                panic!()
            };
            sample.metrics[0].value = Some(value);
            assert!(changed.is_valid());
            if value.is_sign_negative() {
                assert_eq!(changed, original.record, "float equality does not establish byte identity");
            }
            assert!(reference.validate_canonical_record(&source, &changed).is_err());
        }
        let mut changed = source.clone();
        changed.source = "another-native-resource-read".into();
        assert!(reference.validate_canonical_record(&changed, &original.record).is_err());
    }

    #[test]
    fn overlapping_windows_and_timestamp_offsets_preserve_resource_measurement_identity() {
        let roster = culprit_portable_roster::builtin_roster();
        let source = source();
        let capture = CaptureIdentity { observation_id: "first".into(), revision: None };
        let original = ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::from(sample()),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        let mut overlap = source.clone();
        let SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } =
            &mut overlap.observation
        else {
            unreachable!()
        };
        history.from = "2020-01-01T05:59:00Z".into();
        let mut row = sample();
        row.at = "2020-01-01T08:00:15+02:00".into();
        let repeated = ExportedRecord::new_in(
            &overlap,
            &CaptureIdentity { observation_id: "second".into(), revision: None },
            TelemetryRecord::from(row),
            crate::test_support::engine(&roster, &overlap.target.engine()),
        )
        .unwrap();
        assert_eq!(original.record_id, repeated.record_id);
        assert_ne!(original.batch_id, repeated.batch_id);
        let mut row = sample();
        row.at = "2020-01-01T06:01:00Z".into();
        assert!(
            ExportedRecord::new_in(
                &source,
                &capture,
                TelemetryRecord::from(row),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err()
        );
    }

    #[test]
    fn absent_replica_and_unpromised_period_remain_unknown_instead_of_a_primary_or_default_interval() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut source = source();
        let SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } =
            &mut source.observation
        else {
            unreachable!()
        };
        history.nominal_period_ms = None;
        let capture = CaptureIdentity { observation_id: "unknown-replica".into(), revision: None };
        let mut record = sample();
        record.replica_id = None;
        assert!(record.is_valid());
        let absent = ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::from(record.clone()),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        record.replica_id = Some("native-member".into());
        let present = ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::from(record.clone()),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        assert_ne!(absent.record_id, present.record_id);
        record.replica_id = Some(String::new());
        assert!(!record.is_valid());
    }

    #[test]
    fn native_role_codes_preserve_source_vocabulary_without_creating_members() {
        use MssqlResourceReplicaRole::*;
        for (code, expected, text) in [
            (0, Primary, "primary"),
            (1, HighAvailabilitySecondary, "high-availability-secondary"),
            (2, GeoReplicationForwarder, "geo-replication-forwarder"),
            (3, NamedReplica, "named-replica"),
        ] {
            assert_eq!(MssqlResourceReplicaRole::from_native_code(code), Some(expected));
            let fact = NativeResourceReplicaRole::MssqlDbResourceStats(expected);
            let encoded = serde_json::to_value(fact).unwrap();
            assert_eq!(encoded, serde_json::json!({"source":"mssql-db-resource-stats","role":text}));
            assert_eq!(serde_json::from_value::<NativeResourceReplicaRole>(encoded).unwrap(), fact);
        }
        for code in [-1, 4, i64::MAX] {
            assert_eq!(MssqlResourceReplicaRole::from_native_code(code), None);
        }
        for encoded in [
            serde_json::json!({"source":"current-reader","role":"primary"}),
            serde_json::json!({"source":"mssql-db-resource-stats","role":0}),
            serde_json::json!({"source":"mssql-db-resource-stats","role":"secondary"}),
        ] {
            assert!(serde_json::from_value::<NativeResourceReplicaRole>(encoded).is_err());
        }
    }

    #[test]
    fn same_clock_role_changes_never_mint_new_member_identity_or_reuse_original_payload_proof() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let owner = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
        let source = CollectionDescription {
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "fixture",
                "fixture.invalid",
                1433,
                None,
            )
            .into(),
            ..source()
        };
        let capture = CaptureIdentity {
            observation_id: "role-facts".into(),
            revision: Some(CaptureRevision {
                outbox_id: "role-owner".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let mut native = sample();
        native.replica_id = None;
        native.replica_role = Some(NativeResourceReplicaRole::MssqlDbResourceStats(MssqlResourceReplicaRole::Primary));
        let original = ExportedRecord::new_in(&source, &capture, TelemetryRecord::from(native.clone()), owner).unwrap();
        let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"native manifest"), &original, 0).unwrap();
        for role in
            [None, Some(NativeResourceReplicaRole::MssqlDbResourceStats(MssqlResourceReplicaRole::NamedReplica))]
        {
            native.replica_role = role;
            let changed =
                ExportedRecord::new_in(&source, &capture, TelemetryRecord::from(native.clone()), owner).unwrap();
            assert_eq!(changed.record_id, original.record_id, "a role is not a new native owner");
            assert_ne!(changed.record, original.record);
            assert!(reference.validate_canonical_record(&source, &changed.record).is_err());
            let TelemetryRecord::ResourceSample(crate::telemetry::ResourceSampleRecord::Portable(changed)) =
                changed.record
            else {
                panic!()
            };
            assert_eq!(changed.replica_id, None);
            assert_eq!(changed.replica_role, role);
        }
    }

    #[test]
    fn postgres_resource_capture_refuses_a_sql_server_replica_role() {
        let roster = culprit_portable_roster::builtin_subset(&[
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::POSTGRES,
        ])
        .unwrap();
        let postgres = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES);
        let source = source();
        let capture = CaptureIdentity { observation_id: "role-facts".into(), revision: None };
        let mut native = sample();
        native.replica_id = None;
        ExportedRecord::new_in(&source, &capture, TelemetryRecord::from(native.clone()), postgres).unwrap();
        native.replica_role = Some(NativeResourceReplicaRole::MssqlDbResourceStats(MssqlResourceReplicaRole::Primary));
        let record = TelemetryRecord::from(native);
        let error = ExportedRecord::new_in(&source, &capture, record.clone(), postgres).unwrap_err();
        assert_eq!(error.diagnostic().unwrap().locator(), Some("telemetry.export.owner_matches_capture"));

        let mut unqualified = source;
        unqualified.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
        assert!(unqualified.partition.is_valid_for(&unqualified.target));
        assert!(!unqualified.is_partition_qualified());
        let error = ExportedRecord::new_in(&unqualified, &capture, record, postgres).unwrap_err();
        assert_eq!(error.detail, CollectionStop::InvalidPage.error().detail);
        assert_eq!(error.diagnostic().unwrap().locator(), Some("telemetry.export.source_partition_valid"));
    }

    #[test]
    fn scan_projection_keeps_same_row_detail_and_never_substitutes_shared_or_unknown_values() {
        let mut native = sample();
        native.replica_id = None;
        native.replica_role =
            Some(NativeResourceReplicaRole::MssqlDbResourceStats(MssqlResourceReplicaRole::HighAvailabilitySecondary));
        let mut shared = native.metrics[0].clone();
        shared.scope = culprit_model::MeasurementScope::Server;
        shared.value = Some(99.0);
        native.metrics.push(shared);
        native.metrics[0].value = None;
        let scan = crate::ResourceSample::from_measurement(native.clone());
        assert_eq!(scan.cpu_pct, None);
        assert_eq!(scan.measurement.as_deref(), Some(&native));
        assert!(scan.has_consistent_measurement());
        let encoded = serde_json::to_string(&scan).unwrap();
        let decoded: crate::ResourceSample = serde_json::from_str(&encoded).unwrap();
        assert!(decoded.has_consistent_measurement());
        assert_eq!(decoded.measurement.as_deref(), Some(&native));
        for mutation in ["clock", "accounting", "chart", "invalid-detail"] {
            let mut changed = decoded.clone();
            match mutation {
                "clock" => changed.at = "2020-01-01T06:00:30Z".into(),
                "accounting" => changed.data_io_accounting = DataIoAccounting::ComputeLocalSsd,
                "chart" => changed.cpu_pct = Some(99.0),
                "invalid-detail" => changed.measurement.as_mut().unwrap().metrics.clear(),
                _ => unreachable!(),
            }
            assert!(!changed.has_consistent_measurement(), "{mutation}");
        }
        let mut missing = scan;
        missing.measurement = None;
        assert!(missing.has_consistent_measurement());
    }

    #[test]
    fn database_chart_percentages_never_borrow_a_different_capacity_denominator() {
        for basis in [ResourceLimitBasis::PoolLimit, ResourceLimitBasis::InstanceLimit, ResourceLimitBasis::Absolute] {
            let mut native = sample();
            native.metrics[0].limit_basis = basis;
            native.metrics[0].value = Some(90.0);
            assert!(native.metrics[0].describes_subject(source().target.measurement_scope()));
            let scan = crate::ResourceSample::from_measurement(native.clone());
            assert_eq!(scan.cpu_pct, None, "the legacy chart cannot express {basis:?}");
            assert_eq!(scan.measurement.as_deref(), Some(&native));
            assert!(scan.has_consistent_measurement());
        }
    }

    #[test]
    fn native_sample_availability_distinguishes_delayed_head_from_proven_lost_history() {
        let SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(mut history), scope: None } =
            source().observation
        else {
            unreachable!()
        };
        history.nominal_period_ms = None;
        assert_eq!(history.coverage_stop(), None);
        history.available_until = Some("2020-01-01T06:00:30Z".into());
        assert_eq!(history.coverage_stop(), Some(CollectionStop::SourceNotReady));
        history.available_from = Some("2020-01-01T06:00:15Z".into());
        assert_eq!(history.coverage_stop(), Some(CollectionStop::RetentionGap));
        history.available_from = None;
        history.available_until = None;
        history.expected_samples = 0;
        assert_eq!(history.coverage_stop(), Some(CollectionStop::SourceNotReady));
        history.nominal_period_ms = Some(0);
        assert_eq!(history.coverage_stop(), Some(CollectionStop::InvalidPage));
    }
    #[test]
    fn resources_distinguish_shared_scope_and_unknown_values_and_reject_invalid_metrics() {
        let mut row = sample();
        row.metrics[0].value = None;
        assert!(row.is_valid());
        let mut shared = row.metrics[0].clone();
        shared.scope = culprit_model::MeasurementScope::Server;
        row.metrics.push(shared);
        assert!(row.is_valid());
        row.metrics.push(row.metrics[0].clone());
        assert!(!row.is_valid());
        row.metrics.pop();
        row.metrics[0].value = Some(f64::NAN);
        assert!(!row.is_valid());
        row.metrics[0].value = Some(-1.0);
        assert!(!row.is_valid());
    }

    #[test]
    fn measured_subject_is_independent_from_its_limit_denominator_across_every_engine() {
        let roster = culprit_portable_roster::builtin_roster();
        for engine in roster.engines().map(|owner| owner.id()) {
            let database =
                CollectionTarget::Database(DatabaseIdentity::server(engine.clone(), "db", "fixture.invalid", 1, None));
            let pool = CollectionTarget::Shared(SharedResourceIdentity {
                engine,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("instance"),
                native: NativeIdentity::new("pool"),
            });
            let mut metric = sample().metrics.remove(0);
            metric.limit_basis = ResourceLimitBasis::PoolLimit;
            assert!(metric.describes_subject(database.measurement_scope()));
            assert!(!metric.describes_subject(pool.measurement_scope()));
            metric.scope = culprit_model::MeasurementScope::Pool;
            assert!(metric.describes_subject(pool.measurement_scope()));
            assert!(!metric.describes_subject(database.measurement_scope()));
            metric.scope = culprit_model::MeasurementScope::Unknown;
            assert!(!metric.describes_subject(pool.measurement_scope()));
            assert!(!metric.describes_subject(database.measurement_scope()));
        }
    }
    #[test]
    fn retention_bounds_do_not_turn_expired_history_into_complete_emptiness() {
        let mut source = source();
        assert!(source.observation.covers_request());
        let SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } =
            &mut source.observation
        else {
            unreachable!()
        };
        history.available_from = Some("2020-01-01T06:00:15Z".into());
        assert!(!history.covers_request());
        history.available_from = None;
        history.available_until = None;
        history.expected_samples = 0;
        assert!(!history.covers_request());
    }
    #[test]
    fn accounting_is_explicit_and_mixed_or_missing_populations_have_no_common_basis() {
        use DataIoAccounting::{ComputeLocalSsd, DataFiles, Unknown};
        assert_eq!(DataIoAccounting::common([]), None);
        assert_eq!(DataIoAccounting::common([Unknown, Unknown]), Some(Unknown));
        assert_eq!(DataIoAccounting::common([DataFiles, DataFiles]), Some(DataFiles));
        assert_eq!(DataIoAccounting::common([ComputeLocalSsd, ComputeLocalSsd]), Some(ComputeLocalSsd));
        assert_eq!(DataIoAccounting::common([DataFiles, ComputeLocalSsd]), None);
        assert_eq!(DataIoAccounting::common([Unknown, ComputeLocalSsd]), None);
        let mut encoded = serde_json::to_value(sample()).unwrap();
        encoded.as_object_mut().unwrap().remove("data_io_accounting");
        assert!(serde_json::from_value::<ResourceMeasurement>(encoded.clone()).is_err());
        encoded["data_io_accounting"] = serde_json::json!("Hyperscale");
        assert!(serde_json::from_value::<ResourceMeasurement>(encoded).is_err());
    }
}
