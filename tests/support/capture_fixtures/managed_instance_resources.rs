//! Controlled original MI history; this corpus executes no SQL and claims no live platform or cost proof.
use super::{
    CollectionDescription, EngineInterval, ExportedRecord, ResourceSampleRecord, SourceObservation, TelemetryRecord,
};
use crate::capture_fixtures::fixture;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::SourceContinuity,
};
use culprit_mssql::{
    read_sources::resources::MANAGED_INSTANCE_RESOURCES,
    resources::managed_instance::{
        MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceSample, recorded_history,
    },
};
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;
use culprit_mssql_portable::reports::managed_instance::{
    ManagedInstanceResourceReport, MssqlManagedInstanceResourceLayout,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

pub fn managed_instance_resource_report(case: ManagedInstanceResourceCase) -> ManagedInstanceResourceReport {
    let (source, records) = managed_instance_resource_case(case);
    explained(&source, records.iter().map(own_interval), true).unwrap()
}

/// What the engine makes of these intervals if a capture of `source` holds them.
pub fn explained<'a>(
    source: &'a CollectionDescription,
    rows: impl IntoIterator<Item = &'a MssqlManagedInstanceResourceSample>,
    complete: bool,
) -> culprit_model::Result<ManagedInstanceResourceReport> {
    Ok(recorded_history(source)?.intervals(rows, complete)?.explain())
}

pub fn own_interval(record: &TelemetryRecord) -> &MssqlManagedInstanceResourceSample {
    match record {
        TelemetryRecord::ResourceSample(ResourceSampleRecord::Engine(EngineInterval::Mssql(own))) => own,
        _ => panic!("expected the original interval of a managed instance"),
    }
}

pub fn managed_instance_resource_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let available = MssqlCatalogAvailability::Available;
    let owner = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("private-current-machine"),
        native: NativeIdentity::new("private-current-instance"),
    };
    let target = CollectionTarget::Shared(owner.clone());
    let history = MssqlManagedInstanceResourceHistory {
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T06:01:00Z".into(),
        native_engine_edition: 8,
        observed_at: "2020-01-01T06:10:00Z".into(),
        current_reader: Some(Box::new(NativeReadContext {
            target,
            partition: SourcePartition::InstanceLocal {
                member: Some(owner),
                epoch: Some("private-current-process".into()),
            },
            observed_from: "2020-01-01T06:10:00Z".into(),
            observed_until: "2020-01-01T06:10:00Z".into(),
            database_writable: None,
        })),
        coverage: StateSourceCoverage::collected(MANAGED_INSTANCE_RESOURCES.id.into(), 1),
        native_rows: 1,
        layout: MssqlManagedInstanceResourceLayout {
            interval: available,
            cpu: available,
            virtual_core_count: available,
            reserved_storage_mb: available,
            storage_space_used_mb: available,
            io_request: available,
            io_bytes_read: available,
            io_bytes_written: available,
            resource_type: available,
            resource_name: available,
            sku: available,
            hardware_generation: MssqlCatalogAvailability::Unsupported,
        },
    };
    let source = CollectionDescription {
        target: history.current_reader.as_ref().unwrap().target.clone(),
        source: MANAGED_INSTANCE_RESOURCES.id.into(),
        partition: SourcePartition::Target,
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::bounded_samples(
            history.from.clone(),
            history.until.clone(),
            history.observed_at.clone(),
            history.coverage.clone(),
            crate::capture_fixtures::MssqlFact::MssqlManagedInstanceResourcesScope(Box::new(history)),
        ),
    };
    let row = TelemetryRecord::from(MssqlManagedInstanceResourceSample {
        started_at: "2020-01-01T06:00:00.000000000Z".into(),
        ended_at: "2020-01-01T06:00:15.000000000Z".into(),
        avg_cpu_percent: Some("12.34".into()),
        virtual_core_count: Some("8".into()),
        reserved_storage_mb: Some("1048576".into()),
        storage_space_used_mb: Some("9007199254740992.25".into()),
        io_request: Some("9007199254740993".into()),
        io_bytes_read: Some("9223372036854775807".into()),
        io_bytes_written: Some("0".into()),
        resource_type: Some("managed_instance".into()),
        resource_name: Some("private-mi-service-name".into()),
        sku: Some("General Purpose".into()),
        hardware_generation: None,
    });
    assert!(source.partition_is_consistent());
    ExportedRecord::new_in(
        &source,
        &fixture().0.capture,
        row.clone(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    (source, vec![row])
}

pub use culprit_core::telemetry::fixture::cases::ManagedInstanceResourceCase;

pub fn managed_instance_resource_case(
    case: ManagedInstanceResourceCase,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, mut rows) = managed_instance_resource_evidence();
    let SourceObservation::SampleHistory {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlManagedInstanceResourcesScope(mut history),
            )),
        ..
    } = source.observation
    else {
        panic!()
    };
    match case {
        ManagedInstanceResourceCase::Complete => {}
        ManagedInstanceResourceCase::Partial => {
            history.coverage = StateSourceCoverage::observed(MANAGED_INSTANCE_RESOURCES.id.into(), 1, false);
            history.coverage.stopped = Some(CollectionStop::RowLimit);
            history.native_rows = 2;
        }
        ManagedInstanceResourceCase::Denied | ManagedInstanceResourceCase::Unsupported => {
            let denied = case == ManagedInstanceResourceCase::Denied;
            history.coverage = StateSourceCoverage::unavailable(
                MANAGED_INSTANCE_RESOURCES.id.into(),
                if denied { culprit_model::ErrorCode::PermissionDenied } else { culprit_model::ErrorCode::Unsupported },
                None,
            );
            history.native_rows = 0;
            history.current_reader = None;
            history.layout.interval =
                if denied { MssqlCatalogAvailability::PermissionDenied } else { MssqlCatalogAvailability::Unsupported };
            rows.clear();
        }
        ManagedInstanceResourceCase::NoRows => {
            history.coverage = StateSourceCoverage::observed(MANAGED_INSTANCE_RESOURCES.id.into(), 0, false);
            history.native_rows = 0;
            rows.clear();
        }
        ManagedInstanceResourceCase::NativeNull | ManagedInstanceResourceCase::CpuUnsupported => {
            let TelemetryRecord::ResourceSample(ResourceSampleRecord::Engine(EngineInterval::Mssql(native))) =
                &mut rows[0]
            else {
                panic!()
            };
            native.avg_cpu_percent = None;
            if case == ManagedInstanceResourceCase::CpuUnsupported {
                history.layout.cpu = MssqlCatalogAvailability::Unsupported;
            } else {
                native.virtual_core_count = None;
                native.storage_space_used_mb = None;
                native.io_request = None;
            }
        }
    }
    source.observation = SourceObservation::bounded_samples(
        history.from.clone(),
        history.until.clone(),
        history.observed_at.clone(),
        history.coverage.clone(),
        crate::capture_fixtures::MssqlFact::MssqlManagedInstanceResourcesScope(history),
    );
    assert!(source.partition_is_consistent());
    for row in &rows {
        ExportedRecord::new_in(
            &source,
            &fixture().0.capture,
            row.clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
    }
    (source, rows)
}
