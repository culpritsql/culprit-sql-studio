use crate::telemetry::SnapshotDataset;
use crate::telemetry::WaitCounterBinding;
use crate::telemetry::{CollectionDescription, NativeDataset};
use crate::telemetry::{CollectionRequest, SourceObservation, StateSnapshotDescription};
use crate::telemetry::{CollectionSelection, WaitCounterSnapshot};
use culprit_model::{MeasurementScope, coverage::SourceState, identity::SharedResourceKind, time::ResetMarker};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SourceContinuity, StateSourceCoverage};
use culprit_mssql::resources::pool::{
    self, MSSQL_POOL_CURRENT_SOURCE, MssqlPoolCurrentAuthority, MssqlPoolCurrentPoint, MssqlPoolScopeQualification,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionSubject;
use culprit_protocol::wait_semantics::WaitCounterObservation;
use culprit_protocol::{CollectionTarget, ObservationReadContext, SourcePartition};
fn point(at: &str) -> MssqlPoolCurrentPoint {
    MssqlPoolCurrentPoint {
        pool: SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("logical-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("elastic-pool"),
        },
        member: NativeIdentity::new("logical-server")
            .qualified("logical_database_guid", "11111111-1111-1111-1111-111111111111")
            .qualified("physical_database_guid", "22222222-2222-2222-2222-222222222222"),
        database_id: 7,
        database_name: "anchor".into(),
        engine_edition: 5,
        native_tier: Some("General Purpose".into()),
        server_performance_state: Some(true),
        database_writable: true,
        observed_at: at.into(),
    }
}
fn source() -> CollectionDescription {
    let before = point("2026-11-21T00:00:00Z");
    CollectionDescription {
        target: CollectionTarget::Shared(before.pool.clone()),
        source: MSSQL_POOL_CURRENT_SOURCE.into(),
        partition: SourcePartition::Target,
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
                observed_from: "2026-11-21T00:00:01Z".into(),
                observed_until: "2026-11-21T00:00:02Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(crate::source_id::WAITS.into(), 1)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope {
                authority: Box::new(MssqlPoolCurrentAuthority {
                    before,
                    after: point("2026-11-21T00:00:02Z"),
                    native: None,
                }),
            }),
        ),
    }
}
fn row() -> WaitCounterObservation {
    WaitCounterObservation {
        source: crate::source_id::WAITS.into(),
        wait_type: "WRITELOG".into(),
        mechanism: None,
        scope: MeasurementScope::Pool,
        reset: ResetMarker::Unknown,
        waiting_tasks_count: culprit_model::Counter::new(1),
        wait_time_ms: culprit_model::Counter::new(5),
        signal_wait_time_ms: culprit_model::Counter::new(1),
        max_wait_time_ms: culprit_model::Counter::new(5),
    }
}
#[test]
fn original_membership_brackets_current_data_without_claiming_process_incarnation_or_reset() {
    let source = source();
    assert!(source.partition_is_consistent() && source.observation.covers_request());
    assert!(
        source
            .matches_request(&CollectionRequest {
                subject: CollectionSubject::Shared { resource: point("2026-11-21T00:00:00Z").pool },
                selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                    MssqlDataset::WaitCounters
                ))),
                budget: Default::default(),
            })
            .is_ok()
    );
    let read = pool::wait_counter_snapshot(&source, vec![row()], true).unwrap();
    assert!(crate::telemetry::checked_wait_counters(&read, &culprit_portable_roster::engine_ids::MSSQL).is_some());
    let context = read.context.as_ref().unwrap().native().unwrap();
    assert_eq!(context.database_writable, Some(true));
    assert_eq!(context.partition, SourcePartition::Target);
    assert_eq!(read.observations[0].reset, ResetMarker::Unknown);
    assert!(serde_json::from_value::<WaitCounterSnapshot>(serde_json::to_value(&read).unwrap()).unwrap().is_valid());
}
#[test]
fn native_tier_and_visibility_are_independent_of_engine_edition_and_unknown_is_never_zero() {
    for tier in ["General Purpose", "Business Critical", "Basic", "Standard", "Premium"] {
        let mut p = point("2026-11-21T00:00:00Z");
        p.native_tier = Some(tier.into());
        assert_eq!(p.scope_qualification(), MssqlPoolScopeQualification::Qualified);
        for visibility in [None, Some(false)] {
            p.server_performance_state = visibility;
            assert_eq!(p.scope_qualification(), MssqlPoolScopeQualification::VisibilityUnavailable);
        }
    }
    for tier in [None, Some("Hyperscale"), Some("unknown-future-tier")] {
        let mut p = point("2026-11-21T00:00:00Z");
        p.native_tier = tier.map(str::to_owned);
        assert!(p.is_valid());
        assert_eq!(p.scope_qualification(), MssqlPoolScopeQualification::UnqualifiedTier);
    }
}
#[test]
fn unqualified_pool_visibility_must_be_unavailable_and_cannot_publish_rows_or_healthy_empty() {
    for visibility in [None, Some(false)] {
        let mut source = source();
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority, .. })),
            ..
        } = &mut source.observation
        else {
            panic!()
        };
        authority.before.server_performance_state = visibility;
        authority.after.server_performance_state = visibility;
        assert!(!source.partition_is_consistent());
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { .. })),
        } = &mut source.observation
        else {
            panic!()
        };
        snapshot.records = 0;
        snapshot.sources = vec![StateSourceCoverage::unavailable(
            crate::source_id::WAITS.into(),
            culprit_model::error::ErrorCode::PermissionDenied,
            None,
        )];
        assert!(source.partition_is_consistent());
        let read = pool::wait_counter_snapshot(&source, vec![], true).unwrap();
        assert_eq!(read.sources[0].state, SourceState::Unavailable);
        assert!(pool::wait_counter_snapshot(&source, vec![row()], true).is_err());
    }
}
#[test]
fn changed_native_member_pool_role_database_and_clock_refuse_one_original_authority() {
    for index in 0..8 {
        let mut source = source();
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority, .. })),
            ..
        } = &mut source.observation
        else {
            panic!()
        };
        match index {
            0 => authority.after.pool.native.id = "other".into(),
            1 => {
                authority
                    .after
                    .member
                    .qualifiers
                    .insert("physical_database_guid".into(), "33333333-3333-3333-3333-333333333333".into());
            }
            2 => authority.after.database_id = 8,
            3 => authority.after.database_name = "other".into(),
            4 => authority.after.database_writable = false,
            5 => authority.after.observed_at = "2026-11-20T00:00:00Z".into(),
            6 => authority.before.observed_at = "2026-11-21T00:00:02Z".into(),
            _ => authority.after.engine_edition = 3,
        }
        assert!(!source.partition_is_consistent(), "{index}");
        assert!(pool::wait_counter_snapshot(&source, vec![row()], true).is_err());
    }
}
#[test]
fn generic_pool_snapshot_foreign_engine_and_wrong_scope_reset_cannot_launder_pool_authority() {
    let source = source();
    for index in 0..4 {
        let mut changed = row();
        match index {
            0 => changed.scope = MeasurementScope::Database,
            1 => changed.scope = MeasurementScope::Server,
            2 => changed.reset = ResetMarker::Generation("guessed-startup".into()),
            _ => changed.source = "other".into(),
        }
        assert!(!changed.fits_source(&source));
        assert!(pool::wait_counter_snapshot(&source, vec![changed], true).is_err());
    }
    let mut generic = source.clone();
    generic.observation = SourceObservation::plain_snapshot(source.observation.snapshot().unwrap().clone());
    assert!(!generic.partition_is_consistent());
    assert!(!row().fits_source(&generic));
    let mut foreign = source.clone();
    let CollectionTarget::Shared(pool) = &mut foreign.target else { panic!() };
    pool.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(!foreign.partition_is_consistent());
}
#[test]
fn nullable_native_tier_visibility_and_saved_authority_are_required_serialized_fields() {
    let source = source();
    let read = pool::wait_counter_snapshot(&source, vec![row()], true).unwrap();
    let original = serde_json::to_value(&read).unwrap();
    let mut missing = original.clone();
    missing.as_object_mut().unwrap().remove("pool_current");
    assert!(serde_json::from_value::<WaitCounterSnapshot>(missing).is_err());
    let original = serde_json::to_value(point("2026-11-21T00:00:00Z")).unwrap();
    for field in ["native_tier", "server_performance_state"] {
        let mut missing = original.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<MssqlPoolCurrentPoint>(missing).is_err());
        let mut unknown = original.clone();
        unknown[field] = serde_json::Value::Null;
        assert!(serde_json::from_value::<MssqlPoolCurrentPoint>(unknown).unwrap().is_valid());
    }
}

#[test]
fn collector_clock_cannot_replace_pool_native_scope_authority() {
    let source = source();
    let mut read = pool::wait_counter_snapshot(&source, vec![row()], true).unwrap();
    read.pool_current = None;
    read.context = Some(ObservationReadContext::Collector {
        observed_from: "2026-11-21T00:00:01Z".into(),
        observed_until: "2026-11-21T00:00:02Z".into(),
    });
    assert!(crate::telemetry::checked_wait_counters(&read, &culprit_portable_roster::engine_ids::MSSQL).is_none());
}

#[test]
fn partial_original_body_preserves_native_count_without_manufacturing_empty_or_a_new_reset() {
    let source = source();
    let read = pool::wait_counter_snapshot(&source, vec![], false).unwrap();
    assert_eq!(read.sources[0].records, 1);
    assert!(read.observations.is_empty());
    assert!(!read.read_complete);
    assert!(read.is_valid());
    assert!(pool::wait_counter_snapshot(&source, vec![], true).is_err());
}

mod native;
