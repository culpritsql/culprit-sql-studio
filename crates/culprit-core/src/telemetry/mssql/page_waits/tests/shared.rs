use super::{PageWaitObservation, SOURCE, fixtures, observation, snapshot};
use crate::{
    facts::mssql::bind_page_wait,
    telemetry::{
        CollectionDescription, ExportedRecord, NativeDataset, SnapshotDataset, SourceObservation,
        StateSnapshotDescription, TelemetryRecord,
    },
};
use culprit_model::{CaptureIdentity, SourceContinuity, StateSourceCoverage};
use culprit_mssql::request_work::page_waits::{
    MSSQL_SHARED_TEMPDB_DATABASE_KIND, MSSQL_TEMPDB_PRIMARY_FILE_KIND, MappedPageIdentity, PageTargetIdentityBasis,
    PageTargetScope, PageWaitTargetKind,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{ActivityWaitOwner, CollectionTarget, SourcePartition};

fn shared_observation() -> PageWaitObservation {
    bind_page_wait(fixtures::shared_observation())
}

fn primary_file_observation(kind: PageWaitTargetKind) -> PageWaitObservation {
    bind_page_wait(fixtures::primary_file_observation(kind))
}

fn source(row: &PageWaitObservation) -> CollectionDescription {
    let PageTargetScope::SharedResource { context } = &row.target.as_ref().unwrap().scope else { panic!() };
    CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(SOURCE.into(), 1, false)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                database_writable: None,
                original_activity: None,
            }),
        ),
    }
}

#[test]
fn shared_target_authority_precedes_the_wait_without_moving_the_original_request_or_inventing_ownership() {
    let row = shared_observation();
    let original = observation().request;
    assert_eq!(row.request.key, original.key);
    assert_eq!(row.request.database, original.database);
    assert_eq!(row.request.wait.as_ref().unwrap().owners, original.wait.unwrap().owners);
    assert!(row.is_valid());
    assert!(crate::telemetry::page_wait_fits_source(&row, &source(&row)));
    let mut snapshot = snapshot();
    snapshot.observations = vec![row.clone()];
    assert!(snapshot.is_valid());
    assert!(row.target.as_ref().unwrap().is_valid());
    assert_eq!(serde_json::from_str::<PageWaitObservation>(&serde_json::to_string(&row).unwrap()).unwrap(), row);
}

#[test]
fn export_binds_a_valid_shared_page_to_its_own_authenticated_owner_and_native_epoch() {
    let roster = culprit_portable_roster::builtin_roster();
    let row = shared_observation();
    let capture = CaptureIdentity { observation_id: "shared-page-export".into(), revision: None };
    let record = TelemetryRecord::Operational(crate::Observation::sample(
        SOURCE,
        row.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(Box::new(
            row.clone(),
        )))),
    ));
    assert!(
        ExportedRecord::new_in(
            &source(&row),
            &capture,
            record.clone(),
            crate::test_support::engine(&roster, &source(&row).target.engine())
        )
        .is_ok()
    );
    for changed in ["owner", "epoch", "bounds"] {
        let mut description = source(&row);
        match changed {
            "owner" => {
                let CollectionTarget::Shared(resource) = &mut description.target else { panic!() };
                resource.native.id = "another-native-resource".into();
                let SourcePartition::InstanceLocal { member, .. } = &mut description.partition else { panic!() };
                *member = Some(resource.clone());
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut description.partition else { panic!() };
                *epoch = Some("another-native-epoch".into());
            }
            "bounds" => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope { .. })),
                } = &mut description.observation
                else {
                    panic!()
                };
                snapshot.observed_from = row.observed_from.clone();
            }
            _ => unreachable!(),
        }
        assert!(row.is_valid(), "the original point remains valid independently of {changed}");
        assert!(
            ExportedRecord::new_in(
                &description,
                &capture,
                record.clone(),
                crate::test_support::engine(&roster, &description.target.engine())
            )
            .is_err(),
            "{changed}"
        );
    }
}

#[test]
fn shared_scope_and_original_native_bounds_must_match_the_actual_capture_not_an_application_label() {
    let row = shared_observation();
    let mut description = source(&row);
    if let SourcePartition::InstanceLocal { epoch, .. } = &mut description.partition {
        *epoch = Some("another-process".into());
    }
    assert!(!crate::telemetry::page_wait_fits_source(&row, &description));
    let mut description = source(&row);
    let SourceObservation::Snapshot {
        snapshot: frame,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope { .. })),
    } = &mut description.observation
    else {
        panic!()
    };
    frame.observed_from = row.observed_from.clone();
    assert!(
        !crate::telemetry::page_wait_fits_source(&row, &description),
        "earlier native authority is not inside the later wait-only interval"
    );
    let mut snapshot = snapshot();
    snapshot.observations = vec![row.clone()];
    snapshot.observed_from = row.observed_from.clone();
    assert!(!snapshot.is_valid());
    let mut changed = row;
    let PageTargetScope::SharedResource { context } = &mut changed.target.as_mut().unwrap().scope else { panic!() };
    context.observed_until = "2026-11-13T10:00:00.600000Z".into();
    assert!(!changed.is_valid(), "the later request check must be bracketed by shared-source proof");
}

#[test]
fn sharing_a_shared_page_snapshot_redacts_resource_authority_and_rebinds_identities_idempotently() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original = super::demo_snapshot();
    let mut pages = snapshot();
    pages.observations = vec![shared_observation()];
    super::attach_page_waits(&mut original, &mut pages);
    crate::redact::stamp_snapshot_for_test(&mut original);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let public = crate::facts::mssql::page_waits(&shared).unwrap();
    assert!(public.is_valid());
    assert_eq!(
        crate::facts::mssql::page_waits(&original).unwrap(),
        &pages,
        "sharing never mutates native archive evidence"
    );
    let original_target = pages.observations[0].target.as_ref().unwrap();
    let shared_target = public.observations[0].target.as_ref().unwrap();
    let PageTargetScope::SharedResource { context: before } = &original_target.scope else { panic!() };
    let PageTargetScope::SharedResource { context: after } = &shared_target.scope else { panic!() };
    assert_eq!(before.observed_from, after.observed_from);
    assert_eq!(before.observed_until, after.observed_until);
    assert_eq!(before.database_writable, after.database_writable);
    assert_ne!(before.target, after.target);
    assert_ne!(before.partition, after.partition);
    assert!(shared_target.is_valid());
    let encoded = serde_json::to_string(public).unwrap();
    for canary in
        ["native-machine", "native-instance", "native-process-epoch", "native-tempdb-guid", "native-tempdb-file"]
    {
        assert!(!encoded.contains(canary), "{canary}");
    }
    let twice = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    assert_eq!(crate::facts::mssql::page_waits(&twice), Some(public));
}

#[test]
fn a_tempdb_primary_epoch_maps_only_native_intrinsic_pages_without_a_file_guid_or_header_version() {
    let roster = culprit_portable_roster::builtin_roster();
    for kind in [PageWaitTargetKind::Pfs, PageWaitTargetKind::Gam, PageWaitTargetKind::Sgam] {
        for header_version in [None, Some(1)] {
            let mut row = primary_file_observation(kind);
            row.target.as_mut().unwrap().header.header_version = header_version;
            let target = row.target.as_ref().unwrap();
            assert!(target.is_valid());
            assert!(row.is_valid());
            assert!(crate::telemetry::page_wait_fits_source(&row, &source(&row)));
            assert_eq!(target.file.id, "1");
            assert!(!target.file.qualifiers.contains_key("file_guid"));
            assert!(!target.file.qualifiers.contains_key("create_lsn"));
            assert!(target.object.is_none());
            assert!(
                row.request
                    .wait
                    .as_ref()
                    .unwrap()
                    .owners
                    .iter()
                    .all(|owner| { matches!(owner, ActivityWaitOwner::Unknown { .. }) })
            );
            let encoded = serde_json::to_string(&row).unwrap();
            assert!(encoded.contains("local-tempdb-primary-file-epoch"));
            assert_eq!(serde_json::from_str::<PageWaitObservation>(&encoded).unwrap(), row);
            let record = TelemetryRecord::Operational(crate::Observation::sample(
                SOURCE,
                row.key().unwrap(),
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(
                    Box::new(row.clone()),
                ))),
            ));
            let capture = CaptureIdentity { observation_id: "tempdb-primary-epoch".into(), revision: None };
            assert!(
                ExportedRecord::new_in(
                    &source(&row),
                    &capture,
                    record,
                    crate::test_support::engine(&roster, &source(&row).target.engine())
                )
                .is_ok()
            );
        }
    }
    assert!(shared_observation().is_valid(), "the original GUID-based contract remains unchanged");
}

#[test]
fn primary_file_database_epoch_qualifiers_cannot_be_substituted_without_rebinding_its_native_scope() {
    for key in ["database_guid", "recovery_fork_guid", "database_created_without_offset"] {
        let mut row = primary_file_observation(PageWaitTargetKind::Pfs);
        let target = row.target.as_mut().unwrap();
        target.database.qualifiers.insert(key.into(), "substituted-native-value".into());
        assert!(!target.is_valid(), "{key}");
    }
    let row = primary_file_observation(PageWaitTargetKind::Pfs);
    let mut changed = source(&row);
    let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
    *epoch = Some("replacement-process".into());
    assert!(!crate::telemetry::page_wait_fits_source(&row, &changed));
}

#[test]
fn sharing_primary_file_witnesses_keeps_structural_facts_and_redacts_native_authority_idempotently() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original = super::demo_snapshot();
    let mut pages = snapshot();
    pages.observations = [PageWaitTargetKind::Pfs, PageWaitTargetKind::Gam, PageWaitTargetKind::Sgam]
        .into_iter()
        .map(primary_file_observation)
        .collect();
    super::attach_page_waits(&mut original, &mut pages);
    crate::redact::stamp_snapshot_for_test(&mut original);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let public = crate::facts::mssql::page_waits(&shared).unwrap();
    assert!(public.is_valid());
    assert_eq!(crate::facts::mssql::page_waits(&original), Some(&pages));
    for row in &public.observations {
        let target = row.target.as_ref().unwrap();
        assert_eq!(target.identity_basis, PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch);
        assert_eq!(target.database.id, "2");
        assert_eq!(target.file.id, "1");
        assert_eq!(target.database.qualifiers["kind"], MSSQL_SHARED_TEMPDB_DATABASE_KIND);
        assert_eq!(target.file.qualifiers["kind"], MSSQL_TEMPDB_PRIMARY_FILE_KIND);
        assert_eq!(target.file.qualifiers["file_type"], "0");
        assert_eq!(target.file.qualifiers["file_state"], "0");
        assert_eq!(target.database.qualifiers["database_created_without_offset"], "2026-11-13T09:00:00.0000000");
        assert!(target.is_valid());
    }
    let encoded = serde_json::to_string(public).unwrap();
    for canary in
        ["native-machine", "native-instance", "native-process-epoch", "native-tempdb-guid", "native-tempdb-fork"]
    {
        assert!(!encoded.contains(canary), "{canary}");
    }
    assert_eq!(
        crate::facts::mssql::page_waits(
            &crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        ),
        Some(public)
    );
}

#[test]
fn sharing_cannot_launder_a_primary_file_witness_after_its_basis_was_swapped() {
    let roster = culprit_portable_roster::builtin_roster();
    for basis in [PageTargetIdentityBasis::DatabaseIncarnation, PageTargetIdentityBasis::LocalDatabaseFileEpoch] {
        let mut original = super::demo_snapshot();
        let mut row = primary_file_observation(PageWaitTargetKind::Pfs);
        row.request.database = Some(original.server.database.clone());
        assert!(row.is_valid());
        row.target.as_mut().unwrap().identity_basis = basis;
        assert!(!row.target.as_ref().unwrap().is_valid());
        let mut pages = snapshot();
        pages.observations = vec![row];
        crate::facts::mssql::set_page_waits(&mut original, Some(pages)).unwrap();
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        // An invalid original cannot be turned into a valid observation by removing the witness.
        assert!(crate::facts::mssql::page_waits(&shared).is_none());
        let unavailable = shared.sources.iter().find(|source| source.source.as_str() == SOURCE).unwrap();
        assert_eq!(unavailable.state, culprit_model::coverage::SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(culprit_model::t!("view.page_waits.invalid_capture").as_str()));
        assert!(shared.notes.iter().any(|note| note.collector == SOURCE));
        assert!(!serde_json::to_string(&shared).unwrap().contains("native-tempdb-guid"));
    }
}
