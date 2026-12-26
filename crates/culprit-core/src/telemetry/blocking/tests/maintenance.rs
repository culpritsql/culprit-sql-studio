use super::{
    CollectionDescription, FocusedRequestBinding, FocusedRequestMembership, SourceObservation, SourcePartition,
    StateSourceCoverage, digest, fixture_from, frames,
};
use crate::maintenance_blocking_report::maintenance_blocking_focus;
use crate::telemetry::{
    FocusedRequestResult, FocusedSnapshotHeader, SnapshotCaptureHeader, SnapshotDataset, StateSnapshotDescription,
};

fn sources(qualified: bool) -> (CollectionDescription, CollectionDescription) {
    let mut original = frames::source(1);
    original.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "sample",
        "fixture.invalid",
        5432,
        None,
    )
    .into();
    let (blocking, closure, _) = fixture_from(qualified, original, |id| {
        let mut row = frames::request(id);
        row.key.session.generation = "2026-11-13T09:54:01.000000Z".into();
        row.key.request.as_mut().unwrap().id = "statement".into();
        row.scope = culprit_model::ActivityScopeBasis::SessionDatabase;
        row
    });
    let mut maintenance = blocking.clone();
    maintenance.source = "postgres-maintenance-progress".into();
    maintenance.observation = SourceObservation::maintenance_progress(
        StateSnapshotDescription {
            dataset: SnapshotDataset::MaintenanceProgress,
            observed_from: "2026-11-13T11:00:00Z".into(),
            observed_until: "2026-11-13T11:00:00.1Z".into(),
            records: 0,
            sources: vec![StateSourceCoverage::observed("pg_stat_progress_create_index".into(), 0, false)],
        },
        Box::new(FocusedRequestResult {
            focus: Some(Box::new(closure.focus)),
            database_writable: Some(true),
            binding: closure.binding,
            membership: FocusedRequestMembership::NotObserved,
        }),
    );
    assert!(maintenance.partition_is_consistent());
    (maintenance, blocking)
}

#[test]
fn exact_original_receipts_link_source_headers_without_upgrading_unknown_original_members() {
    for qualified in [false, true] {
        let (earlier, later) = sources(qualified);
        let focus = maintenance_blocking_focus(&earlier, &later).unwrap();
        let (_, result) = later.observation.focused_blocking_result().unwrap();
        assert_eq!(focus, &result.focus);
        assert_eq!(focus.partition == SourcePartition::Target, !qualified);
        assert_eq!(result.binding == FocusedRequestBinding::UnverifiedOriginalScope, !qualified);
    }
}

#[test]
fn matching_request_fields_do_not_replace_an_exact_original_receipt_or_current_native_scope() {
    let (earlier, later) = sources(false);
    for field in ["parent", "member", "epoch", "target", "independent"] {
        let mut changed = earlier.clone();
        match field {
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.partition else {
                    panic!()
                };
                member.native.id = "different-current-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
                *epoch = Some("different-current-generation".into());
            }
            "target" => {
                changed.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::POSTGRES,
                    "other",
                    "db",
                    5432,
                    None,
                )
                .into()
            }
            _ => {
                let SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, result })),
                    ..
                } = &mut changed.observation
                else {
                    panic!()
                };
                if field == "independent" {
                    result.focus = None;
                    result.binding = FocusedRequestBinding::Independent;
                } else {
                    result.focus.as_mut().unwrap().parent.manifest_sha256 =
                        digest(b"different original capture proof").into();
                }
            }
        }
        assert!(maintenance_blocking_focus(&changed, &later).is_err(), "{field}");
    }
}

#[test]
fn native_order_keeps_nanosecond_precision_and_never_uses_a_delivery_clock() {
    let (mut earlier, mut later) = sources(true);
    let SourceObservation::Activity { snapshot, .. } = &mut later.observation else { panic!() };
    snapshot.at = "2026-11-13T11:00:00.100000010Z".into();
    for (until, accepted) in [
        ("2026-11-13T11:00:00.100000009Z", true),
        ("2026-11-13T11:00:00.100000011Z", false),
        ("not a native timestamp", false),
        ("", false),
    ] {
        let SourceObservation::Snapshot { snapshot, .. } = &mut earlier.observation else { panic!() };
        snapshot.observed_until = until.into();
        assert_eq!(maintenance_blocking_focus(&earlier, &later).is_ok(), accepted, "{until}");
    }
}
