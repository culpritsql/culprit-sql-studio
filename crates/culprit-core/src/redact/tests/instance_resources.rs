use crate::SnapshotDraft;
use culprit_model::{
    coverage::{SourceState, StateSourceCoverage},
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_mssql::resources::instance::{INSTANCE_RESOURCES_SOURCE, InstanceResourceRead};
use culprit_protocol::{CollectionTarget, NativeReadContext, ObservationReadContext, SourcePartition};

fn private_instance_read() -> InstanceResourceRead {
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("INSTANCE-PRIVATE-namespace")
            .qualified("endpoint", "INSTANCE-PRIVATE-host.example"),
        native: NativeIdentity::new("INSTANCE-PRIVATE-member").qualified("owner", "INSTANCE-PRIVATE-owner"),
    };
    InstanceResourceRead {
        context: ObservationReadContext::Native {
            context: Box::new(NativeReadContext {
                target: CollectionTarget::Shared(member.clone()),
                partition: SourcePartition::InstanceLocal {
                    member: Some(member),
                    epoch: Some("INSTANCE-PRIVATE-process".into()),
                },
                observed_from: "2020-01-01T11:59:59Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                database_writable: None,
            }),
        },
        source: StateSourceCoverage::collected(INSTANCE_RESOURCES_SOURCE.into(), 1),
        observation: Some(Box::new(
            serde_json::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/instance-resources.native.json"
            )))
            .unwrap(),
        )),
        read_complete: true,
    }
}

fn snapshot_with_instance_read(read: InstanceResourceRead) -> SnapshotDraft {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    culprit_mssql::facts::scan::set_instance_resources(&mut snapshot, Some(Box::new(read))).unwrap();
    snapshot
}

#[test]
fn a_shared_instance_read_is_shown_as_it_was_taken() {
    let roster = culprit_portable_roster::builtin_roster();
    let read = private_instance_read();
    assert!(read.is_valid());
    let snapshot = snapshot_with_instance_read(read.clone());
    let original = serde_json::to_value(&snapshot).unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let retained = culprit_mssql::facts::scan::instance_resources(&shared).unwrap();
    assert!(retained.is_valid());
    assert_eq!(serde_json::to_value(retained).unwrap(), serde_json::to_value(&read).unwrap());
    assert_eq!(
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap(),
        serde_json::to_value(&shared).unwrap()
    );
    assert_eq!(serde_json::to_value(&snapshot).unwrap(), original);
}

#[test]
fn invalid_original_instance_measurements_are_withheld_with_a_persistent_unavailable_marker() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut read = private_instance_read();
    read.observation.as_deref_mut().unwrap().memory.process_rows = 2;
    assert!(!read.is_valid(), "a non-singleton memory population cannot retain representative flags or values");
    assert!(read.observation.as_deref().unwrap().key().is_err(), "an invalid point cannot establish a native record");
    let original = snapshot_with_instance_read(read);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    assert!(culprit_mssql::facts::scan::instance_resources(&shared).is_none());
    let gap = shared.sources.iter().find(|source| source.source == INSTANCE_RESOURCES_SOURCE).unwrap();
    assert_eq!(gap.state, SourceState::Unavailable);
    assert_eq!(gap.reason_text(), Some(culprit_model::t!("view.instance_resources.invalid").as_str()));
    assert_eq!(
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap(),
        serde_json::to_value(&shared).unwrap()
    );
    assert!(culprit_mssql::facts::scan::instance_resources(&original).is_some());
}

/// Whoever embeds Culprit can hand in what it read without an outcome of the read.
#[test]
fn a_scan_with_the_read_of_an_option_holds_what_the_option_asked_for() {
    use crate::SnapshotOptIn;
    let holds = |snapshot: &SnapshotDraft| -> Vec<SnapshotOptIn> {
        SnapshotOptIn::declared().into_iter().filter(|option| option.has_evidence(snapshot)).collect()
    };
    let mut snapshot = snapshot_with_instance_read(private_instance_read());
    assert_eq!(holds(&snapshot), [SnapshotOptIn::SharedResources]);
    culprit_mssql::facts::scan::set_instance_resources(&mut snapshot, None).unwrap();
    assert!(holds(&snapshot).is_empty());
}

/// A report that was left out would look like a server that was never asked.
#[test]
fn a_scan_whose_own_instance_read_contradicts_itself_says_so_in_its_section() {
    let roster = culprit_portable_roster::builtin_roster();
    let analyzed = |snapshot: SnapshotDraft| {
        let owner = crate::test_support::engine(&roster, &snapshot.server.engine);
        crate::analysis::Pipeline::builtin().run_admitted(snapshot, &roster, owner).unwrap()
    };
    let mut read = private_instance_read();
    let whole = analyzed(snapshot_with_instance_read(read.clone()));
    let invalid = culprit_model::t!("view.instance_resources.invalid");
    let report = crate::test_support::instance_resources(&whole.sections).unwrap();
    assert_eq!((report.source_state, report.limitations.contains(&invalid)), (SourceState::Collected, false));

    read.observation.as_deref_mut().unwrap().memory.process_rows = 2;
    let refused = analyzed(snapshot_with_instance_read(read));
    let report = crate::test_support::instance_resources(&refused.sections).unwrap();
    assert_eq!((report.source_state, report.limitations.contains(&invalid)), (SourceState::Unavailable, true));
    let outcome = refused.snapshot.source_outcome(INSTANCE_RESOURCES_SOURCE).unwrap();
    assert_eq!((outcome.state, outcome.reason_text()), (SourceState::Unavailable, Some(invalid.as_str())));
}
