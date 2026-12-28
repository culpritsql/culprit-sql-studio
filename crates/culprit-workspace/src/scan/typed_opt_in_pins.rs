use super::record_unreported_optional_sources_in;
use culprit_core::{SnapshotDraft as Snapshot, source_id, telemetry::ActivityObservation};
use culprit_model::{coverage::SourceState, identity::DatabaseIdentity, snapshot_options::SnapshotOptions};
use culprit_mssql::request_work::memory::RequestMemorySnapshot;
use culprit_protocol::{NativeReadContext, SourcePartition};

#[test]
fn scan_backstop_uses_typed_request_memory_when_the_provider_has_no_source_outcome() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let clock = "2026-01-01T00:00:00Z";
    let read = RequestMemorySnapshot::<ActivityObservation> {
        context: NativeReadContext {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                &snapshot.server.database,
                "fixture.invalid",
                1433,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal { member: None, epoch: None },
            observed_from: clock.into(),
            observed_until: clock.into(),
            database_writable: None,
        },
        source: source_id::CURRENT_REQUEST_MEMORY.into(),
        observed_at: clock.into(),
        observations: vec![],
    };
    assert!(read.is_valid());
    culprit_mssql::facts::scan::set_request_memory(&mut snapshot, Some(read)).unwrap();
    snapshot.sources.clear();
    let note_count = snapshot.notes.len();
    let request = SnapshotOptions { collect_request_memory: true, ..Default::default() };
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();

    record_unreported_optional_sources_in(&mut snapshot, &request, owner);
    assert!(snapshot.sources.is_empty(), "the typed empty read answers the opt-in");
    assert_eq!(snapshot.notes.len(), note_count);

    culprit_mssql::facts::scan::set_request_memory(&mut snapshot, None).unwrap();
    record_unreported_optional_sources_in(&mut snapshot, &request, owner);
    let [outcome] = snapshot.sources.as_slice() else { panic!("one unavailable backstop") };
    assert_eq!((outcome.source.as_str(), outcome.state), (source_id::CURRENT_REQUEST_MEMORY, SourceState::Unavailable));
    assert_eq!(snapshot.notes.len(), note_count + 1);
}
