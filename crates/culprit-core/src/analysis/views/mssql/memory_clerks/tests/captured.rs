use super::{
    CapturedOperationalRead, CollectionDescription, Snapshot, SnapshotDataset, SourceObservation, SourceState,
    StateSnapshotDescription, StateSourceCoverage, TelemetryRecord, context, observation, sample, snapshot,
};
use crate::analysis::labelled::{explain_captured, explain_scan};
use culprit_model::{
    CaptureIdentity, CaptureRevision, SectionStatus,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
    runtime_measurement::MeasurementValue,
    time::SourceContinuity,
};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, SourcePartition};

fn captured() -> CapturedOperationalRead {
    let resource = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("original-private-clerk-namespace"),
        native: NativeIdentity::new("original-private-clerk-instance"),
    };
    let mut unrelated = sample(2);
    unrelated.identity = NativeIdentity::new("unrelated-original-group");
    let mut other = observation(unrelated);
    other.source = "unrelated original native source".into();
    let observations = vec![observation(sample(0)), observation(sample(1)), other];
    let description = CollectionDescription {
        target: CollectionTarget::Shared(resource.clone()),
        partition: SourcePartition::InstanceLocal {
            member: Some(resource),
            epoch: Some("original-native-process".into()),
        },
        source: "original-operational-reader".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: context().observed_from,
            observed_until: context().observed_until,
            records: 3,
            sources: vec![
                StateSourceCoverage::collected(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(), 2),
                StateSourceCoverage::collected("unrelated original native source".into(), 1),
            ],
        }),
    };
    let identity = CaptureIdentity {
        observation_id: "c".repeat(32),
        revision: Some(CaptureRevision { outbox_id: "d".repeat(32), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    let capture = DiagnosticCaptureRef {
        capture: identity.clone(),
        manifest_sha256: digest(b"original-clerk-capture-manifest").into(),
        source_scope_id: description.captured_range().unwrap().scope_id,
    };
    let positions = observations
        .iter()
        .enumerate()
        .map(|(ordinal, row)| {
            let row = {
                let source: &crate::telemetry::CollectionDescription = &description;
                let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
                let owner = roster.require(&source.target.engine()).unwrap();
                crate::telemetry::ExportedRecord::new_in(
                    source,
                    &identity,
                    TelemetryRecord::Operational(row.clone()),
                    owner,
                )
            }
            .unwrap();
            CapturedSnapshotPosition::from_export(&row, ordinal as u32).unwrap()
        })
        .collect();
    crate::telemetry::VerifiedOperationalRead::captured(description, capture, positions, observations, true)
        .unwrap()
        .into_read()
}

#[test]
fn original_shared_capture_reanalysis_preserves_scope_clocks_and_unrelated_rows() {
    let raw = captured();
    let original_bytes = serde_json::to_vec(&raw).unwrap();
    let mut snapshot = snapshot();
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = None;
    culprit_mssql::facts::scan::set_saved_section(
        &mut snapshot,
        LabelledSection::MemoryClerks,
        Some(Box::new(raw.clone())),
    )
    .unwrap();
    let decoded: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let report = explain_scan(LabelledSection::MemoryClerks, &decoded).unwrap().unwrap();
    let original_context = raw.context().unwrap();
    assert_eq!(report.header.provenance, original_context.section_origin().unwrap());
    assert_eq!(report.value("observed_from").unwrap().shown(), original_context.observed_from);
    assert_eq!(report.value("observed_until").unwrap().shown(), original_context.observed_until);
    assert_eq!(report.value("source_rows").unwrap().shown(), "2");
    assert_eq!(report.header.observed_rows, Some(2));
    assert_eq!(report.body.entries[0].value("pages_kb").unwrap().shown(), "9007199254740993");
    let retained = culprit_mssql::facts::scan::saved_section(&decoded, LabelledSection::MemoryClerks).unwrap();
    assert_eq!(retained.description.observation.snapshot().unwrap().records, 3);
    assert_eq!(retained.observations.len(), 3);
    assert_eq!(retained.origin.positions[2].row_ordinal, 2);
    assert_eq!(serde_json::to_vec(retained).unwrap(), original_bytes);
    assert!(decoded.pressure.as_ref().unwrap().native.resource_counters.is_none());
}

#[test]
fn missing_original_clerk_bodies_retain_native_counts_and_other_source_positions() {
    let mut raw = captured();
    raw.observations.drain(..2);
    raw.origin.positions.drain(..2);
    raw.read_complete = false;
    assert!(raw.is_valid());
    let report = explain_captured(LabelledSection::MemoryClerks, &raw).unwrap();
    assert_eq!(report.header.status, SectionStatus::Partial);
    assert_eq!(report.value("source_rows").unwrap().shown(), "2");
    assert_eq!(report.header.observed_rows, Some(0));
    assert_eq!(raw.origin.positions[0].row_ordinal, 2);
    assert_eq!(raw.observations[0].source, "unrelated original native source");
    assert!(report.body.entries.is_empty());
}

#[test]
fn captured_and_live_clerk_populations_conflict_instead_of_being_pooled_or_overwritten() {
    let mut snapshot = snapshot();
    culprit_mssql::facts::scan::set_saved_section(
        &mut snapshot,
        LabelledSection::MemoryClerks,
        Some(Box::new(captured())),
    )
    .unwrap();
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![sample(8)]);
    assert!(explain_scan(LabelledSection::MemoryClerks, &snapshot).is_err());
    let report = {
        let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(report.sections.section("memory_clerks").unwrap().header.status, SectionStatus::Unavailable);
    assert!(
        report
            .snapshot
            .sources
            .iter()
            .any(|source| source.source == culprit_mssql::read_sources::resources::MEMORY_CLERKS.id
                && source.state == SourceState::Unavailable)
    );
    assert_eq!(
        culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::MemoryClerks)
            .unwrap()
            .observations
            .len(),
        3
    );
    assert_eq!(report.snapshot.pressure.as_ref().unwrap().native.resource_counters.as_ref().unwrap().len(), 1);
}

#[test]
fn changed_original_bytes_or_a_database_target_do_not_gain_captured_clerk_authority() {
    let mut raw = captured();
    let crate::ObservationBody::CounterSet(group) = &mut raw.observations[0].body else { panic!() };
    group.counters[1].value = MeasurementValue::count(9_007_199_254_740_994);
    assert!(raw.observations[0].is_valid());
    assert!(explain_captured(LabelledSection::MemoryClerks, &raw).is_err());
    let original = captured();
    let mut description = original.description;
    description.target = context().target;
    description.partition = SourcePartition::Target;
    let identity = original.origin.capture.capture.clone();
    let capture = DiagnosticCaptureRef {
        source_scope_id: description.captured_range().unwrap().scope_id,
        ..original.origin.capture
    };
    let positions = original
        .observations
        .iter()
        .enumerate()
        .map(|(ordinal, row)| {
            let row = {
                let source: &crate::telemetry::CollectionDescription = &description;
                let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
                let owner = roster.require(&source.target.engine()).unwrap();
                crate::telemetry::ExportedRecord::new_in(
                    source,
                    &identity,
                    TelemetryRecord::Operational(row.clone()),
                    owner,
                )
            }
            .unwrap();
            CapturedSnapshotPosition::from_export(&row, ordinal as u32).unwrap()
        })
        .collect();
    let database_read = crate::telemetry::VerifiedOperationalRead::captured(
        description,
        capture,
        positions,
        original.observations,
        true,
    )
    .unwrap()
    .into_read();
    assert!(database_read.is_valid());
    assert!(explain_captured(LabelledSection::MemoryClerks, &database_read).is_err());
}

#[test]
fn a_shared_scan_keeps_captured_memory_clerks() {
    let mut snapshot = snapshot();
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = None;
    culprit_mssql::facts::scan::set_saved_section(
        &mut snapshot,
        LabelledSection::MemoryClerks,
        Some(Box::new(captured())),
    )
    .unwrap();
    let shared = crate::test_support::shared(&snapshot);
    assert_eq!(
        culprit_mssql::facts::scan::saved_section(&shared, LabelledSection::MemoryClerks),
        culprit_mssql::facts::scan::saved_section(&snapshot, LabelledSection::MemoryClerks)
    );
    let section = |snapshot| {
        serde_json::to_value(explain_scan(LabelledSection::MemoryClerks, snapshot).unwrap().unwrap()).unwrap()
    };
    assert_eq!(section(&shared), section(&snapshot));
}
