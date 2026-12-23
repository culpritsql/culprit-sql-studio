use super::Finding;
use crate::SnapshotDraft as Snapshot;
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    file_kind::FileKind,
    resources::{FileIo, FileIoContext, FileScope, FileWriteOperation},
};

fn file(name: &str) -> FileIo {
    FileIo {
        name: name.into(),
        name_token: Some(culprit_model::RedactionToken::parse(&format!("redacted-{}", "b".repeat(64))).unwrap()),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        database: Some("culprit_demo".into()),
        reads: 4_000.0,
        read_ms: Some(120_000.0),
        read_bytes: Some(4_000.0 * 8_192.0),
        writes: 4_000.0,
        write_ms: Some(120_000.0),
        write_bytes: Some(4_000.0 * 8_192.0),
        scope: Some(FileScope::Database),
        stats_reset: Some("2026-11-12T10:00:00Z".into()),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: Some(FileWriteOperation::Write),
    }
}

fn snapshot(mut files: Vec<FileIo>) -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    for file in &mut files {
        file.database = Some(snapshot.server.database.clone());
    }
    snapshot.taken_at = "2026-11-13T10:00:00Z".into();
    snapshot.pressure.get_or_insert_default().files = files;
    snapshot.redaction_stamps = Some(culprit_model::resources::StorageIdentities::fixture_stamps(
        &snapshot.server.database,
        &snapshot.pressure.as_ref().unwrap().files,
    ));
    snapshot
        .sources
        .retain(|source| !culprit_model::coverage::same_source(&source.source, crate::source_id::FILE_LATENCY));
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(crate::source_id::FILE_LATENCY).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    snapshot
}

#[test]
fn registered_storage_means_the_same_on_scan_and_replay_and_needs_trusted_labels() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;

    let mut observation = snapshot(vec![file("data")]);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&observation.server.engine)).unwrap();
    let owner = roster.require(&observation.server.engine).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let replay = |snapshot| {
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap()
    };
    let live = pipeline.run_with_contributions(observation.clone(), &roster, owner, &contributions).unwrap();
    let native_storage = |findings: &[Finding]| {
        findings.iter().filter(|finding| !finding.facts.storage_files.is_empty()).cloned().collect::<Vec<_>>()
    };
    let retained = replay(observation.clone());
    let live = native_storage(&live.findings);
    let retained = native_storage(&retained.findings);
    assert_eq!(live.len(), 1);
    assert_eq!(serde_json::to_value(&retained).unwrap(), serde_json::to_value(&live).unwrap());

    observation.pressure.as_mut().unwrap().files[0].name_token = None;
    assert!(native_storage(&replay(observation).findings).is_empty());
}
