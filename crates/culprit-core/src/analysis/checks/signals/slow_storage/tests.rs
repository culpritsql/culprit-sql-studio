use super::{Finding, SlowStorageCheck, t};
use crate::SnapshotDraft as Snapshot;
use culprit_model::file_kind::FileKind;
use culprit_model::plan_leaves::{Severity, Unit};
use culprit_model::resources::FileIo;

fn slow_files(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&SlowStorageCheck, snapshot)
}

fn evidence(snapshot: &Snapshot) -> CheckEvidence {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    crate::analysis::checks::KitCheck::evidence_in(
        &SlowStorageCheck,
        snapshot,
        culprit_model::engine_access::EngineAccess::admitted(owner),
    )
}
use culprit_model::{
    check_evidence::CheckEvidence,
    coverage::{SourceOutcome, SourceState},
    resources::{FileIoContext, FileScope, FileWriteOperation, IoAccounting},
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

fn snapshot(files: Vec<FileIo>) -> Snapshot {
    snapshot_for(culprit_portable_roster::engine_ids::MSSQL, files)
}

fn snapshot_for(engine: culprit_model::EngineId, mut files: Vec<FileIo>) -> Snapshot {
    let mut snapshot: Snapshot = if engine == culprit_portable_roster::engine_ids::CLICKHOUSE {
        serde_json::from_str(include_str!("../../../../../../../fixtures/clickhouse-demo.json")).unwrap()
    } else if engine == culprit_portable_roster::engine_ids::SQLITE {
        serde_json::from_str(include_str!("../../../../../../../fixtures/sqlite-demo.json")).unwrap()
    } else {
        crate::analysis::waits::snapshot_with(engine)
    };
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
fn physical_storage_advice_requires_native_operation_meaning_on_every_engine() {
    for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
        for accounting in [
            IoAccounting::StorageOperation,
            IoAccounting::CachePage,
            IoAccounting::PageServerResponse,
            IoAccounting::ReplicaLogAccounting,
            IoAccounting::Unknown,
        ] {
            let mut row = file("native-data");
            row.context.read = accounting;
            let snapshot = snapshot_for(engine.clone(), vec![row.clone()]);
            row.database = Some(snapshot.server.database.clone());
            let cases = slow_files(&snapshot);
            assert_eq!(cases.len(), usize::from(accounting == IoAccounting::StorageOperation));
            assert_eq!(snapshot.pressure.as_ref().unwrap().files, [row]);
        }
        for accounting in [
            IoAccounting::StorageOperation,
            IoAccounting::CachePage,
            IoAccounting::LogServiceWrite,
            IoAccounting::Simulated,
            IoAccounting::ReplicaLogAccounting,
            IoAccounting::NonDurableLog,
            IoAccounting::Unknown,
        ] {
            let mut row = file("native-log");
            row.kind = FileKind::Log;
            row.context.write = accounting;
            let snapshot = snapshot_for(engine.clone(), vec![row]);
            assert_eq!(slow_files(&snapshot).len(), usize::from(accounting == IoAccounting::StorageOperation));
        }
    }
}

#[test]
fn unlike_replica_scope_reset_and_accounting_counters_never_cross_the_operation_floor_together() {
    let mut first = file("data-a");
    first.reads = 500.0;
    first.read_ms = Some(15_000.0);
    let mut second = first.clone();
    second.name = "data-b".into();
    assert_eq!(slow_files(&snapshot(vec![first.clone(), second.clone()])).len(), 1);
    for change in ["replica", "scope", "reset", "write-accounting", "write-operation"] {
        let mut changed = second.clone();
        match change {
            "replica" => changed.context.replica_id = Some("native-reader-replica".into()),
            "scope" => changed.scope = Some(FileScope::Server),
            "reset" => changed.stats_reset = None,
            "write-accounting" => changed.context.write = IoAccounting::Unknown,
            "write-operation" => changed.write_operation = Some(FileWriteOperation::Flush),
            _ => unreachable!(),
        }
        assert!(slow_files(&snapshot(vec![first.clone(), changed])).is_empty(), "{change}");
    }
}

#[test]
fn file_rate_uses_its_own_explicit_reset_and_scope_instead_of_the_database_counter_clock() {
    let mut snapshot = snapshot(vec![file("data")]);
    assert_eq!(slow_files(&snapshot)[0].severity, Severity::Medium);
    snapshot.pressure.as_mut().unwrap().files[0].stats_reset = None;
    assert_eq!(slow_files(&snapshot)[0].severity, Severity::Low);
    snapshot.pressure.as_mut().unwrap().files[0].stats_reset = Some("2026-11-12T10:00:00Z".into());
    snapshot.pressure.as_mut().unwrap().files[0].scope = Some(FileScope::Server);
    assert_eq!(slow_files(&snapshot)[0].severity, Severity::Low);
    snapshot.pressure.as_mut().unwrap().files[0].scope = None;
    assert_eq!(slow_files(&snapshot)[0].severity, Severity::Low);
}

#[test]
fn native_context_defines_finding_identity_and_references_without_translated_group_names() {
    let mut first = file("private-native-file");
    first.kind = FileKind::Log;
    let mut second = first.clone();
    second.context.replica_id = Some("replica-b".into());
    let snapshot = snapshot(vec![first.clone(), second.clone()]);
    let cases = slow_files(&snapshot);
    assert_eq!(cases.len(), 2);
    assert_ne!(cases[0].id, cases[1].id);
    let keys = cases.iter().map(|case| case.id.clone()).collect::<Vec<_>>();
    let findings = cases;
    for (finding, native) in findings.iter().zip([first, second]) {
        assert_eq!(finding.facts.storage_files, [native.reference()]);
        assert!(!finding.id.contains("private-native-file"));
        assert!(!finding.summary.contains("every commit"));
    }
    let mut later = snapshot.clone();
    later.pressure.as_mut().unwrap().files.iter_mut().for_each(|row| {
        row.writes *= 2.0;
        row.write_ms = row.write_ms.map(|value| value * 2.0);
    });
    assert_eq!(slow_files(&later).iter().map(|case| case.id.clone()).collect::<Vec<_>>(), keys);
}

#[test]
fn invalid_native_values_and_aggregate_overflow_do_not_authorize_storage_advice() {
    for (reads, time) in [(f64::INFINITY, 30_000.0), (1_000.0, f64::NAN), (1_000.0, -1.0)] {
        let mut row = file("invalid");
        row.reads = reads;
        row.read_ms = Some(time);
        assert!(slow_files(&snapshot(vec![row])).is_empty());
    }
    let mut first = file("overflow-a");
    first.reads = f64::MAX;
    first.read_ms = Some(f64::MAX);
    let mut second = first.clone();
    second.name = "overflow-b".into();
    assert!(slow_files(&snapshot(vec![first.clone(), second.clone()])).is_empty());
    assert!(matches!(evidence(&snapshot(vec![first, second])), CheckEvidence::Insufficient(_)));
    let mut first = file("time-overflow-a");
    first.read_ms = Some(f64::MAX);
    let mut second = first.clone();
    second.name = "time-overflow-b".into();
    let observed = snapshot(vec![first, second]);
    assert!(slow_files(&observed).is_empty());
    assert!(matches!(evidence(&observed), CheckEvidence::Insufficient(_)));
}

#[test]
fn native_log_grouping_keeps_each_reference_once_and_zero_operation_unknown_timing_cannot_hide_a_positive() {
    let mut active = file("native-log-a");
    active.kind = FileKind::Log;
    let mut idle = active.clone();
    idle.name = "native-idle-log".into();
    idle.writes = 0.0;
    idle.write_ms = None;
    let observed = snapshot(vec![active.clone(), idle]);
    assert!(matches!(evidence(&observed), CheckEvidence::Available));
    let cases = slow_files(&observed);
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].facts.storage_files, [active.reference()]);
    assert_eq!(cases[0].metrics[1].value, active.writes);
    assert_eq!(cases[0].metrics[0].value, 30.0);
    let mut second = active.clone();
    second.name = "native-log-b".into();
    let together = snapshot(vec![active.clone(), second.clone()]);
    let cases = slow_files(&together);
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].facts.storage_files, [active.reference(), second.reference()]);
    assert_eq!(cases[0].metrics[1].value, active.writes + second.writes);
}

#[test]
fn complete_storage_assessment_accepts_native_zeroes_and_explicitly_nondurable_log_exclusion() {
    let mut idle = file("idle");
    idle.reads = 0.0;
    idle.read_ms = Some(0.0);
    let mut non_durable = file("temporary-log");
    non_durable.kind = FileKind::Log;
    non_durable.context.write = IoAccounting::NonDurableLog;
    let observed = snapshot(vec![file("data"), idle, non_durable]);
    assert!(matches!(evidence(&observed), CheckEvidence::Available));
    let mut first = file("quiet-a");
    first.reads = 500.0;
    first.read_ms = Some(15_000.0);
    let mut second = first.clone();
    second.name = "quiet-b".into();
    let combined = snapshot(vec![first, second]);
    assert!(matches!(evidence(&combined), CheckEvidence::Available));
    assert_eq!(slow_files(&combined).len(), 1, "the operation floor applies to the same qualified population");
}

#[test]
fn mixed_unqualified_population_retains_physical_positives_but_cannot_look_healthy() {
    for accounting in [IoAccounting::CachePage, IoAccounting::PageServerResponse, IoAccounting::Unknown] {
        let mut unsupported = file("native-other");
        unsupported.context.read = accounting;
        let snapshot = snapshot(vec![file("physical"), unsupported]);
        assert_eq!(slow_files(&snapshot).len(), 1);
        assert!(matches!(evidence(&snapshot), CheckEvidence::Insufficient(_)));
    }
    let mut no_reads = file("idle");
    no_reads.reads = 0.0;
    no_reads.read_ms = Some(0.0);
    assert!(matches!(evidence(&snapshot(vec![no_reads])), CheckEvidence::Insufficient(_)));
    let mut too_few = file("too-few");
    too_few.reads = 999.0;
    assert!(matches!(evidence(&snapshot(vec![too_few])), CheckEvidence::Insufficient(_)));
}

#[test]
fn native_file_source_failure_partial_and_missing_outcome_prevent_complete_storage_assessment() {
    let mut snapshot = snapshot(vec![file("physical")]);
    for state in [SourceState::Partial, SourceState::Unavailable, SourceState::Empty] {
        let outcome =
            snapshot.sources.iter_mut().find(|source| source.source == crate::source_id::FILE_LATENCY).unwrap();
        outcome.state = state;
        assert!(!matches!(evidence(&snapshot), CheckEvidence::Available), "{state:?}");
        assert_eq!(slow_files(&snapshot).len(), 1, "partial source metadata does not erase a measured positive");
    }
    snapshot.sources.retain(|source| source.source != crate::source_id::FILE_LATENCY);
    assert!(matches!(evidence(&snapshot), CheckEvidence::Insufficient(_)));
}

#[test]
fn governance_stalls_and_file_limits_are_exact_context_without_subtracting_latency_or_assigning_a_cause() {
    use culprit_model::resources::{FileSize, FileSizeLimit};
    let original = snapshot(vec![file("data")]);
    let original_finding = slow_files(&original).pop().unwrap();
    let mut observed = original.clone();
    let native = &mut observed.pressure.as_mut().unwrap().files[0];
    native.queued_read_ms = Some(culprit_model::Counter::new(9007199254740993));
    native.queued_write_ms = Some(culprit_model::Counter::new(0));
    native.logical_size = Some(FileSize::Bytes { bytes: culprit_model::Counter::new(9007199254740993) });
    native.maximum_size = Some(FileSizeLimit::Unlimited);
    let finding = slow_files(&observed).pop().unwrap();
    assert_eq!(
        finding.metrics[0].value, 30.0,
        "native governance totals do not turn the cumulative average into disk service time"
    );
    assert_eq!(finding.severity, original_finding.severity);
    assert_eq!(finding.id, original_finding.id);
    assert_eq!(finding.summary, original_finding.summary);
    assert_eq!(finding.fix, original_finding.fix);
    assert_eq!(finding.facts.storage_files, original_finding.facts.storage_files);
    let context = finding.metrics.last().unwrap();
    assert_eq!(context.unit, Unit::Text);
    let exact = culprit_model::format::digits("9007199254740993".into());
    assert!(context.text.as_deref().unwrap().matches(&exact).count() >= 2);
    assert!(context.text.as_deref().unwrap().contains("0 ms"), "measured zero is retained independently");
    assert!(context.text.as_deref().unwrap().contains("storage, database and platform limits"));
    assert!(finding.caveats.contains(&t!("check.slow_storage.caveat.governance")));
}

#[test]
fn native_gauge_or_governance_context_alone_never_authorizes_a_storage_finding() {
    use culprit_model::resources::{FileSize, FileSizeLimit};
    let mut raw = file("native");
    raw.reads = 0.0;
    raw.read_ms = None;
    raw.queued_read_ms = Some(culprit_model::Counter::new(9007199254740993));
    raw.logical_size = Some(FileSize::NotApplicable);
    raw.maximum_size = Some(FileSizeLimit::NoGrowth);
    assert!(slow_files(&snapshot(vec![raw.clone()])).is_empty());
    raw.reads = 4000.0;
    raw.read_ms = Some(120_000.0);
    raw.context.read = IoAccounting::PageServerResponse;
    assert!(
        slow_files(&snapshot(vec![raw])).is_empty(),
        "native facts do not change remote accounting into disk timing"
    );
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
