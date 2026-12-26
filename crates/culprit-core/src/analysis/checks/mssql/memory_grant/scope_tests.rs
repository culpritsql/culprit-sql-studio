use super::{MemoryGrantCheck, Snapshot, memory_grant};
use crate::analysis::{checks::KitCheck, statement_grant_fixture, statement_grants as report};
use crate::telemetry::{SourceObservation, StatementGrantSnapshot};
use culprit_model::Counter;
use culprit_model::Severity;
use culprit_model::finding::Actionability;
use culprit_model::{
    i18n::Message,
    identity::NativeIdentity,
    snapshot_options::SnapshotOptions,
    workload::{RuntimePopulation, RuntimePopulationCatalog},
};
use culprit_mssql::facts::scan::{edit_statement_grants, statement_grants};
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_protocol::SourcePartition;
use std::collections::BTreeSet;

fn first(snapshot: &Snapshot) -> &StatementGrantSnapshot {
    statement_grants(snapshot).next().unwrap()
}

fn edit_first(snapshot: &mut Snapshot, edit: impl FnOnce(&mut StatementGrantSnapshot)) {
    edit_statement_grants(snapshot, |reads| edit(&mut reads[0]));
}

fn snapshot() -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.options = Some(SnapshotOptions::default());
    statement_grant_fixture::install(&mut snapshot);
    let query_hash = first(&snapshot).observations[0].context.query_hash.clone();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.query_hash = query_hash;
    query.waits = vec![crate::WaitStat {
        mechanism: None,
        category: "Memory".into(),
        wait_type: None,
        wait_ms: Some(query.total_time_ms * 0.5),
        tasks: None,
    }];
    snapshot
}

fn scoped(snapshot: &mut Snapshot, group: Option<(&str, bool)>) {
    let workload = snapshot.workload.as_mut().unwrap();
    workload.population = group.map(|(id, _)| NativeIdentity::new(id));
    workload.population_catalog = Some(RuntimePopulationCatalog {
        membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        partitioned: group.is_some(),
        requires_selection: group.is_some_and(|(_, automatic)| !automatic),
        populations: group
            .map(|(id, _)| RuntimePopulation {
                identity: NativeIdentity::new(id),
                label: Message::from("native group"),
            })
            .into_iter()
            .collect(),
    });
    snapshot.options.as_mut().unwrap().workload_population =
        group.filter(|(_, automatic)| !automatic).map(|(id, _)| NativeIdentity::new(id));
}

#[test]
fn matching_hashes_cannot_borrow_unpartitioned_selected_or_automatic_workload_evidence() {
    let original = snapshot();
    let expected = memory_grant(&original).remove(0);
    for group in [None, Some(("1", false)), Some(("7", false)), Some(("7", true))] {
        let mut snapshot = original.clone();
        scoped(&mut snapshot, group);
        let findings = memory_grant(&snapshot);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id, expected.id);
        assert_eq!(finding.actionability, Actionability::Information);
        assert_eq!(finding.severity, Severity::Low);
        assert!(finding.queries.is_empty());
        assert_eq!(finding.impact.db_time_share, None);
        assert_eq!(finding.impact.time_ms_per_day, None);
        assert!(finding.fix.as_ref().unwrap().sql.is_none());
        let reference = finding.facts.statement_grant.as_ref().unwrap();
        let read = first(&snapshot);
        assert_eq!(reference.snapshot_key, read.key().unwrap());
        assert_eq!(reference.observation_key, read.observations[0].context.identity.key().unwrap());
        assert_eq!(reference.capture, read.capture);
        assert_eq!(reference.identity, read.observations[0].context.identity);
        assert_eq!(serde_json::to_value(&finding.metrics).unwrap(), serde_json::to_value(&expected.metrics).unwrap());
    }
}

#[test]
fn a_shared_finding_opens_its_row_in_the_shared_scan_and_hides_the_values_of_the_statement() {
    let mut original = snapshot();
    edit_first(&mut original, |read| {
        read.capture.revision = Some(culprit_model::CaptureRevision {
            outbox_id: "outbox".into(),
            owner_epoch: "1".into(),
            sequence: "2".into(),
        });
        let text = "SELECT value FROM dbo.grant_input WHERE note = N'private-note'";
        let row = &mut read.observations[0];
        row.context.source_text_bytes = Some(Counter::new(text.encode_utf16().count() as u64 * 2));
        row.statement = culprit_model::plan::DefinitionPayload::Available {
            sha256: culprit_model::Digest::sha256(text.as_bytes()),
            text: text.into(),
            redaction_version: culprit_model::plan::REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        };
    });
    let finding = memory_grant(&original).remove(0);
    assert!(serde_json::to_string(&finding).unwrap().contains("private-note"));

    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::test_support::snapshot(&roster, &original);
    let shared = crate::redact::redact_finding_in(&finding, &admitted).unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-note"));
    let reference = shared.facts.statement_grant.as_ref().unwrap();
    assert_eq!(Some(reference), finding.facts.statement_grant.as_ref());
    let copy = crate::test_support::shared(&original);
    assert!(!serde_json::to_string(&copy).unwrap().contains("private-note"));
    let read = first(&copy);
    assert_eq!((&reference.capture, &reference.snapshot_key), (&read.capture, &read.key().unwrap()));
    assert_eq!(reference.identity, read.observations[0].context.identity);
}

#[test]
fn the_same_hash_in_different_native_cache_entries_remains_separate() {
    let mut snapshot = snapshot();
    edit_first(&mut snapshot, |read| {
        let mut other = read.observations[0].clone();
        other.context.identity.plan_handle = "0xAABB".into();
        other.context.identity.plan_generation = "2".into();
        read.observations.push(other);
        let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
            &mut read.description.observation
        else {
            panic!()
        };
        description.records = 2;
        description.sources[0].records = 2;
    });
    let read = first(&snapshot);
    let expected: BTreeSet<_> =
        read.observations.iter().map(|row| format!("memory-grant:{}", read.entry_key(row).unwrap())).collect();
    assert!(read.is_valid());
    let findings = memory_grant(&snapshot);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings.iter().map(|finding| finding.id.to_string()).collect::<BTreeSet<_>>(), expected);
    assert!(findings.iter().all(|finding| finding.queries.is_empty()));
}

#[test]
fn ambiguous_cache_receipts_never_hide_an_independent_grant_or_authorize_a_finding() {
    let mut snapshot = snapshot();
    let first = first(&snapshot).clone();
    let mut conflicting = first.clone();
    conflicting.observations[0].total_grant_kibibytes = Some(Counter::new(90_000_000));
    assert_eq!(first.key().unwrap(), conflicting.key().unwrap());
    assert!(first.is_valid() && conflicting.is_valid());

    let mut independent = first.clone();
    independent.capture.observation_id = "independent-grant-read".into();
    independent.observations[0].context.identity.plan_handle = "0xAABB".into();
    let expected_key = independent.key().unwrap();

    // A changed clock creates another digest, but it does not create another capture.
    let mut shifted = first.clone();
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut shifted.description.observation else { panic!() };
    header.observed_until = "2026-11-03T12:00:00.030Z".into();
    assert!(shifted.is_valid());
    assert_ne!(shifted.key().unwrap(), first.key().unwrap());
    let mut invalid = first.clone();
    invalid.description.source = crate::source_id::CURRENT_REQUEST_MEMORY.into();
    assert!(!invalid.is_valid());

    for duplicate in [&conflicting, &shifted, &invalid] {
        for (a, b) in [(&first, duplicate), (duplicate, &first)] {
            let reads = vec![a.clone(), independent.clone(), b.clone()];
            assert!(report::explain(&reads, &[]).is_err());
            edit_statement_grants(&mut snapshot, |grants| *grants = reads);
            let findings = memory_grant(&snapshot);
            assert_eq!(findings.len(), 1);
            let receipt = findings[0].facts.statement_grant.as_ref().unwrap();
            assert_eq!(receipt.snapshot_key, expected_key);
            assert_eq!(receipt.identity, independent.observations[0].context.identity);
        }
    }
}

#[test]
fn overlapping_reads_do_not_sum_the_same_qualified_entries_counters() {
    let mut snapshot = snapshot();
    let mut again = first(&snapshot).clone();
    again.capture.observation_id = "grant-read-b".into();
    let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
        &mut again.description.observation
    else {
        panic!()
    };
    description.observed_until = "2026-11-03T12:00:00.030Z".into();
    edit_statement_grants(&mut snapshot, |reads| reads.push(again));
    let findings = memory_grant(&snapshot);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].metrics.iter().find(|metric| metric.is("check.memory_grant.metric.runs")).unwrap().text.as_deref(),
        Some("40")
    );
    let reads: Vec<_> = statement_grants(&snapshot).cloned().collect();
    let view = report::explain(&reads, &[]).unwrap();
    assert_eq!(view.reads.len(), 2);
    assert_eq!(view.entries.len(), 2);
    assert_ne!(view.entries[0].snapshot_key, view.entries[1].snapshot_key);
}

/// Two reads number their entries on their own, so what everybody sees of two entries can be the same.
#[test]
fn two_statements_of_two_reads_that_differ_only_in_their_handles_are_two_findings() {
    let mut snapshot = snapshot();
    let mut again = first(&snapshot).clone();
    again.capture.observation_id = "grant-read-b".into();
    again.observations[0].context.identity.plan_handle = "0xAABB".into();
    let names = [first(&snapshot), &again].map(|read| read.entry_key(&read.observations[0]).unwrap());
    assert_eq!(names[0], names[1]);
    edit_statement_grants(&mut snapshot, |reads| reads.push(again));
    let ids = memory_grant(&snapshot).iter().map(|finding| finding.id.to_string()).collect::<BTreeSet<_>>();
    assert_eq!(ids, [format!("memory-grant:{}", names[0]), format!("memory-grant:{}-2", names[0])].into());

    // The same statement can have another number in the other read.
    let same = first(&snapshot).observations[0].context.identity.clone();
    edit_statement_grants(&mut snapshot, |reads| {
        reads[1].observations[0].context.identity = CachedStatementIdentity { twin: 1, ..same };
    });
    assert_eq!(memory_grant(&snapshot).len(), 1);
}

#[test]
fn an_unknown_member_preserves_positive_facts_without_associating_two_reads() {
    let mut snapshot = snapshot();
    edit_first(&mut snapshot, |read| {
        read.description.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    });
    let mut again = first(&snapshot).clone();
    again.capture.observation_id = "grant-read-b".into();
    let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
        &mut again.description.observation
    else {
        panic!()
    };
    description.observed_until = "2026-11-03T12:00:00.030Z".into();
    edit_statement_grants(&mut snapshot, |reads| reads.push(again));
    let findings = memory_grant(&snapshot);
    assert_eq!(findings.len(), 2);
    assert_ne!(findings[0].id, findings[1].id);
    assert!(
        findings
            .iter()
            .all(|finding| finding.actionability == Actionability::Information && finding.queries.is_empty())
    );
}

#[test]
fn a_later_balanced_execution_or_quiet_matching_query_does_not_erase_recorded_imbalance() {
    let mut snapshot = snapshot();
    let expected = memory_grant(&snapshot).remove(0);
    edit_first(&mut snapshot, |read| {
        let row = &mut read.observations[0];
        row.last_grant_kibibytes = Some(Counter::new(102_400));
        row.last_used_kibibytes = Some(Counter::new(61_440));
        row.min_grant_kibibytes = Some(Counter::new(102_400));
    });
    snapshot.workload.as_mut().unwrap().queries[0].last_seen = Some("2020-01-01T00:00:00Z".into());
    let finding = memory_grant(&snapshot).remove(0);
    assert_eq!(finding.id, expected.id);
    assert_eq!(finding.title, expected.title);
    assert_eq!(finding.actionability, Actionability::Information);
    assert!(!finding.inactive);
    assert_eq!(finding.last_seen, None);
    snapshot.workload = None;
    let report = {
        let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == expected.id && finding.actionability == Actionability::Information)
    );
}

#[test]
fn imbalance_thresholds_use_exact_native_totals_and_do_not_pair_extrema() {
    let mut snapshot = snapshot();
    edit_first(&mut snapshot, |read| {
        let row = &mut read.observations[0];
        row.executions = Some(Counter::new(5));
        row.total_grant_kibibytes = Some(Counter::new(256_000));
        row.total_used_kibibytes = Some(Counter::new(64_000));
        row.last_grant_kibibytes = None;
        row.last_used_kibibytes = None;
        row.min_grant_kibibytes = None;
        row.min_used_kibibytes = None;
        row.max_grant_kibibytes = None;
        row.max_used_kibibytes = None;
    });
    assert_eq!(memory_grant(&snapshot).len(), 1);
    edit_first(&mut snapshot, |read| read.observations[0].total_used_kibibytes = Some(Counter::new(64_001)));
    assert!(memory_grant(&snapshot).is_empty());
    edit_first(&mut snapshot, |read| {
        let row = &mut read.observations[0];
        row.total_used_kibibytes = None;
        row.max_grant_kibibytes = Some(Counter::new(1_000_000));
        row.min_used_kibibytes = Some(Counter::new(0));
    });
    assert!(memory_grant(&snapshot).is_empty(), "independent extrema cannot manufacture paired totals");
}

#[test]
fn no_current_pressure_assessment_is_inferred_from_complete_or_failed_cache_reads() {
    let mut snapshot = snapshot();
    snapshot.workload = None;
    assert_eq!(memory_grant(&snapshot).len(), 1);
    let source = snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id)
        .unwrap();
    source.state = culprit_model::coverage::SourceState::Collected;
    source.reason = None;
    assert!(matches!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            KitCheck::evidence_in(
                &MemoryGrantCheck,
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                &culprit_check_kit::Contributions::default(),
            )
        },
        culprit_model::check_evidence::CheckEvidence::Insufficient(_)
    ));
    edit_statement_grants(&mut snapshot, Vec::clear);
    assert!(matches!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            KitCheck::evidence_in(
                &MemoryGrantCheck,
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                &culprit_check_kit::Contributions::default(),
            )
        },
        culprit_model::check_evidence::CheckEvidence::Insufficient(_)
    ));
    let source = snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id)
        .unwrap();
    source.state = culprit_model::coverage::SourceState::Unavailable;
    source.reason = Some(culprit_model::LocalizedText::engine("Original cache source was denied"));
    assert!(
        matches!({ let snapshot: &crate::SnapshotDraft = &snapshot; let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap(); let owner = roster.require(&snapshot.server.engine).unwrap(); KitCheck::evidence_in(&MemoryGrantCheck, snapshot, culprit_model::engine_access::EngineAccess::admitted(owner), &culprit_check_kit::Contributions::default()) }, culprit_model::check_evidence::CheckEvidence::Unavailable(reason) if reason.text() == "Original cache source was denied")
    );
}

#[test]
fn registered_memory_grant_replay_keeps_the_exact_cache_receipt() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;

    let mut snapshot = snapshot();
    let mut newer = first(&snapshot).clone();
    newer.capture.observation_id = "second-cache-read".into();
    newer.observations[0].total_grant_kibibytes = Some(Counter::new(90_000_000));
    let selected_id = newer.capture.clone();
    edit_statement_grants(&mut snapshot, |reads| reads.push(newer));
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let retained = culprit_protocol::assemble_report::<RetainedReportParts, _>(
        ReportInput { snapshot: snapshot.clone(), roster: &roster, owner, contributions: &contributions },
        |input| pipeline.build(input),
    )
    .unwrap();
    let live = pipeline.run_with_contributions(snapshot, &roster, owner, &contributions).unwrap();
    for report in [&live.findings, &retained.findings] {
        let grants = report.iter().filter_map(|finding| finding.facts.statement_grant.as_ref()).collect::<Vec<_>>();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].capture, selected_id);
    }
}
