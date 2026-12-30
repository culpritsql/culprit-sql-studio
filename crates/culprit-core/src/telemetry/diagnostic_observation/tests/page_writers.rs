use super::{
    ActivityObservation, CaptureIdentity, CaptureRevision, CollectionDescription, DefinitionPayload,
    DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticRecoveryProof, ExportedRecord, NativeActivityIdentity,
    NativeIdentity, PageWaitObservation, PageWaitRelation, PageWaitRequestState, PageWaitResolution,
    PayloadUnavailable, SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition,
    StateSnapshotDescription, StateSourceCoverage, TelemetryRecord, WaitResourceKind, actor,
    analyze_diagnostic_own_answer, digest, focus_frame, frame, observe,
};
use crate::telemetry::EngineFocus;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityFrameEvidence, ActivityFrameRow, DiagnosticFocus, DiagnosticInvestigationEvent,
    DiagnosticInvestigationOutcome, DiagnosticReport, DiagnosticRevision, FocusedRecipeKind, MAX_DIAGNOSTIC_INPUTS,
    PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation, RecipeSelector, plan_from_later_row,
};
use crate::telemetry::{ActivityWaitFocus, DiagnosticFocusPlan, DiagnosticFocusUpdate};
use crate::telemetry::{DiagnosticOriginalRow, EngineDiagnosis};
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::request_work::page_waits::{MappedPageTarget, PageTargetScope, focus};
use culprit_mssql::request_work::page_waits::{
    PageWaitAddress, PageWaitRecheck,
    writers::{
        MAX_PAGE_WAIT_WRITER_CANDIDATES, MssqlPageWriteAccess, MssqlPageWritePlanProof, PageWriteOperation,
        PageWriterTargetState,
    },
};
use culprit_mssql_portable::reports::page_waits::{
    PageHeaderFacts, PageTargetIdentityBasis, PageWaitObject, PageWaitTargetKind,
};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::ActivityWaitOwner;
use culprit_protocol::SourceWorkState;
use culprit_protocol::collector_fleet::DiagnosticAttemptReceipt;
use culprit_protocol::own_focus::OwnAnswer;

type Baseline = (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>);

struct Scenario {
    baseline: Baseline,
    original: ActivityWaitFocus,
    before: DiagnosticCheckpoint,
    mapped: DiagnosticFocusUpdate,
    page_source: CollectionDescription,
    page: PageWaitObservation,
    page_ref: DiagnosticEvidenceRef,
}

fn scenario(peers: usize) -> Scenario {
    scenario_with_role(peers, Some(true))
}

fn scenario_with_role(peers: usize, role: Option<bool>) -> Scenario {
    scenario_of(actor(), peers, 1, role)
}

/// The first `blockers` of the peers are the ones that the waiter names.
fn scenario_of(mut waiter: ActivityObservation, peers: usize, blockers: usize, role: Option<bool>) -> Scenario {
    let session = |index: usize| NativeActivityIdentity {
        id: (52 + index).to_string(),
        generation: format!("2020-01-01T07:{:02}:{:02}.1533333", (52 + index) / 60, (52 + index) % 60),
    };
    waiter.command = None;
    waiter.wait.as_mut().unwrap().owners = (0..blockers)
        .map(session)
        .map(|owner| ActivityWaitOwner::Session { id: owner.id, generation: Some(owner.generation) })
        .collect();
    let rows = std::iter::once(waiter).chain((0..peers).map(|index| {
        let mut row = actor();
        row.command = None;
        row.key.session = session(index);
        let id = row.key.session.id.clone();
        row.key.request.as_mut().unwrap().generation = format!("request-generation-{id}");
        row.statement_identity = Some(NativeIdentity::new(format!("statement-{id}")));
        row.wait = None;
        row
    }));
    let mut baseline = frame(1, rows.collect(), true);
    baseline.0.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture-host"),
            native: NativeIdentity::new("fixture-instance"),
        }),
        epoch: Some("native-epoch".into()),
    };
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut baseline.0.observation
    else {
        panic!()
    };
    native.database_writable = role;
    rebind(&mut baseline);
    let observed = observe(&baseline, None);
    let original = observed.focuses[0].1.page_wait().unwrap().clone();
    let page = mapped_page(&original);
    let focused = focus_frame(
        original.clone(),
        PageWaitRequestState::SameStatement,
        PageWaitRelation::OriginalObserved,
        vec![page],
    );
    let rows = [DiagnosticOriginalRow { reference: &focused.2[0].0, record: &super::page_record(&focused.2[0].1) }];
    let mapped = analyze_diagnostic_own_answer(
        &focused.0,
        &focused.1,
        &rows,
        &observed.checkpoint,
        "2020-01-01T00:02:03Z",
        None,
        Some(&frame_evidence(&baseline, true)),
    )
    .unwrap();
    Scenario {
        baseline,
        original,
        before: observed.checkpoint,
        mapped,
        page_source: focused.0,
        page_ref: focused.2[0].0.clone(),
        page: focused.2[0].1.clone(),
    }
}

fn rebind(baseline: &mut Baseline) {
    let roster = culprit_portable_roster::builtin_roster();
    baseline.1.source_scope_id = baseline.0.captured_range().unwrap().scope_id;
    for (ordinal, (reference, row)) in baseline.2.iter_mut().enumerate() {
        let exported = ExportedRecord::new_in(
            &baseline.0,
            &baseline.1.capture,
            TelemetryRecord::from(row.clone()),
            crate::test_support::engine(&roster, &baseline.0.target.engine()),
        )
        .unwrap();
        *reference =
            DiagnosticEvidenceRef::from_export(&baseline.0, &baseline.1.manifest_sha256, &exported, ordinal as u32)
                .unwrap();
    }
}

fn mapped_page(original: &ActivityWaitFocus) -> PageWaitObservation {
    let statement_identity = original.participant().statement_identity.clone();
    PageWaitObservation {
        source: culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into(),
        observed_from: "2020-01-01T00:02:00Z".into(),
        observed_until: "2020-01-01T00:02:01Z".into(),
        request: original.participant().original.clone(),
        task_wait: None,
        before_check: Some(PageWaitRecheck {
            observed_at: "2020-01-01T00:02:00Z".into(),
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::OriginalObserved,
        }),
        after_check: Some(PageWaitRecheck {
            observed_at: "2020-01-01T00:02:01Z".into(),
            request: PageWaitRequestState::SameStatement,
            wait: PageWaitRelation::OriginalObserved,
        }),
        plan_identity: statement_identity.is_some().then(|| NativeIdentity::new("selected-native-plan")),
        statement_identity,
        resource: original.resource.clone(),
        observed_address: Some(PageWaitAddress { database_id: 5, file_id: 1, page_id: 99 }),
        resolution: PageWaitResolution::ObservedAtBothBounds,
        target: Some(Box::new(MappedPageTarget {
            scope: PageTargetScope::RequestDatabase,
            identity_basis: PageTargetIdentityBasis::LocalDatabaseFileEpoch,
            database: NativeIdentity::new("5").qualified("database_guid", "native-db"),
            file: NativeIdentity::new("1").qualified("file_guid", "native-file"),
            header: PageHeaderFacts {
                database_id: 5,
                file_id: 1,
                page_id: 99,
                header_version: Some(1),
                page_type: Some(2),
                level: Some(0),
                object_id: Some("128".into()),
                index_id: Some("1".into()),
                partition_id: None,
                allocation_unit_id: Some("72057594000000001".into()),
                lsn: None,
                next_file_id: None,
                next_page_id: None,
            },
            kind: PageWaitTargetKind::IndexLeaf,
            object: Some(PageWaitObject {
                native: NativeIdentity::new("128")
                    .qualified("created_without_offset", "2019-01-01T00:00:00")
                    .qualified("modified_without_offset", "2019-01-02T00:00:00")
                    .qualified("index_type", "1")
                    .qualified("index_id", "1"),
                schema: "dbo".into(),
                name: "orders".into(),
                index_name: Some("orders_id".into()),
            }),
            object_lookup: None,
        })),
        index_operations: None,
        read_once: None,
    }
}

/// The incident with the page that was found, and then with those who may have written it.
pub(super) fn answered() -> (DiagnosticEpisode, DiagnosticEpisode) {
    let scenario = scenario(2);
    let (source, input, reference, row) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    let rows = [DiagnosticOriginalRow { reference: &reference, record: &TelemetryRecord::Operational(row) }];
    let page = &scenario.mapped.checkpoint;
    let writers =
        analyze_diagnostic_own_answer(&source, &input, &rows, page, "2020-01-01T00:04:00Z", None, None).unwrap();
    (page.episodes[0].clone(), writers.checkpoint.episodes[0].clone())
}

/// Who blocked the waiter, as the answer about the page says.
fn blockers(episode: &DiagnosticEpisode) -> Vec<DiagnosticEvidenceRef> {
    let Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWait {
        blocking_contexts,
        ..
    }))) = &episode.report
    else {
        panic!("expected a mapped page")
    };
    blocking_contexts.clone()
}

fn frame_evidence(baseline: &Baseline, read_complete: bool) -> ActivityFrameEvidence<'_> {
    let rows = baseline
        .2
        .iter()
        .map(|(reference, observation)| ActivityFrameRow { observation, reference: Some(reference) })
        .collect::<Vec<_>>();
    ActivityFrameEvidence::new(&baseline.0, &rows, read_complete).unwrap()
}

fn writers_of(
    source: &CollectionDescription,
    page: &PageWaitObservation,
    reference: &DiagnosticEvidenceRef,
    poll: &ActivityFrameEvidence<'_>,
) -> culprit_model::Result<DiagnosticFocusPlan> {
    plan_from_later_row(source, &super::page_record(page), reference, poll)
}

fn writer_focus(scenario: &Scenario) -> PageWaitWriterFocus {
    let frame = frame_evidence(&scenario.baseline, true);
    let DiagnosticFocusPlan::Ready(focus) = scenario.mapped.checkpoint.episodes[0]
        .plan_from_later_row(&scenario.page_source, &super::page_record(&scenario.page), &scenario.page_ref, &frame)
        .unwrap()
    else {
        panic!("a mapped qualified rowstore page owes a distinct writer question")
    };
    let DiagnosticFocus::Engine(EngineFocus::Mssql(crate::telemetry::MssqlDiagnosticFocus::PageWaitWriters { focus })) =
        *focus
    else {
        panic!()
    };
    *focus
}

pub(super) fn investigation_case() -> (DiagnosticEpisode, PageWaitWriterFocus) {
    let scenario = scenario(2);
    (scenario.mapped.checkpoint.episodes[0].clone(), writer_focus(&scenario))
}

fn writer_read(
    scenario: &Scenario,
    target_state: PageWriterTargetState,
    complete: bool,
) -> (CollectionDescription, DiagnosticCaptureRef, DiagnosticEvidenceRef, crate::Observation) {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    let focus = writer_focus(scenario);
    let mut page = scenario.page.clone();
    page.observed_from = "2020-01-01T00:03:00Z".into();
    page.observed_until = "2020-01-01T00:03:01Z".into();
    page.before_check.as_mut().unwrap().observed_at = page.observed_from.clone();
    page.after_check.as_mut().unwrap().observed_at = page.observed_until.clone();
    let point = PageWaitWriterObservation {
        observed_from: page.observed_from.clone(),
        observed_until: page.observed_until.clone(),
        focus_key: focus.key().unwrap(),
        target_state,
        candidates: focus
            .candidates
            .iter()
            .map(|candidate| {
                let row = scenario.baseline.2.iter().find(|(_, row)| row.key == candidate.key).unwrap();
                let current = target_state == PageWriterTargetState::CurrentMapped;
                PageWaitWriterCandidate {
                    parent: candidate.parent.clone(),
                    request_state: if current {
                        PageWaitRequestState::SameStatement
                    } else {
                        PageWaitRequestState::Missing
                    },
                    request: current.then(|| {
                        let mut request = row.1.clone();
                        request.command = Some("SELECT".into());
                        request.statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
                            "SELECT value FROM dbo.orders",
                            mssql.grammar(),
                        );
                        request
                    }),
                    plan_identity: current.then(|| NativeIdentity::new("same-selected-plan")),
                    plan: if current {
                        crate::telemetry::plan_in("<ShowPlanXML/>", mssql.plan_policy())
                    } else {
                        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }
                    },
                    relation: if current { PageWriterRelation::ReadOnlyPlan } else { PageWriterRelation::Unavailable },
                    binding: None,
                }
            })
            .collect(),
        page: (target_state == PageWriterTargetState::CurrentMapped).then(|| Box::new(page)),
    };
    for candidate in &point.candidates {
        assert!(candidate.is_valid(), "controlled native candidate: {candidate:?}");
    }
    assert!(point.is_valid(), "controlled writer point keeps each independently guarded candidate");
    let source = CollectionDescription {
        target: scenario.page_source.target.clone(),
        partition: scenario.page_source.partition.clone(),
        source: scenario.page_source.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitWriters)),
                observed_from: point.observed_from.clone(),
                observed_until: point.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(scenario.page_source.source.clone(), 1, complete)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope {
                focus: Box::new(focus),
                database_writable: Some(true),
            }),
        ),
    };
    let capture = CaptureIdentity {
        observation_id: "writer-result".into(),
        revision: Some(CaptureRevision {
            outbox_id: "writer-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "3".into(),
        }),
    };
    let row = crate::Observation::sample(
        source.source.clone(),
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(
            Box::new(point),
        ))),
    );
    let exported = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::Operational(row.clone()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"writer-manifest"), &exported, 0).unwrap();
    (source, reference.capture_ref(), reference, row)
}

#[test]
fn a_mapped_rowstore_page_advances_the_same_incident_to_a_bounded_original_writer_roster() {
    let scenario = scenario(12);
    let episode = &scenario.mapped.checkpoint.episodes[0];
    assert_eq!(episode.id, scenario.before.episodes[0].id);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Partial);
    assert!(episode.analysis.needs_work());
    let focus = writer_focus(&scenario);
    assert_eq!(focus.candidates.len(), MAX_PAGE_WAIT_WRITER_CANDIDATES);
    assert_eq!(focus.candidates[0].parent, scenario.original.participant().parent);
    assert_eq!(focus.candidates[1].key.session.id, "52", "exact native owner context is selected before other peers");
    assert!(focus.candidates.iter().all(|candidate| candidate.parent.capture_ref() == scenario.baseline.1));
    assert!(focus.matches_page(&scenario.page_source, &scenario.page, &scenario.page_ref));
    let question =
        DiagnosticFocus::own(crate::telemetry::MssqlDiagnosticFocus::PageWaitWriters { focus: Box::new(focus) });
    assert_eq!(
        question.selector(),
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWaitWriters
        ))
    );
    assert_eq!(question.references().count(), MAX_PAGE_WAIT_WRITER_CANDIDATES + 1);
}

#[test]
fn a_waiter_between_commands_leaves_only_the_other_requests_as_possible_writers() {
    let mut waiter = actor();
    waiter.statement_identity = None;
    let scenario = scenario_of(waiter.clone(), 2, 1, Some(true));
    let mapped = &scenario.mapped.checkpoint.episodes[0];
    assert!(mapped.report.is_some(), "the page of the wait is reported without a statement");
    let focus = writer_focus(&scenario);
    assert_eq!(focus.candidates.iter().map(|writer| writer.key.session.id.as_str()).collect::<Vec<_>>(), ["52", "53"]);
    assert!(focus.is_valid());

    let alone = scenario_of(waiter, 0, 1, Some(true));
    assert_eq!(
        writers_of(&alone.page_source, &alone.page, &alone.page_ref, &frame_evidence(&alone.baseline, true)).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable),
        "nobody is left to ask about, and no later request is asked instead"
    );
}

/// SQL Server hides the text of an encrypted procedure. That is a gap in the answer and no damaged evidence, which would
/// stop the collector.
#[test]
fn a_page_wait_whose_statement_text_is_hidden_has_no_writer_question() {
    let scenario = scenario(2);
    let mut page = scenario.page;
    (page.statement_identity, page.plan_identity) = (None, None);
    let focused = focus_frame(
        scenario.original.clone(),
        PageWaitRequestState::SameStatement,
        PageWaitRelation::OriginalObserved,
        vec![page],
    );
    let (reference, page) = &focused.2[0];
    let frame = frame_evidence(&scenario.baseline, true);
    assert_eq!(
        writers_of(&focused.0, page, reference, &frame).unwrap(),
        DiagnosticFocusPlan::from(culprit_protocol::collector_fleet::MissingIdentity::Statement),
    );
}

#[test]
fn a_mapped_header_for_another_page_cannot_start_a_writer_investigation() {
    let scenario = scenario(2);
    let mut page = scenario.page;
    let address = page.observed_address.as_mut().unwrap();
    address.page_id += 1;
    page.target.as_mut().unwrap().header.page_id = address.page_id;
    assert!(page.is_valid(), "ordinary samples preserve source-decoded coordinates");
    let focused = focus_frame(
        scenario.original.clone(),
        PageWaitRequestState::SameStatement,
        PageWaitRelation::OriginalObserved,
        vec![page],
    );
    let (reference, page) = &focused.2[0];
    assert_eq!(
        PageWaitWriterFocus::eligibility(&focused.0, page, &scenario.original),
        Err(DiagnosticAnalysisIssue::Unsupported)
    );
    let frame = frame_evidence(&scenario.baseline, true);
    assert_eq!(
        writers_of(&focused.0, page, reference, &frame).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::Unsupported),
    );
}

#[test]
fn unknown_original_updateability_cannot_authorize_or_advertise_a_writer_question() {
    let scenario = scenario_with_role(2, None);
    let frame = frame_evidence(&scenario.baseline, true);
    assert!(scenario.original.is_valid(), "ordinary page evidence does not acquire stronger writer prerequisites");
    assert!(!PageWaitWriterFocus::accepts_waiter(&scenario.original));
    assert_eq!(
        PageWaitWriterFocus::eligibility(&scenario.page_source, &scenario.page, &scenario.original),
        Err(DiagnosticAnalysisIssue::EvidenceUnavailable)
    );
    assert_eq!(
        writers_of(&scenario.page_source, &scenario.page, &scenario.page_ref, &frame).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable),
    );
    let mut known = writer_focus(&scenario_with_role(2, Some(true)));
    known.waiter.participant.database_writable = None;
    assert!(!known.is_valid(), "direct reconstructed focuses obey the same original-role contract");
    assert!(
        writer_focus(&scenario_with_role(2, Some(false))).is_valid(),
        "known read-only remains eligible for bounded read-only evidence"
    );
}

#[test]
fn unsupported_outside_io_and_allocation_questions_do_not_become_missing_role_writer_questions() {
    for kind in ["outside", "io", "allocation"] {
        let scenario = scenario_with_role(2, None);
        let mut baseline = scenario.baseline;
        if kind == "io" {
            let wait = baseline.2[0].1.wait.as_mut().unwrap();
            wait.native_type = Some("PAGEIOLATCH_SH".into());
            wait.identified_resources[0].kind = WaitResourceKind::PageIo;
            rebind(&mut baseline);
        }
        let observed = observe(&baseline, None);
        let original = observed.focuses.iter().find_map(|(_, focus)| focus.page_wait()).unwrap();
        assert!(original.participant.database_writable.is_none());
        let mut page = mapped_page(original);
        match kind {
            "outside" => {
                page.resolution = PageWaitResolution::OutsideDatabase;
                page.target = None;
                page.statement_identity = None;
                page.plan_identity = None;
            }
            "allocation" => {
                let target = page.target.as_mut().unwrap();
                target.kind = PageWaitTargetKind::Pfs;
                target.header.page_type = Some(11);
                target.header.object_id = None;
                target.header.index_id = None;
                target.header.partition_id = None;
                target.object = None;
            }
            _ => (),
        }
        let focused = focus_frame(
            original.clone(),
            PageWaitRequestState::SameStatement,
            PageWaitRelation::OriginalObserved,
            vec![page],
        );
        let frame = frame_evidence(&baseline, true);
        let (reference, page) = &focused.2[0];
        assert_eq!(
            writers_of(&focused.0, page, reference, &frame).unwrap(),
            DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::Unsupported),
            "{kind} retains its independent original question, without acquiring writer scope or a role",
        );
        assert_eq!(
            PageWaitWriterFocus::eligibility(&focused.0, page, original),
            Err(DiagnosticAnalysisIssue::Unsupported)
        );
    }
}

#[test]
fn another_page_receipt_or_modified_original_frame_cannot_authorize_a_writer_question() {
    let scenario = scenario(2);
    let frame = frame_evidence(&scenario.baseline, true);
    let mut receipt = scenario.page_ref.clone();
    receipt.payload_sha256 = digest(b"changed mapped page").into();
    assert!(writers_of(&scenario.page_source, &scenario.page, &receipt, &frame).is_err());
    let mut other = scenario.baseline.clone();
    other.2[0].1.statement_identity = Some(NativeIdentity::new("replacement-statement"));
    rebind(&mut other);
    let other_frame = frame_evidence(&other, true);
    assert!(writers_of(&scenario.page_source, &scenario.page, &scenario.page_ref, &other_frame).is_err());
    let mut other_page = scenario.page.clone();
    other_page.target.as_mut().unwrap().header.page_id += 1;
    assert!(writers_of(&scenario.page_source, &other_page, &scenario.page_ref, &frame).is_err());
}

#[test]
fn a_missing_original_on_an_incomplete_archive_is_unavailable_without_substituting_a_current_row() {
    let scenario = scenario(2);
    let mut incomplete = scenario.baseline.clone();
    incomplete.2.remove(0);
    let frame = frame_evidence(&incomplete, false);
    assert_eq!(
        writers_of(&scenario.page_source, &scenario.page, &scenario.page_ref, &frame).unwrap(),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable),
    );
    assert_eq!(scenario.mapped.checkpoint.episodes[0].lifecycle, DiagnosticLifecycle::Active);
}

#[test]
fn a_native_diagnostic_report_keeps_its_original_wire_shape_and_requires_its_engine() {
    use culprit_model::{OwnerVisitor, OwnerWalkError};
    let scenario = scenario(2);
    let report = scenario.mapped.checkpoint.episodes[0].report.as_ref().unwrap();
    let DiagnosticReport::Native(native) = report else { panic!("expected a mapped page") };
    let saved = serde_json::to_value(report).unwrap();
    assert_eq!(saved["kind"], "page-wait");
    assert_eq!(saved, serde_json::to_value(native).unwrap());
    let restored = serde_json::from_value::<DiagnosticReport>(saved).unwrap();
    assert_eq!(&restored, report);
    assert!(OwnerVisitor::walk(&restored, &mut |id| id == &culprit_mssql::ID).is_ok());
    assert_eq!(OwnerVisitor::walk(&restored, &mut |id| id != &culprit_mssql::ID), Err(OwnerWalkError::Refused));
}

#[test]
fn a_focused_page_report_requires_its_single_exact_reopened_observation() {
    use crate::facts::{EngineFact, MssqlFact};

    let scenario = scenario(2);
    let episode = &scenario.mapped.checkpoint.episodes[0];
    let page = &scenario.page;
    let record = TelemetryRecord::Operational(crate::Observation::engine_sample(
        page.source.clone(),
        page.key().unwrap(),
        EngineFact::Mssql(MssqlFact::PageWait(Box::new(page.clone()))),
    ));
    let row = || DiagnosticOriginalRow { reference: &scenario.page_ref, record: &record };
    let poll = frame_evidence(&scenario.baseline, true);
    let verify =
        |rows: &[DiagnosticOriginalRow<'_>]| episode.verify_focused_rows(&scenario.page_source, rows, Some(&poll));
    verify(&[row()]).unwrap();
    let Some(DiagnosticReport::Native(answer)) = &episode.report else { panic!("expected a mapped page") };
    assert!(episode.answer_can_be_about(answer, &scenario.page_source, &record));
    assert!(
        episode.verify_focused_rows(&scenario.page_source, &[row()], None).is_err(),
        "one row that fits proves nothing about those who blocked the waiter"
    );
    assert!(verify(&[]).is_err());
    assert!(verify(&[row(), row()]).is_err());
    let mut substituted = scenario.page_ref.clone();
    substituted.payload_sha256 = digest(b"a different mapped page").into();
    assert!(substituted.is_valid());
    assert!(verify(&[DiagnosticOriginalRow { reference: &substituted, record: &record }]).is_err());
    let mut different = record.clone();
    let TelemetryRecord::Operational(point) = &mut different else { panic!() };
    point.key = digest(b"another native row");
    assert!(verify(&[DiagnosticOriginalRow { reference: &scenario.page_ref, record: &different }]).is_err());
}

#[test]
fn a_page_report_cannot_answer_a_grant_question_for_the_same_request() {
    use crate::telemetry::{DiagnosticSignal, EngineSignal, MssqlDiagnosticSignal, WaitingRequest};
    let scenario = scenario(2);
    let mut episode = scenario.mapped.checkpoint.episodes[0].clone();
    assert!(episode.is_valid());
    let Some(DiagnosticReport::Native(answer)) = &episode.report else { panic!("expected a mapped page") };
    let DiagnosticSignal::Engine(signal) = &episode.signal else { panic!("expected a native wait") };
    assert!(answer.answers(signal));
    let EngineSignal::Mssql(MssqlDiagnosticSignal::PageWait { key, statement_identity, .. }) = signal else {
        panic!("expected a page wait")
    };
    let grant = EngineSignal::Mssql(MssqlDiagnosticSignal::RequestMemory(WaitingRequest {
        key: key.clone(),
        statement_identity: statement_identity.clone(),
        code: None,
    }));
    assert!(!answer.answers(&grant));
    episode.signal = DiagnosticSignal::Engine(grant);
    assert!(!episode.is_valid());
}

#[test]
fn writer_results_retain_page_candidates_and_overlapping_blocker_receipts_once_without_resolving_the_wait() {
    let scenario = scenario(2);
    let blocker = scenario.baseline.2[1].0.clone();
    assert_eq!(blockers(&scenario.mapped.checkpoint.episodes[0]), std::slice::from_ref(&blocker));
    let (source, input, reference, row) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    let rows = [DiagnosticOriginalRow { reference: &reference, record: &TelemetryRecord::Operational(row.clone()) }];
    let update = analyze_diagnostic_own_answer(
        &source,
        &input,
        &rows,
        &scenario.mapped.checkpoint,
        "2020-01-01T00:04:00Z",
        None,
        None,
    )
    .unwrap();
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.first, scenario.before.episodes[0].first);
    assert_eq!(episode.latest, scenario.before.episodes[0].latest);
    assert_eq!(episode.last_seen_at, scenario.before.episodes[0].last_seen_at);
    assert!(episode.recovery.is_none());
    let report = episode.report.as_ref().unwrap();
    let record = TelemetryRecord::Operational(row);
    let primary = || DiagnosticOriginalRow { reference: &reference, record: &record };
    let poll = frame_evidence(&scenario.baseline, true);
    episode.verify_focused_rows(&source, &[primary()], Some(&poll)).unwrap();
    assert_eq!(report.references().filter(|candidate| **candidate == blocker).count(), 1);
    assert!(report.references().any(|candidate| *candidate == scenario.page_ref));
    assert!(report.references().all(|candidate| update.revisions[0].inputs.contains(candidate)));
    let restored: DiagnosticCheckpoint =
        serde_json::from_slice(&serde_json::to_vec(&update.checkpoint).unwrap()).unwrap();
    assert_eq!(restored, update.checkpoint);
    let restored_report = restored.episodes[0].report.as_ref().unwrap();
    let restored_episode = &restored.episodes[0];
    restored_episode.verify_focused_rows(&source, &[primary()], Some(&poll)).unwrap();
    assert!(restored_episode.verify_focused_rows(&source, &[primary(), primary()], Some(&poll)).is_err());
    assert!(restored_episode.verify_focused_rows(&source, &[primary()], None).is_err());
    for left_out in ["candidate", "blocker"] {
        let mut incomplete = restored_report.clone();
        let DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWaitWriters {
            candidates,
            blocking_contexts,
            ..
        })) = &mut incomplete
        else {
            panic!()
        };
        let role = if left_out == "candidate" { candidates } else { blocking_contexts };
        assert!(role.pop().is_some());
        assert!(incomplete.is_valid());
        let mut changed = restored_episode.clone();
        changed.report = Some(incomplete);
        assert!(changed.verify_focused_rows(&source, &[primary()], Some(&poll)).is_err(), "{left_out}");
    }
}

#[test]
fn a_saved_answer_still_has_its_rows_when_the_same_rows_lead_to_another_verdict() {
    let scenario = scenario(2);
    let poll = frame_evidence(&scenario.baseline, true);
    let (source, _, reference, row) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    let (page, writers) = answered();
    let of_page = super::page_record(&scenario.page);
    let of_writers = TelemetryRecord::Operational(row);
    let whole = (DiagnosticAnalysisStatus::Analyzed, None);
    // The page alone doesn't say who may have written it, so its answer still leaves something open.
    let open = (DiagnosticAnalysisStatus::Partial, Some(DiagnosticAnalysisIssue::EvidenceUnavailable));
    for (episode, today, before, source, reference, record) in [
        (page, &open, &whole, &scenario.page_source, &scenario.page_ref, &of_page),
        (writers, &whole, &open, &source, &reference, &of_writers),
    ] {
        assert_eq!((episode.analysis, &episode.issue), (today.0, &today.1));
        let mut judged_before = episode.clone();
        (judged_before.analysis, judged_before.issue) = before.clone();
        assert!(judged_before.is_valid());
        for saved in [episode, judged_before] {
            saved
                .verify_focused_rows(source, &[DiagnosticOriginalRow { reference, record }], Some(&poll))
                .unwrap_or_else(|error| panic!("{:?}: {error:?}", saved.analysis));
        }
    }
}

#[test]
fn missing_current_requests_changed_mapping_and_partial_visibility_never_supply_recovery() {
    let scenario = scenario(2);
    for (state, complete, analysis) in [
        (PageWriterTargetState::NoLongerObserved, true, DiagnosticAnalysisStatus::Unresolved),
        (PageWriterTargetState::ChangedTarget, true, DiagnosticAnalysisStatus::Unresolved),
        (PageWriterTargetState::Unavailable, false, DiagnosticAnalysisStatus::Unresolved),
        (PageWriterTargetState::CurrentMapped, false, DiagnosticAnalysisStatus::Partial),
    ] {
        let (source, input, reference, row) = writer_read(&scenario, state, complete);
        let rows =
            [DiagnosticOriginalRow { reference: &reference, record: &TelemetryRecord::Operational(row.clone()) }];
        let update = analyze_diagnostic_own_answer(
            &source,
            &input,
            &rows,
            &scenario.mapped.checkpoint,
            "2020-01-01T00:04:00Z",
            None,
            None,
        )
        .unwrap();
        let episode = &update.checkpoint.episodes[0];
        assert_eq!(episode.analysis, analysis, "{state:?}");
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active, "{state:?}");
        assert!(episode.recovery.is_none());
        assert_eq!(episode.last_seen_at, scenario.before.episodes[0].last_seen_at);
    }
}

#[test]
fn an_absent_writer_body_preserves_the_question_but_a_page_row_cannot_answer_it() {
    use crate::facts::{EngineFact, MssqlFact};
    use culprit_mssql::request_work::page_waits::focus::PageFollowup;

    let scenario = scenario(2);
    let (source, _, _, writer) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    let (_, PageFollowup::Writers { focus, observation: Some(_) }) =
        focus::recorded_followup(&source, Some(&writer)).unwrap()
    else {
        panic!()
    };
    let (_, PageFollowup::Writers { focus: missing, observation: None }) =
        focus::recorded_followup(&source, None).unwrap()
    else {
        panic!()
    };
    assert_eq!(missing, focus);

    let page = scenario.page;
    let unrelated = crate::Observation::engine_sample(
        page.source.clone(),
        page.key().unwrap(),
        EngineFact::Mssql(MssqlFact::PageWait(Box::new(page))),
    );
    assert!(focus::recorded_followup(&source, Some(&unrelated)).is_err());
}

#[test]
fn writer_input_validation_rejects_a_replaced_roster_or_an_unsealed_raw_payload() {
    let scenario = scenario(2);
    let (source, input, reference, row) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    let mut changed = row.clone();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(
        point,
    ))) = &mut changed.body
    else {
        panic!()
    };
    point.candidates.swap(0, 1);
    assert!(
        analyze_diagnostic_own_answer(
            &source,
            &input,
            &[DiagnosticOriginalRow { reference: &reference, record: &TelemetryRecord::Operational(changed.clone()) }],
            &scenario.mapped.checkpoint,
            "2020-01-01T00:04:00Z",
            None,
            None
        )
        .is_err()
    );
    let mut forged = reference.clone();
    forged.payload_sha256 = digest(b"forged writer payload").into();
    assert!(
        analyze_diagnostic_own_answer(
            &source,
            &input,
            &[DiagnosticOriginalRow { reference: &forged, record: &TelemetryRecord::Operational(row.clone()) }],
            &scenario.mapped.checkpoint,
            "2020-01-01T00:04:00Z",
            None,
            None
        )
        .is_err()
    );
}

#[test]
fn a_bound_object_writer_plan_explains_the_original_incident_without_becoming_a_latch_owner() {
    let roster = culprit_portable_roster::builtin_roster();
    let scenario = scenario(2);
    let (source, input, _, mut row) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
        ..
    } = &source.observation
    else {
        panic!()
    };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(
        point,
    ))) = &mut row.body
    else {
        panic!()
    };
    let candidate = &mut point.candidates[1];
    candidate.request.as_mut().unwrap().command = Some("INSERT".into());
    candidate.request.as_mut().unwrap().statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "INSERT INTO dbo.orders VALUES (9264)",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
    );
    candidate.relation = PageWriterRelation::TargetObjectWrite;
    candidate.binding = Some(
        MssqlPageWritePlanProof::new(
            &focus.target,
            candidate,
            digest(b"original native selected plan"),
            digest(b"original native selected statement"),
            vec![MssqlPageWriteAccess { node_id: 4, operation: PageWriteOperation::Insert }],
        )
        .unwrap(),
    );
    let exported = ExportedRecord::new_in(
        &source,
        &input.capture,
        TelemetryRecord::Operational(row.clone()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, 0).unwrap();
    let update = analyze_diagnostic_own_answer(
        &source,
        &input,
        &[DiagnosticOriginalRow { reference: &reference, record: &TelemetryRecord::Operational(row.clone()) }],
        &scenario.mapped.checkpoint,
        "2020-01-01T00:04:00Z",
        None,
        None,
    )
    .unwrap();
    let episode = &update.checkpoint.episodes[0];
    assert_eq!(episode.id, scenario.before.episodes[0].id);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.latest, scenario.before.episodes[0].latest);
    assert!(episode.recovery.is_none());
    let rows = [DiagnosticOriginalRow { reference: &reference, record: &exported.record }];
    episode.verify_focused_rows(&source, &rows, Some(&frame_evidence(&scenario.baseline, true))).unwrap();
}

#[test]
fn oversized_context_roles_are_rejected_even_when_the_distinct_total_fits_the_input_policy() {
    use culprit_mssql::page_wait_blocking::MAX_PAGE_WAIT_BLOCKING_CONTEXTS as LIMIT;
    let scenario = scenario_of(actor(), LIMIT + 1, LIMIT, Some(true));
    let mut contexts = blockers(&scenario.mapped.checkpoint.episodes[0]);
    assert_eq!(contexts.len(), LIMIT);
    contexts.push(scenario.baseline.2[LIMIT + 1].0.clone());
    let (source, _, reference, row) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
        ..
    } = &source.observation
    else {
        panic!()
    };
    let mut report = DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWaitWriters {
        observation: reference.clone(),
        page: Box::new(scenario.page_ref.clone()),
        candidates: focus.candidates.iter().map(|candidate| candidate.parent.clone()).collect(),
        blocking_contexts: contexts,
    }));
    assert!(report.references().count() < MAX_DIAGNOSTIC_INPUTS);
    assert!(!report.is_valid(), "the separate historical-context role remains bounded");
    let DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::PageWaitWriters {
        blocking_contexts,
        ..
    })) = &mut report
    else {
        panic!()
    };
    blocking_contexts.pop();
    assert!(report.is_valid());
    let mut checked = scenario.mapped.checkpoint.episodes[0].clone();
    checked.report = Some(report);
    let rows = [DiagnosticOriginalRow { reference: &reference, record: &TelemetryRecord::Operational(row) }];
    checked.verify_focused_rows(&source, &rows, Some(&frame_evidence(&scenario.baseline, true))).unwrap();
}

#[test]
fn an_earlier_native_recovery_stays_intact_when_historical_writer_analysis_finishes() {
    let scenario = scenario(2);
    let (intent, before, _, _) = super::investigations::page_writers::writer_intent();
    assert_eq!(before, scenario.mapped.checkpoint.episodes[0]);
    let (source, input, reference, row) = writer_read(&scenario, PageWriterTargetState::CurrentMapped, true);
    assert!(intent.matches_result_source(&source));

    // The actual Fleet path records admission and exact capture ownership before recovery; no status is
    // invented merely to put a retired Partial episode back into a working checkpoint.
    let admitted_event = DiagnosticInvestigationEvent {
        intent: Box::new(intent.clone()),
        attempt: None,
        source_work: SourceWorkState::NotStarted,
        outcome: DiagnosticInvestigationOutcome::Admitted,
    };
    let mut collecting = before.clone();
    collecting.analysis = DiagnosticAnalysisStatus::Collecting;
    collecting.issue = None;
    let admitted = DiagnosticRevision::with_investigation(&before, collecting, admitted_event, "2020-01-01T00:02:30Z")
        .unwrap()
        .unwrap();
    assert!(admitted.is_valid());
    let captured_event = DiagnosticInvestigationEvent {
        intent: Box::new(intent.clone()),
        attempt: Some(DiagnosticAttemptReceipt {
            capture: input.capture.clone(),
            manifest_sha256: Some(input.manifest_sha256.clone()),
        }),
        source_work: SourceWorkState::Quiescent,
        outcome: DiagnosticInvestigationOutcome::Captured { capture: input.clone(), found: None },
    };
    let captured = DiagnosticRevision::with_investigation(
        &admitted.episode,
        admitted.episode.clone(),
        captured_event.clone(),
        "2020-01-01T00:03:02Z",
    )
    .unwrap()
    .unwrap();
    assert!(captured.is_valid());
    assert_eq!(captured.episode.analysis, DiagnosticAnalysisStatus::Collecting);
    assert_eq!(captured.episode.investigation_event.as_deref(), Some(captured_event.key().unwrap().as_str()));
    let mut pending = scenario.mapped.checkpoint.clone();
    pending.episodes = vec![captured.episode.clone()];
    assert!(pending.is_valid());

    let mut empty = frame(4, vec![], true);
    empty.0.partition = scenario.baseline.0.partition.clone();
    let SourceObservation::Activity { snapshot: native, header: None, scope: None } = &mut empty.0.observation else {
        panic!()
    };
    native.database_writable = Some(true);
    rebind(&mut empty);
    let recovered = observe(&empty, Some(&super::after_fifteen_quiet_minutes(&pending)));
    assert!(recovered.focuses.is_empty(), "recovery does not nominate any new native question");
    let [original] = recovered.checkpoint.episodes.as_slice() else {
        panic!("only admitted captured analysis is owed")
    };
    let [recovery] = recovered.revisions.as_slice() else { panic!("one immutable native recovery revision") };
    assert!(recovery.is_valid());
    assert_eq!(&recovery.episode, original);
    assert_eq!(original.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(original.analysis, DiagnosticAnalysisStatus::Collecting);
    assert!(original.has_owed_question(), "the already captured answer still needs pure interpretation");
    assert_eq!(original.investigation_event, captured.episode.investigation_event);
    assert_eq!(original.recovery, Some(DiagnosticRecoveryProof::CompleteScope { capture: empty.1.clone() }));

    let update = analyze_diagnostic_own_answer(
        &source,
        &input,
        &[DiagnosticOriginalRow { reference: &reference, record: &TelemetryRecord::Operational(row.clone()) }],
        &recovered.checkpoint,
        "2020-01-01T01:05:00Z",
        Some(&intent),
        None,
    )
    .unwrap();
    assert!(update.checkpoint.episodes.is_empty(), "completed history stays in the immutable revision");
    let [revision] = update.revisions.as_slice() else { panic!("one immutable historical analysis revision") };
    assert!(revision.is_valid());
    let reopened: DiagnosticRevision = serde_json::from_slice(&serde_json::to_vec(revision).unwrap()).unwrap();
    assert_eq!(&reopened, revision, "saved historical analysis retains its exact immutable recovery and receipts");
    let finished = &revision.episode;
    assert_eq!(finished.analysis, DiagnosticAnalysisStatus::Analyzed);
    assert_eq!(finished.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(finished.recovery, original.recovery);
    assert_eq!(finished.first, original.first);
    assert_eq!(finished.latest, original.latest);
    assert_eq!(finished.peak, original.peak);
    assert_eq!(finished.last_seen_at, original.last_seen_at);
    assert_eq!(finished.investigation_event, original.investigation_event);
    assert_eq!(&recovery.episode, original, "later enrichment cannot mutate the original native recovery");
    assert!(!finished.has_owed_question());
    assert_eq!(
        finished
            .plan_from_later_row(
                &scenario.page_source,
                &super::page_record(&scenario.page),
                &scenario.page_ref,
                &frame_evidence(&scenario.baseline, true),
            )
            .unwrap(),
        DiagnosticFocusPlan::NotRequired,
    );
    assert!(finished.report.as_ref().unwrap().references().all(|reference| revision.inputs.contains(reference)));
}
