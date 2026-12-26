use super::{
    ActivityObservation, CaptureIdentity, CaptureRevision, CollectionDescription, DefinitionPayload,
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticEvidenceRef,
    DiagnosticFocus, DiagnosticLifecycle, ExportedRecord, NativeIdentity, SnapshotDataset, SourceContinuity,
    SourceObservation, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord, actor, digest,
    limits::resource_waiters, observe, request_memory,
};
use crate::telemetry::EngineDiagnosis;
use crate::telemetry::EngineFocus;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityCompilationAdmissionFocusResult, ActivityFrameEvidence, ActivityRequestFocus, CompilerWaiterObservation,
    DiagnosticFocusPlan, DiagnosticOriginalRow, DiagnosticReport, MssqlDiagnosticFocus,
    analyze_diagnostic_compilation_admission,
};
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::operations::compiler_receipts::CompilationAdmissionReport;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::activity::{ChainAnswer, ChainMember};
use culprit_protocol::collector_diagnostics::WholePoll;

fn baseline() -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>) {
    let mut row = actor();
    row.wait.as_mut().unwrap().class = Some(ActivityWaitClass::CompilationAdmission);
    row.wait.as_mut().unwrap().native_type = Some("native-compiler-admission".into());
    row.wait.as_mut().unwrap().identified_resources.clear();
    request_memory::memory_frame(1, vec![row], true)
}

fn question() -> (DiagnosticCheckpoint, ActivityRequestFocus) {
    let baseline = baseline();
    let observed = observe(&baseline, None);
    let focus = observed
        .focuses
        .into_iter()
        .find_map(|(_, focus)| match focus {
            DiagnosticFocus::Engine(EngineFocus::Mssql(
                crate::telemetry::MssqlDiagnosticFocus::CompilationAdmission { focus, .. },
            )) => Some(*focus),
            _ => None,
        })
        .unwrap();
    (observed.checkpoint, focus)
}

fn captured(
    focus: ActivityRequestFocus,
    observed: bool,
) -> (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, crate::Observation)>) {
    let roster = culprit_portable_roster::builtin_roster();
    let at = "2020-01-01T00:02:00Z";
    let mut rows = Vec::new();
    if observed {
        let waiter = CompilerWaiterObservation { observed_at: at.into(), request: focus.original.clone() };
        rows.push(crate::Observation::sample(
            culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
            waiter.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CompilerWaiter(
                Box::new(waiter),
            ))),
        ));
        rows.push(super::super::super::compiler_admission::tests::gateway("2", 3));
    }
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                observed_from: at.into(),
                observed_until: at.into(),
                records: rows.len() as u32,
                sources: vec![StateSourceCoverage::observed(
                    culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
                    rows.len() as u32,
                    true,
                )],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result: Box::new(ActivityCompilationAdmissionFocusResult {
                    focus,
                    observed_from: at.into(),
                    observed_until: at.into(),
                    source: FocusSourceState::Matched,
                    membership: if observed {
                        CompilationAdmissionMembership::Observed
                    } else {
                        CompilationAdmissionMembership::NotObserved
                    },
                    gateways: u32::from(observed),
                    waiters: None,
                }),
            }),
        ),
    };
    let input = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "compiler-result".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owned-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "2".into(),
            }),
        },
        manifest_sha256: digest(b"compiler-result-manifest").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let rows = rows
        .into_iter()
        .enumerate()
        .map(|(ordinal, row)| {
            let exported = ExportedRecord::new_in(
                &source,
                &input.capture,
                TelemetryRecord::Operational(row.clone()),
                crate::test_support::engine(&roster, &source.target.engine()),
            )
            .unwrap();
            (
                DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, ordinal as u32).unwrap(),
                row,
            )
        })
        .collect();
    (source, input, rows)
}

/// The incident with the gateways that its request waited for.
pub(super) fn answered() -> DiagnosticEpisode {
    let (checkpoint, focus) = question();
    let (source, input, rows) = captured(focus, true);
    let records = super::operational_records(&rows);
    let rows = super::original_rows(&rows, &records);
    let at = "2020-01-01T00:03:00Z";
    let update = analyze_diagnostic_compilation_admission(&source, &input, &rows, &checkpoint, at, None).unwrap();
    update.checkpoint.episodes[0].clone()
}

#[test]
fn a_retained_compiler_roster_requires_the_snapshot_that_observed_the_waiter_and_gateways() {
    let (_, focus) = question();
    let (source, _, rows) = captured(focus, true);
    let records = super::operational_records(&rows);
    let report = DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::CompilationAdmission {
        report: Box::new(CompilationAdmissionReport {
            observation: rows[0].0.clone(),
            gateways: vec![rows[1].0.clone()],
        }),
    }));
    let matches = |source: &CollectionDescription| {
        source.matches_compiler_admission_input(&report, &super::original_rows(&rows, &records))
    };
    assert!(matches(&source));
    let different_measurement = super::super::super::compiler_admission::tests::gateway("2", 4);
    assert_eq!(rows[1].1.key, different_measurement.key);
    assert!(!source.matches_compiler_admission_input(
        &report,
        &super::original_rows(&rows, &[records[0].clone(), TelemetryRecord::Operational(different_measurement)])
    ));
    let mut later = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut later.observation else { panic!() };
    snapshot.observed_until = "2020-01-01T00:02:30Z".into();
    assert!(snapshot.is_valid());
    assert!(!matches(&later));
    let mut relabeled = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut relabeled.observation else { panic!() };
    snapshot.sources[0].source = culprit_mssql::read_sources::activity::TASK_SPACE.id.into();
    assert!(snapshot.is_valid());
    assert!(!relabeled.observation.covers_request());
    assert!(!matches(&relabeled));
    let mut unrelated = source;
    unrelated.source = culprit_mssql::read_sources::activity::TASK_SPACE.id.into();
    assert!(!matches(&unrelated));
}

#[test]
fn retained_compiler_receipts_must_name_the_observed_native_waiter_and_gateways() {
    let (_, focus) = question();
    let (source, _, rows) = captured(focus, true);
    let records = super::operational_records(&rows);
    let prerequisite = CompilationAdmissionReport { observation: rows[0].0.clone(), gateways: vec![rows[1].0.clone()] };
    let matches = |prerequisite: &CompilationAdmissionReport| {
        let report = DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::CompilationAdmission {
            report: Box::new(prerequisite.clone()),
        }));
        let observed = prerequisite
            .references()
            .zip(&records)
            .map(|(reference, record)| DiagnosticOriginalRow { reference, record })
            .collect::<Vec<_>>();
        source.matches_compiler_admission_input(&report, &observed)
    };
    assert!(matches(&prerequisite));

    for waiter in [false, true] {
        let mut substituted = prerequisite.clone();
        let receipt = if waiter { &mut substituted.observation } else { &mut substituted.gateways[0] };
        let culprit_protocol::NativeRecordIdentity::Operational { key, .. } = &mut receipt.native_key else { panic!() };
        *key = digest(b"another native row");
        assert!(receipt.is_valid());
        assert!(!matches(&substituted));
    }

    let mut foreign = prerequisite.clone();
    let culprit_protocol::NativeRecordIdentity::Operational { source, .. } = &mut foreign.gateways[0].native_key else {
        panic!()
    };
    *source = culprit_mssql::read_sources::activity::TASK_SPACE.id.into();
    assert!(foreign.gateways[0].is_valid());
    assert!(!foreign.is_valid());

    let mut moved = prerequisite;
    moved.gateways[0].row_ordinal = 2;
    assert!(!moved.is_valid());
}

#[test]
fn exact_compiler_waiter_produces_a_distinct_question_and_retains_every_gateway_receipt_without_resolving() {
    let (checkpoint, focus) = question();
    assert!(focus.is_compilation_admission_focus());
    assert!(!focus.is_request_memory_focus());
    let (source, input, rows) = captured(focus.clone(), true);
    let records = super::operational_records(&rows);
    let rows = super::original_rows(&rows, &records);
    let update =
        analyze_diagnostic_compilation_admission(&source, &input, &rows, &checkpoint, "2020-01-01T00:03:00Z", None)
            .unwrap();
    let episode =
        update.checkpoint.episodes.iter().find(|episode| episode.matches_compilation_admission_focus(&focus)).unwrap();
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Analyzed);
    let report = episode.report.as_ref().unwrap();
    assert_eq!(report.references().count(), 2);
    assert!(source.matches_compiler_admission_input(report, &rows));
    let retained: DiagnosticReport = serde_json::from_slice(&serde_json::to_vec(report).unwrap()).unwrap();
    assert!(source.matches_compiler_admission_input(&retained, &rows));
    assert!(!source.matches_compiler_admission_input(
        &retained,
        &[
            DiagnosticOriginalRow { reference: rows[1].reference, record: rows[0].record },
            DiagnosticOriginalRow { reference: rows[0].reference, record: rows[1].record }
        ]
    ));
    assert!(!source.matches_compiler_admission_input(&retained, &rows[..1]));
    let revision = update.revisions.iter().find(|revision| revision.episode.id == episode.id).unwrap();
    assert!(revision.inputs.contains(&focus.parent));
    assert!(report.references().all(|reference| revision.inputs.contains(reference)));
}

/// The server can answer after the wait is over. The incident says all the time that it is being asked about, so nobody
/// is too late, whichever of the two rules for open work decides.
#[test]
fn an_answer_about_compiling_is_never_too_late_for_its_incident() {
    use DiagnosticAnalysisStatus as Status;
    let (mut waiting, focus) = question();
    (waiting.episodes[0].analysis, waiting.episodes[0].issue) = (Status::Collecting, None);
    let nobody = request_memory::memory_frame(4, vec![], true);
    let over = observe(&nobody, Some(&super::after_fifteen_quiet_minutes(&waiting))).checkpoint;
    let [ended] = over.episodes.as_slice() else { panic!("the answer is still to come") };
    assert!(ended.lifecycle.has_ended());

    let (source, input, rows) = captured(focus, true);
    let records = super::operational_records(&rows);
    let rows = super::original_rows(&rows, &records);
    for asked in [&waiting, &over] {
        let answered =
            analyze_diagnostic_compilation_admission(&source, &input, &rows, asked, "2020-01-01T01:05:00Z", None)
                .unwrap();
        let [revision] = answered.revisions.as_slice() else { panic!("one incident asked") };
        assert_eq!(revision.episode.lifecycle, asked.episodes[0].lifecycle);
        assert_eq!(revision.episode.analysis, Status::Analyzed);
        // The rules differ only about one that ended with a part of its answer, and nobody is asked about that one.
        for analysis in [
            Status::Pending,
            Status::Deferred,
            Status::Collecting,
            Status::Partial,
            Status::Analyzed,
            Status::Recorded,
            Status::Unresolved,
        ] {
            let mut incident = revision.episode.clone();
            incident.analysis = analysis;
            let ended_with_a_part = incident.lifecycle.has_ended() && analysis == Status::Partial;
            let owes = incident.owes_primary_analysis();
            assert_eq!(owes, analysis.needs_work() && !ended_with_a_part, "{analysis:?}");
        }
    }
}

#[test]
fn missing_waiter_missing_gateway_duplicate_or_replaced_statement_never_settles_the_original_as_recovered() {
    let (checkpoint, focus) = question();
    let (source, input, _) = captured(focus.clone(), false);
    let update =
        analyze_diagnostic_compilation_admission(&source, &input, &[], &checkpoint, "2020-01-01T00:03:00Z", None)
            .unwrap();
    let episode =
        update.checkpoint.episodes.iter().find(|episode| episode.matches_compilation_admission_focus(&focus)).unwrap();
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    for defect in ["missing-gateway", "duplicate", "generation", "statement", "database", "clock"] {
        let (source, input, mut native) = captured(focus.clone(), true);
        match defect {
            "missing-gateway" => {
                native.pop();
            }
            "duplicate" => native.push(native[0].clone()),
            _ => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::CompilerWaiter(waiter),
                )) = &mut native[0].1.body
                else {
                    panic!()
                };
                match defect {
                    "generation" => waiter.request.key.request.as_mut().unwrap().generation = "replacement".into(),
                    "statement" => waiter.request.statement_identity = Some(NativeIdentity::new("replacement")),
                    "database" => waiter.request.database = Some("foreign-db".into()),
                    "clock" => waiter.observed_at = "2020-01-01T00:00:00Z".into(),
                    _ => unreachable!(),
                }
            }
        }
        let records = super::operational_records(&native);
        let rows = super::original_rows(&native, &records);
        assert!(
            analyze_diagnostic_compilation_admission(&source, &input, &rows, &checkpoint, "2020-01-01T00:03:00Z", None)
                .is_err(),
            "{defect}"
        );
    }
}

/// The first poll finds a batch before SQL Server names a statement of it. The next one finds its first statement.
#[test]
fn a_batch_that_starts_to_run_stays_the_same_incident() {
    use culprit_mssql::request_work::{mssql_request_code, mssql_request_statement_identity};
    let polled = |number, handle: &str, statement: bool| {
        let (_, _, rows) = baseline();
        let mut row = rows[0].1.clone();
        row.statement_identity = statement.then(|| mssql_request_statement_identity(handle, 0, -1, 7).unwrap());
        row.code = (!statement).then(|| mssql_request_code(handle, 7).unwrap());
        request_memory::memory_frame(number, vec![row], true)
    };
    let compiling = observe(&polled(1, "AB12", false), None);
    assert_eq!(compiling.checkpoint.episodes.len(), 1);
    let asked = |update: &super::DiagnosticObservationUpdate| {
        update.focuses.iter().any(|(_, focus)| {
            matches!(
                focus,
                DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::CompilationAdmission { focus, .. }))
                    if focus.is_compilation_admission_focus()
            )
        })
    };
    assert!(asked(&compiling), "SQL Server named the text, so the question can find the request again");
    let running = observe(&polled(2, "AB12", true), Some(&compiling.checkpoint));
    let ids = |update: &super::DiagnosticObservationUpdate| {
        update.checkpoint.episodes.iter().map(|episode| episode.id.clone()).collect::<Vec<_>>()
    };
    assert_eq!(ids(&running), ids(&compiling));
    let another = observe(&polled(2, "CD12", true), Some(&compiling.checkpoint));
    assert_eq!(ids(&another), ids(&compiling), "whatever it is, it waits because of the same shortage");
}

/// Most of them have gone on before anybody asks. Their statements still belong into the incident.
#[test]
fn an_incident_about_compiling_knows_what_everybody_ran_also_if_nobody_waits_any_more() {
    let mut rows = resource_waiters(ActivityWaitClass::CompilationAdmission, 60, 3, 1_000);
    for (row, statement) in rows.iter_mut().zip(["report", "import", "report"]) {
        row.statement_identity = Some(NativeIdentity::new(statement));
    }
    let [poll, later] = [1, 3].map(|minute| request_memory::memory_frame(minute, rows.clone(), true));
    let opened = observe(&poll, None).checkpoint;
    let question = |checkpoint: &DiagnosticCheckpoint, poll: &request_memory::Poll| {
        let [episode] = checkpoint.episodes.as_slice() else { panic!("one shortage, one incident") };
        let rows = poll.2.iter().map(|(reference, row)| (reference, row));
        let all = ActivityFrameEvidence::from_capture(&poll.0, &poll.1, rows).unwrap();
        let DiagnosticFocusPlan::Ready(question) = episode.plan_from_poll(WholePoll::Latest, &all).unwrap() else {
            panic!("it still asks about the gateways")
        };
        assert!(question.is_valid());
        let selection = question.activity_selection().unwrap();
        assert_eq!(DiagnosticFocus::from_selection(&selection).as_ref(), Some(&*question));
        let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::CompilationAdmission { focus, waiters })) =
            *question
        else {
            panic!("a question about compiling")
        };
        (*focus, waiters)
    };
    let (focus, asked) = question(&opened, &poll);
    let asked = asked.expect("nobody knows their statements yet");
    let others = asked.members.iter().map(|one| one.key.session.id.as_str()).collect::<Vec<_>>();
    assert_eq!(others, ["61"], "the third runs the same as the first");

    let text = DefinitionPayload::from_redacted_text("SELECT orders".into());
    let own = ChainMember::of(&focus.original);
    let said = std::iter::once(&own).chain(&asked.members);
    let said = said.map(|one| ChainAnswer { statement: text.clone(), ..ChainAnswer::about(one) }).collect();
    let (mut source, input, _) = captured(focus.clone(), false);
    let SourceObservation::Snapshot {
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope { result })),
        ..
    } = &mut source.observation
    else {
        panic!("a read about compiling")
    };
    result.waiters = Some(focus.take_answers(&asked, said, vec![]));
    let at = "2020-01-01T00:03:00Z";
    let update = analyze_diagnostic_compilation_admission(&source, &input, &[], &opened, at, None).unwrap();
    let episode = &update.checkpoint.episodes[0];
    assert_eq!((episode.answers.len(), episode.report.is_none()), (1, true));
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved, "nobody has seen the gateways");
    let still_short = observe(&later, Some(&update.checkpoint)).checkpoint;
    assert_eq!(question(&still_short, &later).1, None, "it asks about the gateways again, but not about the texts");
}
