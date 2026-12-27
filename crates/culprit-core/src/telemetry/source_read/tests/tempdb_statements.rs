//! An incident about tempdb asks for the plan of the statement that its own row names.
use super::{
    CaptureIdentity, CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticFocusPlan,
    DiagnosticOriginalRow, ExportedRecord, MssqlPrerequisite, NativeDataset, SnapshotDataset, SourceContinuity,
    SourceObservation, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, StateSnapshotDescription,
    StateSourceCoverage, TelemetryRecord, digest,
};
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::{TaskSpaceObservation, native_read_context::tests::read_context, observe_diagnostic_original},
};
use culprit_model::DatabaseIdentity;
use culprit_mssql::{source_read::named_statement::NamedStatement, test_support::task_space};
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_portable_roster::engine_ids::MSSQL;

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions);

/// A read of the space of every task found this one.
fn read(task: &TaskSpaceObservation) -> (CollectionDescription, DiagnosticEvidenceRef, ExportedRecord) {
    let context = read_context();
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
        // The task and both looks at its request belong to this read.
        observed_from: "2020-01-01T12:00:02Z".into(),
        observed_until: "2020-01-01T12:00:03Z".into(),
        records: 1,
        sources: vec![StateSourceCoverage::observed(task.source.clone(), 1, true)],
    };
    let source = CollectionDescription {
        // The task's request runs in this one.
        target: DatabaseIdentity::server(MSSQL, "db", "owned.invalid", 1433, None).into(),
        partition: context.partition,
        source: task.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::local_resource(snapshot, true),
    };
    let fact = ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(Box::new(task.clone()))));
    let record = TelemetryRecord::Operational(Observation::sample(task.source.clone(), task.key().unwrap(), fact));
    let capture = CaptureIdentity { observation_id: "space-of-every-task".into(), revision: None };
    let owner = crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &source.target.engine());
    let row = ExportedRecord::new_in(&source, &capture, record, owner).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"tasks"), &row, 0).unwrap();
    (source, reference, row)
}

fn incident(
    source: &CollectionDescription,
    reference: &DiagnosticEvidenceRef,
    row: &ExportedRecord,
) -> DiagnosticEpisode {
    let rows = [DiagnosticOriginalRow { reference, record: &row.record }];
    let at = "2020-01-01T12:01:00Z";
    let update = observe_diagnostic_original(source, &reference.capture_ref(), &rows, None, &[], at).unwrap();
    let [episode] = update.checkpoint.episodes.as_slice() else { panic!("one incident") };
    episode.clone()
}

#[test]
fn an_incident_about_tempdb_asks_for_the_plan_that_its_own_row_names() {
    let task = task_space::keeping(1, 3);
    let (source, reference, row) = read(&task);
    let episode = incident(&source, &reference, &row);
    let asked = SourceReadFocus::from_followup_input(QUESTION, &episode, &source, &reference, &row).unwrap().unwrap();
    let statement = Box::new(NamedStatement::of_task(&task).unwrap());
    let proof = SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedAllocation { statement });
    assert_eq!((asked.basis.as_ref(), &asked.prerequisite), (&reference, &proof));
    assert!(asked.matches_original(&source, &row));
    let enrolled = episode.enroll_source_read(asked.clone()).unwrap();
    let plan = enrolled.plan_source_read_focus(&asked, &source, &row).unwrap();
    assert!(matches!(plan, DiagnosticFocusPlan::Ready(_)), "{plan:?}");

    // The same task kept less, or worked on another statement. Its row can't say why this question was asked.
    let kept_less = task_space::keeping(1, 2);
    let mut other_statement = task.clone();
    let mut identity = task.statement_identity.clone().unwrap();
    identity.qualifiers.insert("statement_start_offset".into(), "40".into());
    other_statement.request.as_mut().unwrap().statement_identity = Some(identity.clone());
    other_statement.statement_identity = Some(identity);
    for changed in [kept_less, other_statement] {
        let (source, _, row) = read(&changed);
        assert!(!asked.matches_original(&source, &row));
    }
}

/// The server can count the pages of a task and name no plan. There is nothing to look up then, and the incident stays.
#[test]
fn an_incident_about_tempdb_without_a_named_plan_asks_nothing() {
    let task = TaskSpaceObservation { plan_identity: None, ..task_space::keeping(1, 3) };
    let (source, reference, row) = read(&task);
    let episode = incident(&source, &reference, &row);
    let asked = SourceReadFocus::from_followup_input(QUESTION, &episode, &source, &reference, &row).unwrap();
    assert_eq!(asked, None);
}
