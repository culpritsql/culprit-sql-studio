use super::super::tests::{granted_policy, redacted_policy};
use super::*;
use crate::dataset::MssqlDataset;
use crate::local_source::{HiddenServer, process};
use crate::test_support::memory_failures::observation;
use culprit_model::{
    CaptureIdentity, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    SourceState, StateSourceCoverage, i18n::ReportText,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticCaptureRef, NativeReadContext, ObservedSample, ObservedSourceId,
    SourcePartition,
    saved_report::{Kept, ReadBody},
};

const SOURCE: &str = "memory-failures";

fn resource(kind: SharedResourceKind) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: crate::ID,
        kind,
        namespace: NativeIdentity::new("fixture-server"),
        native: NativeIdentity::new("fixture-resource"),
    }
}

/// A read of the server that `target` names, by the process that ran then.
fn of_one_process(owner: SharedResourceIdentity) -> (CollectionTarget, SourcePartition) {
    let partition =
        SourcePartition::InstanceLocal { member: Some(owner.clone()), epoch: Some("2026-11-01T00:00:00Z".into()) };
    (CollectionTarget::Shared(owner), partition)
}

/// What a saved read of the buffer says. The rows come in another order than the server had them in.
fn read((target, partition): (CollectionTarget, SourcePartition), kept: Kept<'_>) -> Result<MemoryFailureReport> {
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: "original".into(), revision: None },
        manifest_sha256: String::new().into(),
        source_scope_id: "original-process".into(),
    };
    let rows = [1, 0].map(|position| {
        let failure = MssqlOutOfMemoryObservation { position, ..observation() };
        MssqlFact::<(), (), ()>::MssqlOutOfMemory(Box::new(failure))
    });
    let coverage = StateSourceCoverage::collected(SOURCE.into(), 2);
    let hides_its_start = matches!(&partition, SourcePartition::InstanceLocal { epoch: None, .. });
    let hidden = hides_its_start.then(|| HiddenServer::without_its_start(process::hidden_in_a_pool()));
    let coverage = hidden.unwrap_or_default().mark(coverage);
    let source = ObservedSourceId::new(SOURCE);
    let sample = ObservedSample::plain(&source, "one of the rows", MeasurementScope::Server);
    let made = saved(&OwnRead {
        context: NativeReadContext {
            target,
            partition,
            observed_from: "2026-11-13T12:00:00Z".into(),
            observed_until: "2026-11-13T12:00:01Z".into(),
            database_writable: None,
        },
        execution: None,
        description: None,
        source: SOURCE,
        capture: &capture,
        dataset: DatasetFields::Native(MssqlDataset::MemoryFailures),
        continuity: &SourceContinuity::Unverified,
        scope: None,
        sources: vec![&coverage],
        declared: std::slice::from_ref(&coverage),
        records: 2,
        rows: rows.iter().map(|fact| ReadRow { sample, body: ReadBody::Own(fact), receipt: None }).collect(),
        kept,
    })?;
    let MssqlReport::MemoryFailures(report) = made else { panic!("another report") };
    Ok(*report)
}

#[test]
fn a_saved_read_says_whether_an_incident_can_start_from_it() {
    let report = read(of_one_process(resource(SharedResourceKind::Instance)), Kept::Everything).unwrap();
    let source = IncidentFamily::MemoryFailures;
    assert_eq!(report.incident_input, DiagnosticInputQualification::Qualified { source });
    assert_eq!(report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(report.source_state, Some(SourceState::Collected));
    assert!(report.source_reason.is_none());

    let pool = resource(SharedResourceKind::Pool);
    let target = CollectionTarget::Shared(pool.clone());
    let hides_its_start = SourcePartition::InstanceLocal { member: Some(pool), epoch: None };
    let report = read((target.clone(), hides_its_start), Kept::Everything).unwrap();
    assert_eq!(report.incident_input, DiagnosticInputQualification::Qualified { source }, "each failure has its time");
    assert_eq!(report.entries.len(), 2);
    let reason = report.source_reason.unwrap();
    assert!(reason.contains("doesn't say when it was started") && reason.contains("##MS_ServerStateReader##"));

    let report = read((target, SourcePartition::Target), Kept::Everything).unwrap();
    let reason = DiagnosticInputIneligibility::SharedOwnershipUnavailable;
    assert_eq!(report.incident_input, DiagnosticInputQualification::Ineligible { reason });
    assert_eq!(report.entries.len(), 2, "the failures are there although nobody knows which pool answered");
}

#[test]
fn failures_are_shown_as_a_part_of_the_buffer_if_nobody_can_prove_that_no_row_is_missing() {
    let report = read(of_one_process(resource(SharedResourceKind::Instance)), Kept::Unproven).unwrap();
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.entries.len(), 2);
}

#[test]
fn a_database_or_a_node_never_stands_in_for_the_server_that_ran_out_of_memory() {
    let database = (super::super::tests::context().target, SourcePartition::Target);
    for read_of in [database, of_one_process(resource(SharedResourceKind::Node))] {
        assert!(read(read_of, Kept::Everything).is_err());
    }
}

#[test]
fn an_answer_names_a_few_failures_and_how_many_there_are_and_keeps_the_server_s_own_words_back() {
    let mut report = read(of_one_process(resource(SharedResourceKind::Instance)), Kept::Everything).unwrap();
    report.source_reason = Some(ReportText::display_only("the words of the server"));
    report.entries = vec![report.entries[0].clone(); ENTRY_LIMIT + 3];
    let value = shown(&report, redacted_policy());
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["entries_retained"], ENTRY_LIMIT + 3);
    assert_eq!(value["incident_input"], report.incident_input_explanation);
    assert!(value["source_reason"].is_null());
    assert_eq!(shown(&report, granted_policy())["source_reason"], "the words of the server");
}

#[test]
fn an_incident_uses_the_native_position_even_when_the_buffer_was_reordered() {
    use crate::test_support::{
        page_waits::reference,
        saved::{Fact, Source},
    };
    use culprit_protocol::{NativeRecordIdentity, own_datasets::OwnIncidentDatasets};

    let instance = || of_one_process(resource(SharedResourceKind::Instance));
    let (target, partition) = instance();
    let context = NativeReadContext { target, partition, ..super::super::tests::context() };
    let source = Source::new(context, MssqlDataset::MemoryFailures, SOURCE, 2);
    let explain = |position| {
        let point = Fact::MssqlOutOfMemory(Box::new(MssqlOutOfMemoryObservation { position, ..observation() }));
        let key = point.sample_key().unwrap();
        let receipt = reference(NativeRecordIdentity::Operational { source: SOURCE.into(), key: key.clone() }, 0);
        let row = source.row(key, point);
        Fact::explain_incident_row(MssqlDataset::MemoryFailures, Some(&row), None, &receipt, |_| {
            let mut report = read(instance(), Kept::Everything)?;
            report.entries[0].title = "First failure".into();
            report.entries[1].title = "Second failure".into();
            Ok(MssqlReport::MemoryFailures(Box::new(report)))
        })
        .unwrap()
    };
    assert_eq!(explain(1).victim_summary.unwrap().render(), "Second failure");
    assert!(explain(2).victim_summary.is_none());
}
