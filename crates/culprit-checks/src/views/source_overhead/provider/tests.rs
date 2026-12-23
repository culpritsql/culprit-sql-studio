use super::*;
use crate::views::source_overhead::tests::NoSession;
use culprit_check_kit::test_support::profile::{ID, engine};
use culprit_model::{
    error_detail::DeliveryProblem,
    message,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    reports::source_overhead::SourceNativeIntervalExplanation,
};
use culprit_protocol::{
    ReadQueryMetrics,
    provider_observation::{ProviderReadGap, ProviderReaderDisposition},
    read_metrics::ReadWorkSummary,
};

struct RejectedInterval;

impl ExplainNativeWork for RejectedInterval {
    fn explain_native_interval(&self) -> Result<SourceNativeIntervalExplanation> {
        Err(DeliveryProblem::Integrity.error())
    }
}

fn reader(reader_id: u32, setup_accounting: ProviderSetupAccounting) -> ProviderReaderSummary<RejectedInterval> {
    ProviderReaderSummary {
        reader_id,
        engine: EngineId::from_static("fixture-first"),
        disposition: ProviderReaderDisposition::Quiescent,
        setup_accounting,
        queries: Some(u32::MAX),
        setup_queries: (setup_accounting == ProviderSetupAccounting::Separate).then_some(1),
        work: None,
        setup_work: None,
    }
}

#[test]
fn totals_count_each_admission_once_across_different_setup_owners() {
    let (total, readers) = explain_readers(
        &ProviderReadCoverage::Complete,
        &[
            reader(1, ProviderSetupAccounting::Separate),
            reader(2, ProviderSetupAccounting::IncludedInReaderWork),
            reader(3, ProviderSetupAccounting::NotApplicable),
        ],
    )
    .unwrap();
    assert_eq!(total, Some((3 * u64::from(u32::MAX) + 1).to_string()));
    assert!(readers[0].setup_work.is_some());
    assert!(readers[1..].iter().all(|reader| reader.setup_work.is_none()));
}

#[test]
fn unknown_setup_withholds_the_total_and_late_errors_refuse_all_reader_output() {
    let unknown = reader(1, ProviderSetupAccounting::Unknown);
    let (total, _) = explain_readers(&ProviderReadCoverage::Complete, &[unknown]).unwrap();
    assert_eq!(total, None);
    let mut late = reader(2, ProviderSetupAccounting::Separate);
    late.setup_work = Some(Box::new(ReadWorkSummary {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        templates: Vec::new(),
        native_session_work: Some(Box::new(RejectedInterval)),
    }));
    let result =
        explain_readers(&ProviderReadCoverage::Complete, &[reader(1, ProviderSetupAccounting::Separate), late]);
    assert!(result.is_err());
}

fn empty_work() -> Box<ReadWorkSummary<NoSession>> {
    Box::new(ReadWorkSummary {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        templates: vec![],
        native_session_work: None,
    })
}

fn summary(separate: bool, complete: bool) -> ProviderAcquisitionSummary<NoSession> {
    let mut work = empty_work();
    work.templates.push(ReadQueryMetrics {
        template_id: digest(b"SELECT $1"),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
        completed_tasks: 1,
        failures: 0,
        timeouts: 0,
        cancellations: 0,
        unconfirmed_cancellations: 0,
        stop_causes: vec![],
        rows_decoded: culprit_model::Counter::new(0),
        charged_value_bytes: culprit_model::Counter::new(0),
        client_elapsed_ms: 2.0,
        slowest: None,
    });
    let (setup_accounting, setup_queries, setup_work) = if separate {
        (ProviderSetupAccounting::Separate, Some(1), Some(empty_work()))
    } else {
        (ProviderSetupAccounting::IncludedInReaderWork, None, None)
    };
    ProviderAcquisitionSummary {
        observation_id: "0123456789abcdef0123456789abcdef".into(),
        kind: ProviderReadKind::Scan,
        route: Some(SourceAdmissionRoute::SavedConnection { name: "orders-demo".into() }),
        engine: Some(ID),
        client_started_at: "2026-11-21T00:00:00Z".into(),
        client_finished_at: "2026-11-21T00:00:01Z".into(),
        client_elapsed_ms: 2.0,
        native_disposition: ProviderReadDisposition::Quiescent,
        coverage: if complete {
            ProviderReadCoverage::Complete
        } else {
            ProviderReadCoverage::Partial { gaps: vec![ProviderReadGap::PartialReaderCoverage] }
        },
        factory: None,
        original_failure: None,
        finalization_failure: None,
        readers: vec![ProviderReaderSummary {
            reader_id: 1,
            engine: ID,
            setup_accounting,
            queries: Some(3),
            setup_queries,
            work: Some(work),
            setup_work,
            disposition: ProviderReaderDisposition::Quiescent,
        }],
        omitted_readers: 0,
    }
}

#[test]
fn total_counts_setup_once_and_withholds_the_total_for_partial_reader_coverage() {
    for (separate, complete, expected) in [(false, true, Some("3")), (true, true, Some("4")), (false, false, None)] {
        let raw = summary(separate, complete);
        let ProviderAcquisitionReport::Available { total_admissions, evidence, .. } = explain(&raw) else {
            panic!("valid current observation")
        };
        assert_eq!(total_admissions.as_deref(), expected);
        assert_eq!(*evidence, raw);
    }
}

#[test]
fn current_work_uses_the_shared_leaf_without_reconstructing_a_capture_or_native_scope() {
    let raw = summary(false, true);
    let ProviderAcquisitionReport::Available { readers, evidence, limitations, .. } = explain(&raw) else {
        panic!("available")
    };
    assert_eq!(readers[0].work.template_order, [0]);
    assert_eq!(evidence.readers[0].work.as_ref().unwrap().templates[0].completed_tasks, 1);
    assert!(limitations.contains(&t!("view.provider_acquisition.limit.client")));
    let value = serde_json::to_value(explain(&raw)).unwrap();
    let record = value["evidence"].as_object().unwrap();
    for key in ["capture", "manifest_sha256", "source", "native_scope", "database_identity"] {
        assert!(!record.contains_key(key));
    }
    assert!(!value.to_string().contains("private-source-canary"));
}

#[test]
fn malformed_or_edited_reader_metadata_is_unavailable_instead_of_a_healthy_empty_observation() {
    let mut raw = summary(false, true);
    raw.readers[0].reader_id = 0;
    assert!(matches!(explain(&raw), ProviderAcquisitionReport::Unavailable { .. }));
    let mut raw = summary(false, true);
    raw.readers[0].work.as_mut().unwrap().templates[0].statement =
        DefinitionPayload::sql_with_grammar("SELECT private_edit", engine().grammar());
    assert!(!raw.is_valid());
    assert!(matches!(explain(&raw), ProviderAcquisitionReport::Unavailable { .. }));
}

#[test]
fn saved_current_acquisition_rejects_a_foreign_logical_route_kind_or_provider_without_native_rebinding() {
    let raw = summary(false, true);
    for change in 0..3 {
        let mut edited = raw.clone();
        match change {
            0 => edited.route = Some(SourceAdmissionRoute::SavedConnection { name: "another-route".into() }),
            1 => edited.kind = ProviderReadKind::Probe,
            _ => edited.engine = Some(EngineId::from_static("fixture-second")),
        };
        assert!(edited.is_valid());
        let recorded = RecordedProviderAcquisition::Available { summary: Box::new(edited) };
        let report = explain_scan(&recorded, &ID, "orders-demo");
        assert!(matches!(report, ProviderAcquisitionReport::Unavailable { .. }));
    }
}

/// A total is the sum of what each reader asked. One unknown count makes it unknown.
#[test]
fn a_total_needs_every_readers_count() {
    let total = |edit: fn(&mut ProviderReaderSummary<RejectedInterval>)| {
        let mut second = reader(2, ProviderSetupAccounting::Separate);
        edit(&mut second);
        explain_readers(&ProviderReadCoverage::Complete, &[reader(1, ProviderSetupAccounting::NotApplicable), second])
            .unwrap()
            .0
    };
    assert_eq!(total(|_| ()), Some((2 * u64::from(u32::MAX) + 1).to_string()));
    assert_eq!(total(|reader| reader.queries = None), None);
    assert_eq!(total(|reader| reader.setup_queries = None), None);
}

/// The scan's own read is told. A reason saved in its place is told instead.
#[test]
fn a_scan_tells_its_own_read_or_why_there_is_none() {
    let raw = summary(false, true);
    let recorded = RecordedProviderAcquisition::Available { summary: Box::new(raw) };
    let told = |engine, connection| {
        matches!(explain_scan(&recorded, &engine, connection), ProviderAcquisitionReport::Available { .. })
    };
    assert!(told(ID, "orders-demo"));
    assert!(!told(ID, "orders"));
    assert!(!told(EngineId::from_static("fixture-second"), "orders-demo"));
    let missing = message!("view.source_overhead.initial_missing");
    let recorded = RecordedProviderAcquisition::<NoSession>::Unavailable { reason: missing.clone() };
    let ProviderAcquisitionReport::Unavailable { reason } = explain_scan(&recorded, &ID, "orders-demo") else {
        panic!("nothing was saved")
    };
    assert_eq!(reason, missing.render());
}
